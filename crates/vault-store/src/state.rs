//! The local record of what was last written.

use serde::{Deserialize, Serialize};

use crate::disk::DiskError;
use crate::{Error, Files, Hash, KeyId, Store, names};

const VERSION: u32 = 1;
/// Room for thousands of files that are still to be removed: a record too
/// large to be read again would be lost.
const MAX_STATE: u64 = 1 << 20;
/// As for the vault itself (design 7.4).
const MAX_REVISION: u64 = 1 << 62;

/// One content of the vault file.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Version {
    pub hash: Hash,
    pub revision: u64,
}

impl Version {
    pub fn of(bytes: &[u8], revision: u64) -> Self {
        Self {
            hash: crate::hash(bytes),
            revision,
        }
    }
}

/// Evidence from a completed copy. A version by itself cannot say where
/// that copy was verified. Only the copying lane creates this value.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct VerifiedSecond {
    pub(crate) version: Version,
    pub(crate) location: Hash,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct State {
    pub version: u32,
    pub vault_id: [u8; 16],
    /// The content of the main file; `None` before the first swap.
    pub current: Option<Version>,
    pub pending: Option<Version>,
    pub current_key_id: Option<KeyId>,
    pub pending_key_id: Option<KeyId>,
    /// Grants check value of the newest content.
    pub grants: Option<Hash>,
    /// When the newest content was written.
    pub saved_at: i64,
    /// Highest revision ever recorded.
    pub max_revision: u64,
    /// Last time the second location was brought up to date.
    pub second_ok: Option<i64>,
    /// Tie a successful check to its destination without storing a path.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    second_location: Option<Hash>,
    /// Pending files replaced by a newer one that are still to be removed.
    pub superseded: Vec<Hash>,
}

impl State {
    pub fn new(vault_id: [u8; 16]) -> Self {
        Self {
            version: VERSION,
            vault_id,
            current: None,
            pending: None,
            current_key_id: None,
            pending_key_id: None,
            grants: None,
            saved_at: 0,
            max_revision: 0,
            second_ok: None,
            second_location: None,
            superseded: Vec::new(),
        }
    }
}

impl State {
    /// Something we could have written.
    fn is_sound(&self) -> bool {
        let versions = self.current.iter().chain(&self.pending);
        self.version == VERSION
            && self.current.is_some() == self.current_key_id.is_some()
            && self.pending.is_some() == self.pending_key_id.is_some()
            && versions
                .map(|v| v.revision)
                .chain([self.max_revision])
                .all(|r| r <= MAX_REVISION)
    }

    /// The waiting file belongs to another master password than the main file.
    pub(crate) fn changes_password(&self) -> bool {
        self.pending.is_some()
            && matches!(
                (self.current_key_id, self.pending_key_id),
                (Some(current), Some(pending)) if current != pending
            )
    }
}

impl Files<'_> {
    pub(crate) fn second_location(&self) -> Option<Hash> {
        self.layout
            .second
            .as_ref()
            .map(|p| crate::hash(p.as_os_str().as_encoded_bytes()))
    }

    /// `None` when the file is missing or not understood.
    pub(crate) fn state_on_disk(&self) -> Result<Option<State>, DiskError> {
        match self.read_patiently(&self.layout.state(), MAX_STATE) {
            Ok(bytes) => {
                let state = serde_json::from_slice::<State>(&bytes).ok();
                Ok(state.filter(State::is_sound).map(|mut s| {
                    if s.second_location.is_none() || s.second_location != self.second_location() {
                        s.second_ok = None;
                        s.second_location = None;
                    }
                    s
                }))
            }
            Err(DiskError::NotFound | DiskError::TooLarge) => Ok(None),
            Err(e) => Err(e),
        }
    }

    pub(crate) fn write_state(&self, state: &State) -> Result<(), Error> {
        let bytes = serde_json::to_vec(state).map_err(|_| Error::Verify)?;
        self.disk.create_dir(&self.layout.root)?;
        let tmp = self
            .layout
            .root
            .join(format!("state.tmp-{}", names::random()?));
        let written = (|| {
            self.disk.create_new(&tmp, &bytes)?;
            self.patiently(|| self.disk.sync(&tmp))?;
            for _ in 0..5 {
                match self.disk.replace(&tmp, &self.layout.state()) {
                    Err(DiskError::Busy) => self.disk.wait(100),
                    done => return done,
                }
            }
            self.disk.replace(&tmp, &self.layout.state())
        })();
        if written.is_err() {
            let _ = self.disk.remove(&tmp);
        }
        Ok(written?)
    }
}

impl Store<'_> {
    /// The newest record, written or not.
    pub fn state(&self) -> Option<State> {
        self.state.clone()
    }

    /// Tries again to read a record that is there but could not be read. False
    /// if it still cannot; going on then means going on without it.
    pub fn read_state(&mut self) -> bool {
        if self.unread
            && let Ok(state) = self.files.state_on_disk()
        {
            self.state = state;
            self.unread = false;
        }
        !self.unread
    }

    /// True while the newest record is only in memory. No password may be
    /// supplied, nor a revocation reported, until it is written.
    pub fn state_unsaved(&self) -> bool {
        self.unsaved
    }

    /// Tries again to write a record held in memory.
    pub fn flush_state(&mut self) -> bool {
        match self.state.clone().filter(|_| self.unsaved) {
            Some(state) => self.commit(state),
            None => true,
        }
    }

    /// Makes `state` the current record and writes it. False if it could only
    /// be kept in memory.
    pub(crate) fn commit(&mut self, state: State) -> bool {
        let written = self.write_state(&state).is_ok();
        self.hold(state, written);
        written
    }

    pub(crate) fn hold(&mut self, state: State, written: bool) {
        self.state = Some(state);
        self.unread = false;
        self.unsaved = !written;
    }

    /// False when a save or a change of destination overtook the check.
    pub fn record_second_ok(&mut self, verified: VerifiedSecond, now: i64) -> Result<bool, Error> {
        let mut state = self.state().ok_or(Error::Missing)?;
        if state.pending.is_some()
            || state.current != Some(verified.version)
            || self.second_location() != Some(verified.location)
        {
            return Ok(false);
        }
        state.second_location = Some(verified.location);
        state.second_ok = Some(now);
        // A failed update must not advance the displayed success time.
        self.write_state(&state)?;
        self.hold(state, true);
        Ok(true)
    }

    pub fn set_second(&mut self, second: Option<std::path::PathBuf>) {
        if self.files.layout.second != second {
            self.files.layout.second = second;
            if let Some(mut state) = self.state().filter(|s| s.second_ok.is_some()) {
                state.second_ok = None;
                state.second_location = None;
                self.commit(state);
            }
        }
    }
}
