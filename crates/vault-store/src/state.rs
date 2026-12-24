//! The local record of what was last written.

use serde::{Deserialize, Serialize};

use crate::{Error, Hash, Store, names};

const VERSION: u32 = 1;
const MAX_STATE: u64 = 64 << 10;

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

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct State {
    pub version: u32,
    pub vault_id: [u8; 16],
    /// The content of the main file; `None` before the first swap.
    pub current: Option<Version>,
    pub pending: Option<Version>,
    /// Grants check value of the newest content.
    pub grants: Option<Hash>,
    /// When the newest content was written.
    pub saved_at: i64,
    /// Highest revision ever recorded.
    pub max_revision: u64,
    /// Last time the second location was brought up to date.
    pub second_ok: Option<i64>,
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
            grants: None,
            saved_at: 0,
            max_revision: 0,
            second_ok: None,
            superseded: Vec::new(),
        }
    }
}

impl Store<'_> {
    /// `None` when the file is missing, unreadable or not understood.
    pub fn state(&self) -> Option<State> {
        let bytes = self.disk.read(&self.layout.state(), MAX_STATE).ok()?;
        let state: State = serde_json::from_slice(&bytes).ok()?;
        (state.version == VERSION).then_some(state)
    }

    pub(crate) fn write_state(&self, state: &State) -> Result<(), Error> {
        let bytes = serde_json::to_vec(state).map_err(|_| Error::Verify)?;
        self.disk.create_dir(&self.layout.root)?;
        let tmp = self
            .layout
            .root
            .join(format!("state.tmp-{}", names::random()?));
        self.disk.create_new(&tmp, &bytes)?;
        self.disk.sync(&tmp)?;
        self.disk.replace(&tmp, &self.layout.state())?;
        Ok(())
    }

    pub fn record_second_ok(&self, now: i64) -> Result<(), Error> {
        let mut state = self.state().ok_or(Error::Missing)?;
        state.second_ok = Some(now);
        self.write_state(&state)
    }
}
