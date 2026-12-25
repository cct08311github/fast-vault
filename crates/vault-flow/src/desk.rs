//! Finding, opening and replacing the copies on disk.

use std::path::PathBuf;

use vault_core::error::Error as VaultError;
use vault_core::kdbx::Locked;
use vault_core::kdf::CompositeKey;
use vault_core::meta::{self, Id};
use vault_core::vault::{Known, Notices, Vault};
use vault_store::backup::{BackupKind, Removed};
use vault_store::files::{Action, MainFile, Report, Save, Startup, Swap, Warnings};
use vault_store::state::Version;
use vault_store::{Files, Hash, KeyId, Store, files, hash};

use crate::session::{Cipher, Forget, Session, Standing};
use crate::{Error, Result, World};

/// Where backups of a file go whose header names no period.
const UNKNOWN_PERIOD: KeyId = [0; 16];

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Place {
    Main,
    /// Written in full but not yet in place.
    Pending,
    Backup,
}

/// A copy of the vault on disk, still locked.
pub struct Copy {
    pub path: PathBuf,
    pub place: Place,
    pub hash: Hash,
    /// From the file name; the main file has none.
    pub revision: Option<u64>,
    /// When it was saved, for backups.
    pub saved_at: Option<i64>,
    /// The error is about the header, which needs no password.
    pub file: std::result::Result<Locked, VaultError>,
}

impl Copy {
    /// The password period the header names.
    pub fn key_id(&self) -> Option<KeyId> {
        let file = self.file.as_ref().ok()?;
        meta::key_id(file.public_data())
    }

    fn named(&self, revision: u64) -> files::Copy {
        files::Copy {
            version: Version {
                hash: self.hash,
                revision: self.revision.unwrap_or(revision),
            },
            key_id: self.key_id().unwrap_or(UNKNOWN_PERIOD),
        }
    }
}

pub enum Look {
    /// Nothing here yet: create a vault.
    New,
    /// Try the password on these in turn. The first has the newest content;
    /// a second one is the main file it has not replaced yet.
    Ready(Vec<Copy>),
    /// The user must pick one. Without a main file, backups are among them.
    Choose(Vec<Copy>),
}

/// An opened copy that has not yet become the current vault.
pub struct Opened {
    pub vault: Vault,
    pub notices: Notices,
    pub place: Place,
    hash: Hash,
    /// As the file has it; the vault may already count on from a newer one.
    revision: u64,
}

/// What is on disk once a copy has become the current vault.
pub struct Entered {
    base: Option<Version>,
    main_key_id: KeyId,
}

/// What entering has to know about an opened copy. Holds no key.
pub struct Facts {
    place: Place,
    version: Version,
    vault_id: Id,
    key_id: KeyId,
    grants: Hash,
}

impl Opened {
    pub fn facts(&self) -> Result<Facts> {
        Ok(Facts {
            place: self.place,
            version: Version {
                hash: self.hash,
                revision: self.revision,
            },
            vault_id: self.vault.vault_id()?,
            key_id: self.vault.key_id()?,
            grants: self.vault.grants_digest()?,
        })
    }

    /// The unlocked vault, after [`Desk::enter`] made this copy the current
    /// one. `by_code` tells that the password came from a recovery code.
    pub fn into_session(self, on_disk: Entered, by_code: bool) -> Session {
        let in_file = on_disk.base.is_some();
        let save_now = !in_file || self.notices.grants_cleaned;
        let key_id = on_disk.main_key_id;
        let mut session = Session::new(self.vault, on_disk.base, key_id, save_now, by_code);
        session.period_on_disk = in_file && !self.notices.new_period;
        session
    }
}

pub struct Desk<'a> {
    store: Store<'a>,
    /// The user goes on without waiting files that cannot be read.
    without_unread: bool,
}

impl<'a> Desk<'a> {
    pub fn new(store: Store<'a>) -> Self {
        Self {
            store,
            without_unread: false,
        }
    }

    /// An independent handle for backups, drafts and the second location.
    pub fn files(&self) -> Files<'a> {
        self.store.files()
    }

    /// Finishes what an earlier save left waiting, if that needs nobody, and
    /// says what there is to open. [`Error::Unread`] unless every waiting
    /// file can be read or the user goes on without.
    pub fn look(&mut self, without_unread: bool) -> Result<Look> {
        self.without_unread = without_unread;
        if !self.store.read_state() && !without_unread {
            return Err(Error::Unread);
        }
        self.store.retry_swap()?;
        let start = self.store.startup()?;
        self.all_read(&start)?;
        let main = match start.main {
            MainFile::Missing | MainFile::Unreadable => None,
            // The waiting content can be opened without it.
            MainFile::Busy if !start.pending.is_empty() => None,
            _ => Some(self.copy(self.store.layout.main(), Place::Main, None, None)?),
        };
        let mut pending = Vec::new();
        for p in &start.pending {
            if p.hash.is_some() {
                pending.push(self.copy(p.path.clone(), Place::Pending, Some(p.revision), None)?);
            }
        }
        Ok(match start.action {
            Action::Open | Action::FinishRecord => Look::Ready(main.into_iter().collect()),
            Action::Swap | Action::ConfirmPassword => {
                Look::Ready(pending.into_iter().chain(main).collect())
            }
            Action::Ask => Look::Choose(main.into_iter().chain(pending).collect()),
            Action::ChooseReplacement => {
                let mut all = pending;
                all.extend(self.backups()?);
                if all.is_empty() && start.main == MainFile::Missing && start.pending.is_empty() {
                    Look::New
                } else {
                    Look::Choose(all)
                }
            }
        })
    }

    fn all_read(&self, start: &Startup) -> Result<()> {
        let unread = start.pending.iter().any(|p| p.hash.is_none());
        match unread && !self.without_unread {
            true => Err(Error::Unread),
            false => Ok(()),
        }
    }

    fn copy(
        &self,
        path: PathBuf,
        place: Place,
        revision: Option<u64>,
        saved_at: Option<i64>,
    ) -> Result<Copy> {
        let bytes = self.store.read_copy(&path)?;
        Ok(Copy {
            path,
            place,
            hash: hash(&bytes),
            revision,
            saved_at,
            file: Locked::parse(&bytes),
        })
    }

    /// All readable backups, newest first, from both locations.
    pub fn backups(&self) -> Result<Vec<Copy>> {
        let layout = &self.store.layout;
        let mut all = self.store.backups(&layout.backups())?;
        if let Some(second) = &layout.second {
            all.extend(self.store.backups(second).unwrap_or_default());
        }
        let mut found: Vec<Copy> = Vec::new();
        for backup in all {
            if let BackupKind::Saved(name) = backup.kind
                && let (revision, time) = (Some(name.revision), Some(name.time))
                && let Ok(copy) = self.copy(backup.path, Place::Backup, revision, time)
                && !found.iter().any(|c| c.hash == copy.hash)
            {
                found.push(copy);
            }
        }
        found.sort_by_key(|c| std::cmp::Reverse((c.saved_at, c.revision)));
        Ok(found)
    }

    /// Opens one copy; nothing on disk changes yet. What the state file knows
    /// does not count for a backup.
    pub fn open(&self, copy: &Copy, password: &str, world: &mut World) -> Result<Opened> {
        let file = copy.file.as_ref().map_err(|e| *e)?;
        let known = self.store.state().map(|s| Known {
            vault_id: s.vault_id,
            max_revision: s.max_revision,
            grants: s.grants.filter(|_| copy.place != Place::Backup),
        });
        let (vault, notices) = Vault::unlock(
            file,
            &CompositeKey::from_password(password),
            known.as_ref(),
            world.physical_memory,
            world.now,
            world.rng,
        )?;
        Ok(Opened {
            revision: vault.revision(),
            vault,
            notices,
            place: copy.place,
            hash: copy.hash,
        })
    }

    /// Opens the first of `copies` the password fits and says which it was.
    /// Past the first, tell the user that newer content has another password.
    pub fn open_first(
        &self,
        copies: &[Copy],
        password: &str,
        world: &mut World,
    ) -> Result<(usize, Opened)> {
        for (n, copy) in copies.iter().enumerate() {
            match self.open(copy, password, world) {
                Ok(opened) => return Ok((n, opened)),
                Err(Error::Vault(VaultError::WrongKeyOrDamaged)) => {}
                Err(e) => return Err(e),
            }
        }
        Err(Error::WrongPassword)
    }

    /// Makes an opened copy the current vault. The other copies in `seen`,
    /// all that the user was shown, go to the backups of their period; any
    /// other copy found on disk makes this fail.
    pub fn enter(&mut self, opened: &Facts, seen: &[Copy], now: i64) -> Result<Entered> {
        let start = self.store.startup()?;
        self.all_read(&start)?;
        let (version, key_id) = (opened.version, opened.key_id);
        let (vault_id, grants) = (opened.vault_id, Some(opened.grants));
        let on_disk = seen.iter().filter(|c| c.place != Place::Backup);
        let others = on_disk.filter(|c| c.hash != version.hash);
        let others: Vec<files::Copy> = others.map(|c| c.named(version.revision)).collect();
        if opened.place == Place::Backup {
            self.store.resolve(None, &others, vault_id, None, now)?;
            return Ok(Entered {
                base: None,
                main_key_id: key_id,
            });
        }

        let state = self.store.state().filter(|s| s.vault_id == vault_id);
        let newest = state.as_ref().and_then(|s| s.pending.or(s.current));
        let period = state
            .as_ref()
            .and_then(|s| s.pending_key_id.or(s.current_key_id));
        let recorded = !matches!(start.action, Action::Ask | Action::ChooseReplacement)
            && newest.is_some_and(|v| v.hash == version.hash)
            && period == Some(key_id)
            && state.as_ref().is_some_and(|s| s.grants == grants);
        if recorded {
            self.store.confirm_password(version.hash);
            self.store.retry_swap()?;
        } else {
            let chosen = files::Copy { version, key_id };
            self.store
                .resolve(Some(chosen), &others, vault_id, grants, now)?;
        }
        let main_period = self.store.state().and_then(|s| s.current_key_id);
        Ok(Entered {
            base: Some(version),
            main_key_id: main_period.unwrap_or(key_id),
        })
    }

    /// Writes what a session prepared. May take long; no key is involved.
    pub fn save(&mut self, cipher: &Cipher, now: i64) -> Report {
        self.store.save(&Save {
            bytes: &cipher.bytes,
            revision: cipher.revision,
            key_id: cipher.key_id,
            base: cipher.base,
            main_key_id: cipher.main_key_id,
            vault_id: cipher.vault_id,
            grants: Some(cipher.grants),
            now,
        })
    }

    /// To be called every ten seconds while something is unfinished, locked
    /// or not.
    pub fn retry(&mut self) -> Result<(Swap, Warnings)> {
        Ok(self.store.retry_swap()?)
    }

    /// The keys are gone. A new password now has to be shown to be known
    /// before a file that needs it is put in place.
    pub fn lock(&mut self) {
        self.store.lock();
    }

    /// Everything saved is in place and recorded.
    pub fn settled(&self) -> bool {
        let waiting = self.store.state().is_some_and(|s| s.pending.is_some());
        !waiting && !self.store.state_unsaved()
    }

    /// Whether this very content is the main file, in the present period.
    pub fn in_place(&self, session: &Standing) -> bool {
        let current = self.store.state().and_then(|s| s.current);
        self.settled() && session.period_on_disk && current.is_some() && current == session.base
    }

    /// Sets aside a main file that is not a readable vault, keeping it.
    pub fn set_damaged_aside(&mut self, now: i64) -> Result<PathBuf> {
        Ok(self.store.mark_damaged(now)?)
    }

    /// `Files::sync_second` has just succeeded.
    pub fn second_done(&mut self, now: i64) -> Result<()> {
        Ok(self.store.record_second_ok(now)?)
    }

    /// When the second location was last up to date.
    pub fn second_ok(&self) -> Option<i64> {
        self.store.state().and_then(|s| s.second_ok)
    }

    pub fn set_second(&mut self, second: Option<PathBuf>) {
        self.store.set_second(second);
    }

    /// Removes the backups and recovery files of this vault's earlier
    /// passwords, after the user asked for it with the present one.
    pub fn forget_old_periods(&self, forget: &Forget) -> Result<Removed> {
        let session = &forget.standing;
        let has_backup = || {
            let backups = self.backups().unwrap_or_default();
            let base = session.base.map(|v| v.hash);
            backups.iter().any(|c| Some(c.hash) == base)
        };
        if !self.in_place(session) || !has_backup() {
            return Err(Error::NotInPlace);
        }
        Ok(self.store.remove_periods(&forget.past, &forget.keep)?)
    }
}
