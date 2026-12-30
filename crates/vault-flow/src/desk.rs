//! Finding, opening and replacing the copies on disk.

use std::path::PathBuf;
use std::sync::Arc;

use vault_core::error::Error as VaultError;
use vault_core::kdbx::Locked;
use vault_core::kdf::{CompositeKey, KdfParams};
use vault_core::meta::{self, Id};
use vault_core::vault::{Known, Notices, Vault};
use vault_store::backup::{BackupKind, Removed};
use vault_store::files::{Action, MainFile, Outcome, Report, Save, Startup, Swap, Warnings};
use vault_store::state::{VerifiedSecond, Version};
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
    /// The main file held aside during an interrupted swap.
    Previous,
    Backup,
}

/// A copy of the vault on disk, still locked.
#[derive(Clone)]
pub struct Copy {
    pub path: PathBuf,
    pub place: Place,
    pub hash: Hash,
    /// From the file name; the main file has none.
    pub revision: Option<u64>,
    /// When it was saved, for backups.
    pub saved_at: Option<i64>,
    /// The error is about the header, which needs no password.
    pub head: std::result::Result<Head, VaultError>,
    /// Not kept for a backup, as there are many of them.
    file: Option<Arc<Locked>>,
}

#[derive(Clone)]
pub struct Head {
    key_id: Option<KeyId>,
    pub kdf: KdfParams,
}

impl Copy {
    /// The password period the header names.
    pub fn key_id(&self) -> Option<KeyId> {
        self.head.as_ref().ok()?.key_id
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
    /// First read or format error when looking for an openable copy.
    pub skipped_error: Option<Error>,
    /// Of the grants in the file, if some were cleaned away on opening. The
    /// record must fit the file until that has been saved.
    grants_in_file: Option<Hash>,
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
            grants: match self.grants_in_file {
                Some(grants) => grants,
                None => self.vault.grants_digest()?,
            },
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
    /// Windows does not let the main file be replaced.
    refused: bool,
    /// A startup choice is possible, but not all backups could be listed.
    backup_error: Option<Error>,
}

impl<'a> Desk<'a> {
    pub fn new(store: Store<'a>) -> Self {
        Self {
            store,
            without_unread: false,
            refused: false,
            backup_error: None,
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
        self.backup_error = None;
        if !self.store.read_state() && !without_unread {
            return Err(Error::Unread);
        }
        self.retry()?;
        let start = self.store.startup()?;
        self.all_read(&start)?;
        let mut pending = Vec::new();
        for p in &start.pending {
            if p.hash.is_some() {
                let place = if p.is_previous() {
                    Place::Previous
                } else {
                    Place::Pending
                };
                pending.push(self.copy(p.path.clone(), place, Some(p.revision), None)?);
            }
        }
        let main = match start.main {
            MainFile::Missing | MainFile::Unreadable => None,
            // The waiting content can be opened without it.
            MainFile::Busy if !pending.is_empty() => None,
            _ => Some(self.copy(self.store.layout.main(), Place::Main, None, None)?),
        };
        Ok(match start.action {
            Action::Open | Action::FinishRecord => Look::Ready(main.into_iter().collect()),
            Action::Swap | Action::ConfirmPassword => {
                let mut copies: Vec<_> = pending.into_iter().chain(main).collect();
                if let Some(saved) = start.state.as_ref().and_then(|s| s.pending) {
                    copies.sort_by_key(|c| c.hash != saved.hash);
                }
                Look::Ready(copies)
            }
            Action::Ask => Look::Choose(main.into_iter().chain(pending).collect()),
            Action::ChooseReplacement => {
                let mut all = pending;
                let (backups, error) = self.list_backups();
                all.extend(backups);
                if let Some(error) = error {
                    // Never send the user to first run on a read error, but
                    // another location must not hide an openable waiting file.
                    if !all.iter().any(|copy| copy.head.is_ok()) {
                        return Err(error);
                    }
                    self.backup_error = Some(error);
                }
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
        let file = Locked::parse(&bytes);
        let head = file.as_ref().map_err(|e| *e).map(|f| Head {
            key_id: meta::key_id(f.public_data()),
            kdf: f.kdf().clone(),
        });
        let file = file.ok().filter(|_| place != Place::Backup);
        Ok(Copy {
            path,
            place,
            hash: hash(&bytes),
            revision,
            saved_at,
            head,
            file: file.map(Arc::new),
        })
    }

    /// The whole file, which is read again for a backup.
    pub fn locked(&self, copy: &Copy) -> Result<Arc<Locked>> {
        copy.head.as_ref().map_err(|e| *e)?;
        if let Some(file) = &copy.file {
            return Ok(file.clone());
        }
        let bytes = self.store.read_copy(&copy.path)?;
        if hash(&bytes) != copy.hash {
            return Err(Error::Files(vault_store::Error::Missing));
        }
        Ok(Arc::new(Locked::parse(&bytes)?))
    }

    /// Why the last startup choice could not include every backup.
    pub fn backup_error(&self) -> Option<Error> {
        self.backup_error
    }

    /// All readable backups, newest first, from both locations.
    pub fn backups(&self) -> Result<Vec<Copy>> {
        self.backups_with_warning().map(|(found, _)| found)
    }

    /// The restore page must say when another location or file was unreadable.
    pub fn backups_with_warning(&self) -> Result<(Vec<Copy>, Option<Error>)> {
        let (found, unreadable) = self.list_backups();
        if found.is_empty()
            && let Some(e) = unreadable
        {
            return Err(e);
        }
        Ok((found, unreadable))
    }

    fn list_backups(&self) -> (Vec<Copy>, Option<Error>) {
        let layout = &self.store.layout;
        let mut found: Vec<Copy> = Vec::new();
        let mut unreadable = None;
        for dir in std::iter::once(layout.backups()).chain(layout.second.clone()) {
            let backups = match self.store.backups(&dir) {
                Ok(backups) => backups,
                Err(e) => {
                    unreadable = Some(Error::Files(e));
                    continue;
                }
            };
            for backup in backups {
                let BackupKind::Saved(name) = backup.kind else {
                    continue;
                };
                match self.copy(
                    backup.path,
                    Place::Backup,
                    Some(name.revision),
                    Some(name.time),
                ) {
                    Ok(copy) if !found.iter().any(|c| c.hash == copy.hash) => found.push(copy),
                    Ok(_) => {}
                    Err(e) => unreadable = Some(e),
                }
            }
        }
        found.sort_by_key(|c| std::cmp::Reverse((c.saved_at, c.revision)));
        (found, unreadable)
    }

    /// Opens one copy; nothing on disk changes yet. What the state file knows
    /// does not count for a backup.
    pub fn open(&self, copy: &Copy, password: &str, world: &mut World) -> Result<Opened> {
        self.open_file(copy, &*self.locked(copy)?, password, world)
    }

    /// The same with what [`Desk::locked`] returned, so that no slow disk is
    /// waited for while the password is held.
    pub fn open_file(
        &self,
        copy: &Copy,
        file: &Locked,
        password: &str,
        world: &mut World,
    ) -> Result<Opened> {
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
            skipped_error: None,
            grants_in_file: known.and_then(|k| k.grants.filter(|_| notices.grants_cleaned)),
            vault,
            notices,
            place: copy.place,
            hash: copy.hash,
        })
    }

    /// Opens the first of `copies` the password fits and says which it was.
    /// Past the first, ask before entering. A skipped copy might be unreadable.
    pub fn open_first<'c>(
        &self,
        copies: impl IntoIterator<Item = &'c Copy>,
        password: &str,
        world: &mut World,
    ) -> Result<(usize, Opened)> {
        let mut unreadable = None;
        let mut rejected = false;
        for (n, copy) in copies.into_iter().enumerate() {
            match self.open(copy, password, world) {
                Ok(mut opened) => {
                    opened.skipped_error = unreadable;
                    return Ok((n, opened));
                }
                Err(Error::Vault(VaultError::WrongKeyOrDamaged)) => rejected = true,
                Err(e) => {
                    unreadable.get_or_insert(e);
                }
            }
        }
        Err(match unreadable {
            Some(_) if rejected => Error::MixedOpenFailure,
            Some(e) => e,
            None => Error::WrongPassword,
        })
    }

    /// Makes an opened copy the current vault. The other copies in `seen`,
    /// all that the user was shown, go to the backups of their period; any
    /// other copy found on disk makes this fail.
    pub fn enter(&mut self, opened: &Facts, seen: &[Copy], now: i64) -> Result<Entered> {
        let start = self.store.startup()?;
        self.all_read(&start)?;
        let (version, key_id) = (opened.version, opened.key_id);
        let backup = opened.place == Place::Backup;
        let (vault_id, grants) = (opened.vault_id, (!backup).then_some(opened.grants));
        let on_disk = seen.iter().filter(|c| c.place != Place::Backup);
        let others = on_disk.filter(|c| c.hash != version.hash);
        // Of the main file only the record may know the revision.
        let recorded = self.store.state().and_then(|s| s.current);
        let revision = |c: &Copy| recorded.filter(|v| v.hash == c.hash).map(|v| v.revision);
        let named = |c: &Copy| c.named(revision(c).unwrap_or(version.revision));
        let others: Vec<files::Copy> = others.map(named).collect();
        let state = self.store.state().filter(|s| s.vault_id == vault_id);
        let newest = state.as_ref().and_then(|s| s.pending.or(s.current));
        let period = state
            .as_ref()
            .and_then(|s| s.pending_key_id.or(s.current_key_id));
        let recorded = !backup
            && !matches!(start.action, Action::Ask | Action::ChooseReplacement)
            && newest.is_some_and(|v| v.hash == version.hash)
            && period == Some(key_id)
            && state.as_ref().is_some_and(|s| s.grants == grants);
        let (swap, warnings) = if recorded {
            self.store.confirm_password(version.hash);
            self.retry()?
        } else {
            let chosen = (!backup).then_some(files::Copy { version, key_id });
            self.store.resolve(chosen, &others, vault_id, grants, now)?
        };
        self.refused = warnings.refused;
        match swap {
            Swap::NeedsChoice => return Err(Error::Files(vault_store::Error::NotCovered)),
            Swap::Unconfirmed(reason) => {
                return Err(Error::ChoiceUnconfirmed {
                    reason,
                    state_not_written: warnings.state_not_written,
                });
            }
            _ => {}
        }
        let main_period = self.store.state().and_then(|s| s.current_key_id);
        Ok(Entered {
            base: (!backup).then_some(version),
            main_key_id: main_period.unwrap_or(key_id),
        })
    }

    /// Writes what a session prepared. May take long; no key is involved.
    pub fn save(&mut self, cipher: &Cipher, now: i64) -> Report {
        self.write(cipher, now, false)
    }

    /// A restore is only reversible if the previous contents are safe.
    pub fn save_for_restore(&mut self, cipher: &Cipher, now: i64) -> Report {
        self.write(cipher, now, true)
    }

    fn write(&mut self, cipher: &Cipher, now: i64, restoring: bool) -> Report {
        let save = Save {
            bytes: &cipher.bytes,
            revision: cipher.revision,
            key_id: cipher.key_id,
            base: cipher.base,
            main_key_id: cipher.main_key_id,
            vault_id: cipher.vault_id,
            grants: Some(cipher.grants),
            now,
        };
        let report = if restoring {
            self.store.save_for_restore(&save)
        } else {
            self.store.save(&save)
        };
        if matches!(report.outcome, Outcome::Saved | Outcome::SavedPendingSwap) {
            self.refused = report.warnings.refused;
        }
        report
    }

    /// To be called every ten seconds while something is unfinished, locked
    /// or not.
    pub fn retry(&mut self) -> Result<(Swap, Warnings)> {
        let done = self.store.retry_swap()?;
        self.refused = done.1.refused;
        Ok(done)
    }

    pub fn refused(&self) -> bool {
        self.refused
    }

    /// The newest record is not on disk. Nothing may be supplied until it is.
    pub fn record_missing(&self) -> bool {
        self.store.state_unsaved()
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

    /// The content and destination must both still match the completed job.
    pub fn second_done(&mut self, verified: VerifiedSecond, now: i64) -> Result<()> {
        if !self.settled() || !self.store.record_second_ok(verified, now)? {
            return Err(Error::NotInPlace);
        }
        Ok(())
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
            let base = session.base.map(|v| v.hash);
            base.is_some_and(|h| self.store.backed_up(&forget.keep, &h))
        };
        if !self.in_place(session) || !has_backup() {
            return Err(Error::NotInPlace);
        }
        Ok(self.store.remove_periods(&forget.past, &forget.keep)?)
    }
}
