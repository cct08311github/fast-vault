//! The vault file itself: saving, the wait for an occupied main file, what to
//! do at start-up and the user's choice between two copies (design 7.1, 7.1.1).
//!
//! The self check before a save and the comparison of contents need keys and
//! belong to the caller.

use std::io::ErrorKind;
use std::path::{Path, PathBuf};

use crate::disk::DiskError;
use crate::names;
use crate::state::{State, Version};
use crate::{Error, Hash, KeyId, MAX_FILE, Store, hash};

/// Two seconds of trying to get past a program holding the main file.
const RETRIES: u32 = 10;
const RETRY_MS: u64 = 200;
const TMP: &str = "vault.tmp-";
/// Replaced files that could not be removed and are remembered. Any more only
/// means that the user is asked about them.
const SUPERSEDED: usize = 64;

/// One save, with everything the store cannot work out without keys.
pub struct Save<'a> {
    /// The new ciphertext, already checked by reading it back.
    pub bytes: &'a [u8],
    pub revision: u64,
    pub key_id: KeyId,
    /// The content this one was made from; `None` when creating the file.
    pub base: Option<Version>,
    /// The period of the current main file, also while another is waiting.
    pub main_key_id: KeyId,
    pub vault_id: [u8; 16],
    pub grants: Option<Hash>,
    pub now: i64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Outcome {
    Saved,
    /// Written in full, but not yet the main file.
    SavedPendingSwap,
    /// The main file is not the recorded one, or the content was not made
    /// from the newest one. Nothing was written.
    ChangedElsewhere,
    /// The main file changed during the save. The new content is kept beside
    /// it and the user must choose.
    RecordsMismatch,
    /// Nothing changed that the user could see.
    Failed(Error),
}

/// Problems that do not undo the outcome.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Warnings {
    pub backup_not_updated: bool,
    pub state_not_written: bool,
    /// Windows refuses to replace the main file, which waiting will not
    /// change: it is read-only, or its permissions were changed.
    pub refused: bool,
}

#[derive(Debug, Clone, Copy)]
pub struct Report {
    pub outcome: Outcome,
    pub warnings: Warnings,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Swap {
    /// Nothing was waiting.
    Nothing,
    Done,
    /// The main file is still occupied; try again later.
    Waiting,
    /// The choice has been applied. Re-read the file before entering the
    /// vault, without repeating the choice or treating a read error as a change.
    Unconfirmed(DiskError),
    NeedsChoice,
    /// The waiting file has another master password: see `confirm_password`.
    NeedsPassword,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MainFile {
    Present(Hash),
    Missing,
    Busy,
    Unreadable,
}

/// A pending file on disk; `hash` is `None` when it cannot be read.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Pending {
    pub path: PathBuf,
    pub revision: u64,
    pub hash: Option<Hash>,
}

impl Pending {
    /// The name identifies a staged original, not proof of its contents.
    pub fn is_previous(&self) -> bool {
        self.path
            .file_name()
            .and_then(|s| s.to_str())
            .is_some_and(|n| n.starts_with(names::PREVIOUS))
    }

    fn previous(&self, original: Option<Version>) -> bool {
        self.is_previous()
            && original.is_some_and(|v| self.revision == v.revision && self.hash == Some(v.hash))
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Action {
    /// Open the main file.
    Open,
    /// The records match a waiting file: `retry_swap`.
    Swap,
    /// As `Swap`, but the waiting file has another master password and was
    /// written before the last lock or start: open it with that password and
    /// call `confirm_password`, then `retry_swap`.
    ConfirmPassword,
    /// The swap happened but was not recorded: `retry_swap`.
    FinishRecord,
    /// Records do not match: let the user choose.
    Ask,
    /// No usable main file: let the user choose among the pending files and
    /// backups. Also the state of a new installation.
    ChooseReplacement,
}

#[derive(Debug, Clone)]
pub struct Startup {
    pub main: MainFile,
    pub state: Option<State>,
    pub pending: Vec<Pending>,
    pub action: Action,
}

/// A copy the user was shown, with the period read from its header.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Copy {
    pub version: Version,
    pub key_id: KeyId,
}

enum Swapped {
    Done,
    Waiting,
    /// The selected name may already have changed. Do not open a session
    /// on the assumption that the waiting file is still there.
    Unconfirmed(DiskError),
    /// As `Waiting`, and no use trying again as things are.
    Refused,
    Changed,
}

/// Leaves out replaced files, which may only be ignored while their replacement
/// is there.
fn drop_replaced(main_hash: Option<Hash>, state: Option<&State>, pending: &mut Vec<Pending>) {
    let recorded = state.and_then(|s| s.pending).map(|v| v.hash);
    let current = state.and_then(|s| s.current).map(|v| v.hash);
    let anchored = match recorded {
        Some(r) => main_hash == Some(r) || pending.iter().any(|p| p.hash == Some(r)),
        None => main_hash.is_some() && main_hash == current,
    };
    if let Some(state) = state.filter(|_| anchored) {
        pending.retain(|p| p.hash.is_none_or(|h| !state.superseded.contains(&h)));
    }
}

fn classify(main: MainFile, state: Option<&State>, pending: &mut Vec<Pending>) -> Action {
    let main_hash = match main {
        MainFile::Present(h) => Some(h),
        _ => None,
    };
    let recorded = state.and_then(|s| s.pending).map(|v| v.hash);
    let current = state.and_then(|s| s.current).map(|v| v.hash);
    drop_replaced(main_hash, state, pending);
    // Between the two moves the original has its own name. Only a complete
    // record and a matching saved file can authorize finishing that swap.
    let interrupted = recorded.is_some() && (main == MainFile::Missing || main_hash == recorded);
    let others = pending.iter().any(|p| {
        if interrupted && p.previous(state.and_then(|s| s.current)) {
            return false;
        }
        p.hash
            .is_none_or(|h| Some(h) != main_hash && Some(h) != recorded)
    });
    let swappable = matches!(main, MainFile::Missing | MainFile::Busy)
        || (main_hash.is_some() && main_hash == current);
    match recorded {
        Some(r) if !others && main_hash == Some(r) => Action::FinishRecord,
        Some(r) if !others && swappable && pending.iter().any(|p| p.hash == Some(r)) => {
            Action::Swap
        }
        None if !others && matches!(main, MainFile::Present(_) | MainFile::Busy) => Action::Open,
        _ if matches!(main, MainFile::Present(_) | MainFile::Busy) => Action::Ask,
        _ => Action::ChooseReplacement,
    }
}

impl Store<'_> {
    fn main_file(&self) -> MainFile {
        match self.read(&self.layout.main()) {
            Ok(bytes) => MainFile::Present(hash(&bytes)),
            Err(DiskError::NotFound) => MainFile::Missing,
            Err(DiskError::Busy) => MainFile::Busy,
            Err(_) => MainFile::Unreadable,
        }
    }

    fn pending_files(&self) -> Result<Vec<Pending>, Error> {
        Ok(self.scan_pending()?.0)
    }

    /// Startup offers the readable copies even when another one is busy.
    /// Saving also needs to know why a recorded base could not be found.
    fn scan_pending(&self) -> Result<(Vec<Pending>, Option<DiskError>), Error> {
        let mut found = Vec::new();
        let mut unreadable = None;
        for item in self.list(&self.layout.root)? {
            if let Some(revision) = names::parse_pending(&item.name).filter(|_| !item.is_dir) {
                let path = self.layout.root.join(&item.name);
                let hash = match self.read_patiently(&path, MAX_FILE) {
                    Ok(bytes) => Some(hash(&bytes)),
                    // An absent or oversized copy cannot be the saved base.
                    Err(DiskError::NotFound | DiskError::TooLarge) => None,
                    Err(e) => {
                        unreadable.get_or_insert(e);
                        None
                    }
                };
                found.push(Pending {
                    path,
                    revision,
                    hash,
                });
            }
        }
        Ok((found, unreadable))
    }

    /// Looks only; changes nothing.
    pub fn startup(&self) -> Result<Startup, Error> {
        let main = self.main_file();
        let state = self.state();
        let mut pending = self.pending_files()?;
        let mut action = classify(main, state.as_ref(), &mut pending);
        let unproven = state
            .as_ref()
            .is_some_and(|s| s.changes_password() && s.pending.map(|v| v.hash) != self.confirmed);
        // A restart can also interrupt a password change after installing
        // the new file but before retiring the old one. Keep both choices
        // until the user has opened one of them.
        let retires_old = action == Action::FinishRecord
            && pending
                .iter()
                .any(|p| p.previous(state.as_ref().and_then(|s| s.current)));
        if (action == Action::Swap || retires_old) && unproven {
            action = Action::ConfirmPassword;
        }
        Ok(Startup {
            main,
            state,
            pending,
            action,
        })
    }

    /// The vault was locked. Keys are the caller's to clear at once; this may
    /// wait its turn in the queue.
    pub fn lock(&mut self) {
        self.confirmed = None;
    }

    /// The user's password opened the waiting file with this hash.
    pub fn confirm_password(&mut self, pending: Hash) {
        self.confirmed = Some(pending);
    }

    pub fn save(&mut self, save: &Save) -> Report {
        self.save_with_backups(save, false)
    }

    /// Restoring content can be undone only if the versions it displaces
    /// are already readable in their own backup folders.
    pub fn save_for_restore(&mut self, save: &Save) -> Report {
        self.save_with_backups(save, true)
    }

    fn save_with_backups(&mut self, save: &Save, restoring: bool) -> Report {
        self.flush_state();
        let mut warnings = Warnings::default();
        let outcome = self
            .save_steps(save, restoring, &mut warnings)
            .unwrap_or_else(Outcome::Failed);
        warnings.state_not_written = self.state_unsaved();
        Report { outcome, warnings }
    }

    /// The numbered steps are those of design 7.1; step 2 is the caller's.
    fn save_steps(
        &mut self,
        save: &Save,
        restoring: bool,
        warnings: &mut Warnings,
    ) -> Result<Outcome, Error> {
        if save.bytes.len() as u64 > MAX_FILE {
            return Err(Error::TooLarge);
        }
        let new = Version::of(save.bytes, save.revision);
        self.disk.create_dir(&self.layout.root)?;

        // 1. The main file must be the recorded one, waiting content or not.
        let old = self.state().filter(|s| s.vault_id == save.vault_id);
        let current = old.as_ref().and_then(|s| s.current);
        let base_hash = save.base.map(|v| v.hash);
        let (main, main_hash) = match self.read_patiently(&self.layout.main(), MAX_FILE) {
            Ok(bytes) => {
                let hash = hash(&bytes);
                (Some(bytes), Some(hash))
            }
            Err(DiskError::NotFound) => (None, None),
            // Taken to be the recorded one for now. Step 7 looks again before
            // it touches the file, and does not without having read it.
            Err(DiskError::Busy) if current.is_some() && !restoring => {
                (None, current.map(|v| v.hash))
            }
            Err(e) => return Err(e.into()),
        };
        let waiting = old.as_ref().and_then(|s| s.pending).map(|v| v.hash);
        // Moved into place but not recorded yet.
        let swapped = main_hash.is_some() && main_hash == waiting;
        let recorded = old.is_none() || main_hash == current.map(|v| v.hash) || swapped;
        let from_waiting = base_hash.is_some() && base_hash == waiting;
        // Once a newer copy is waiting, an edit based on the older main
        // file may no longer replace it.
        if !recorded || base_hash != waiting.or(main_hash) {
            return Ok(Outcome::ChangedElsewhere);
        }
        let original = match &old {
            Some(_) if !swapped => current,
            _ => main
                .as_deref()
                .map(|b| Version::of(b, save.base.map_or(0, |v| v.revision))),
        };
        let original_key = old
            .as_ref()
            .and_then(|s| match swapped {
                true => s.pending_key_id,
                false => s.current_key_id,
            })
            .unwrap_or(save.main_key_id);

        // 3. Keep the current content if no backup has it.
        if let Some(h) = &main_hash
            && !self.backed_up(&original_key, h)
        {
            let revision = original.map_or(0, |v| v.revision);
            let kept = main
                .as_deref()
                .ok_or(Error::Missing)
                .and_then(|b| self.backup(&original_key, revision, save.now, b))
                .and_then(|path| {
                    if restoring {
                        self.verify_undo_copy(&path, *h)?;
                    }
                    Ok(())
                });
            warnings.backup_not_updated = kept.is_err();
            if restoring {
                kept?;
            }
        }
        if from_waiting && !swapped {
            let (pending, unreadable) = self.scan_pending()?;
            let Some(file) = pending.iter().find(|p| p.hash == waiting) else {
                if let Some(e) = unreadable {
                    return Err(e.into());
                }
                return Ok(Outcome::ChangedElsewhere);
            };
            if restoring {
                let key = old
                    .as_ref()
                    .and_then(|s| s.pending_key_id)
                    .ok_or(Error::Missing)?;
                let version = save.base.ok_or(Error::Missing)?;
                self.keep_copy(
                    &Copy {
                        version,
                        key_id: key,
                    },
                    &file.path,
                    save.now,
                )
                .inspect_err(|_| warnings.backup_not_updated = true)?;
            }
        }

        // 4. The new content, complete, beside the main file.
        let tmp = self.layout.root.join(format!("{TMP}{}", names::random()?));
        let path = self.layout.root.join(names::pending_name(new.revision)?);
        self.write_verified(&tmp, &path, save.bytes)?;

        // 5. Record both, with everything a later repair needs.
        let mut state = old.unwrap_or_else(|| State::new(save.vault_id));
        if from_waiting {
            state.superseded.extend(base_hash);
        }
        state.current = original;
        state.current_key_id = original.map(|_| original_key);
        state.pending = Some(new);
        state.pending_key_id = Some(save.key_id);
        state.grants = save.grants;
        state.saved_at = save.now;
        state.max_revision = state.max_revision.max(new.revision);
        let noted = self.write_state(&state).is_ok();
        if noted {
            self.confirmed = Some(new.hash);
            self.drop_superseded(&mut state, None);
            // What is on disk names more replaced files, which does no harm.
            self.hold(state.clone(), true);
        }

        // 6. Back up the new content.
        let verified = self.backup(&save.key_id, new.revision, save.now, save.bytes);
        warnings.backup_not_updated |= verified.is_err();

        // 7. Put it in place.
        let outcome = match self.swap(&path, new.hash, original) {
            Swapped::Done => Outcome::Saved,
            Swapped::Waiting | Swapped::Unconfirmed(_) => Outcome::SavedPendingSwap,
            Swapped::Refused => {
                warnings.refused = true;
                Outcome::SavedPendingSwap
            }
            Swapped::Changed => Outcome::RecordsMismatch,
        };
        if outcome != Outcome::Saved {
            if noted {
                return Ok(outcome);
            }
            // Neither recorded nor in place: take it back. A file that is
            // gone was moved after all, so its content must stay recorded.
            let taken_back = self.patiently(|| self.disk.remove_checked(&path, new));
            if taken_back != Err(DiskError::NotFound) {
                // Keep the backup if the waiting file changed or is still
                // in use. The backup itself may have changed as well.
                if let (Ok(()), Ok(backup)) = (taken_back, &verified) {
                    let _ = self.patiently(|| self.disk.remove_checked(backup, new));
                }
                // A main file changed meanwhile is the more useful report.
                return match outcome {
                    Outcome::RecordsMismatch => Ok(Outcome::ChangedElsewhere),
                    _ => Err(Error::NotRecorded),
                };
            }
            self.confirmed = Some(new.hash);
            self.commit(state);
            return Ok(outcome);
        }
        self.finish(state, new);
        self.remove_leftovers();
        // An undo copy may be old enough to expire in this very pass.
        // Leave retention to the next ordinary save in that case.
        if !restoring && let Ok(verified) = verified {
            let dir = self.layout.period(&save.key_id);
            self.clean(&dir, &verified, save.now);
        }
        Ok(Outcome::Saved)
    }

    /// Moves `pending` over the main file, provided that is still `original`
    /// or absent.
    fn swap(&self, pending: &Path, new: Hash, original: Option<Version>) -> Swapped {
        let main = self.layout.main();
        for attempt in 0..=RETRIES {
            if attempt > 0 {
                self.disk.wait(RETRY_MS);
            }
            match self.disk.replace_checked(pending, &main, original, new) {
                Ok(()) => {
                    return match self.checked_main_hash() {
                        Ok(Some(h)) if h == new => Swapped::Done,
                        Ok(_) => Swapped::Changed,
                        Err(e) => Swapped::Unconfirmed(e),
                    };
                }
                Err(DiskError::Busy) => {}
                Err(DiskError::AlreadyExists | DiskError::NotFound | DiskError::TooLarge) => {
                    return Swapped::Changed;
                }
                // A flush or a read after the move may have failed. A busy
                // read at that point must not retry the move itself.
                Err(DiskError::Other(ErrorKind::ResourceBusy)) => {
                    return Swapped::Unconfirmed(DiskError::Busy);
                }
                Err(e) => {
                    return match self.read_patiently(pending, MAX_FILE) {
                        Ok(bytes) if hash(&bytes) == new => match e {
                            DiskError::Other(ErrorKind::PermissionDenied) => Swapped::Refused,
                            _ => Swapped::Waiting,
                        },
                        Ok(_) | Err(DiskError::TooLarge) => Swapped::Changed,
                        Err(_) => Swapped::Unconfirmed(e),
                    };
                }
            }
        }
        Swapped::Waiting
    }

    /// Records that the waiting content `new` is the main file. False if that
    /// is only held in memory.
    fn finish(&mut self, mut state: State, new: Version) -> bool {
        let previous = state.current.replace(new);
        state.current_key_id = state.pending_key_id.take();
        state.pending = None;
        // A second copy of what is now the main file is of no use either.
        state.superseded.push(new.hash);
        self.drop_superseded(&mut state, previous);
        self.commit(state)
    }

    /// Removes the waiting files that were replaced, and remembers those that
    /// are still there.
    fn drop_superseded(&self, state: &mut State, previous: Option<Version>) {
        let Ok(pending) = self.pending_files() else {
            return;
        };
        let newest = state.pending.map(|v| v.hash);
        let replaced = |h: &Hash| Some(*h) != newest && state.superseded.contains(h);
        // One that cannot be read now may be any of them.
        let mut left = match pending.iter().any(|p| p.hash.is_none()) {
            true => state.superseded.clone(),
            false => Vec::new(),
        };
        for p in &pending {
            if let Some(h) = p.hash.filter(|h| replaced(h) || p.previous(previous))
                && self
                    .disk
                    .remove_checked(
                        &p.path,
                        Version {
                            hash: h,
                            revision: p.revision,
                        },
                    )
                    .is_err()
                && !left.contains(&h)
            {
                left.push(h);
            }
        }
        left.drain(..left.len().saturating_sub(SUPERSEDED));
        state.superseded = left;
    }

    /// Unfinished files that were never reported as written.
    fn remove_leftovers(&self) {
        for item in self.list(&self.layout.root).unwrap_or_default() {
            if item.name.starts_with(TMP) || item.name.starts_with("state.tmp-") {
                let _ = self.disk.remove(&self.layout.root.join(item.name));
            }
        }
    }

    /// Puts a waiting file in place if the records allow it, and writes a
    /// record still held in memory. Needs no key.
    pub fn retry_swap(&mut self) -> Result<(Swap, Warnings), Error> {
        self.flush_state();
        let start = self.startup()?;
        let mut warnings = Warnings {
            state_not_written: self.state_unsaved(),
            ..Warnings::default()
        };
        let recorded = start.state.as_ref().and_then(|s| s.pending);
        let (state, new) = match (start.action, start.state, recorded) {
            (Action::Open, ..) => return Ok((Swap::Nothing, warnings)),
            (Action::ConfirmPassword, ..) => return Ok((Swap::NeedsPassword, warnings)),
            (Action::Swap | Action::FinishRecord, Some(state), Some(new)) => (state, new),
            _ => return Ok((Swap::NeedsChoice, warnings)),
        };
        if start.action == Action::FinishRecord {
            // The move may not be durable yet.
            if let Err(e) = self.disk.sync(&self.layout.main()) {
                return Ok((Swap::Unconfirmed(e), warnings));
            }
            // Startup inspected the main file before scanning its siblings.
            // Do not retire the staged original on a stale observation.
            match self.checked_main_hash() {
                Ok(Some(h)) if h == new.hash => {}
                Err(e) => return Ok((Swap::Unconfirmed(e), warnings)),
                Ok(_) => return Ok((Swap::NeedsChoice, warnings)),
            }
        } else {
            let Some(file) = start.pending.iter().find(|p| p.hash == Some(new.hash)) else {
                return Ok((Swap::NeedsChoice, warnings));
            };
            match self.swap(&file.path, new.hash, state.current) {
                Swapped::Done => {}
                Swapped::Waiting => return Ok((Swap::Waiting, warnings)),
                Swapped::Unconfirmed(e) => return Ok((Swap::Unconfirmed(e), warnings)),
                Swapped::Refused => {
                    warnings.refused = true;
                    return Ok((Swap::Waiting, warnings));
                }
                Swapped::Changed => return Ok((Swap::NeedsChoice, warnings)),
            }
        }
        warnings.state_not_written = !self.finish(state, new);
        self.remove_leftovers();
        Ok((Swap::Done, warnings))
    }

    // A temporary file was read back before the rename. For an undo copy,
    // check that the final name is also usable before retiring the original.
    fn verify_undo_copy(&self, path: &Path, wanted: Hash) -> Result<(), Error> {
        if hash(&self.read_patiently(path, MAX_FILE)?) != wanted {
            return Err(Error::Verify);
        }
        Ok(())
    }

    fn keep_copy(&self, copy: &Copy, path: &Path, now: i64) -> Result<(), Error> {
        if !self.backed_up(&copy.key_id, &copy.version.hash) {
            let bytes = self.read_patiently(path, MAX_FILE)?;
            if hash(&bytes) != copy.version.hash {
                return Err(Error::NotCovered);
            }
            let backup = self.backup(&copy.key_id, copy.version.revision, now, &bytes)?;
            self.verify_undo_copy(&backup, copy.version.hash)?;
        }
        Ok(())
    }

    /// Move the main file out of the way without unlinking an unseen edit.
    /// A crash or failed rollback leaves a recognizable copy for startup.
    fn retire_main(&self, version: Version) -> Result<(), Error> {
        let main = self.layout.main();
        let path = self
            .layout
            .root
            .join(names::pending_name(version.revision)?);
        self.patiently(|| self.disk.rename(&main, &path))?;
        let result = match self.read_patiently(&path, MAX_FILE) {
            Ok(bytes) if hash(&bytes) == version.hash => self
                .patiently(|| self.disk.sync(&path))
                .map_err(Error::Disk),
            Ok(_) | Err(DiskError::NotFound | DiskError::TooLarge) => Err(Error::NotCovered),
            Err(e) => Err(Error::Disk(e)),
        };
        if result.is_err() && self.patiently(|| self.disk.rename(&path, &main)).is_ok() {
            // Non-replacing rename. If a new main file arrived, both stay.
            let _ = self.patiently(|| self.disk.sync(&main));
        }
        result
    }

    /// A missing file can be the expected result of a choice. An unavailable
    /// file cannot tell us whether the choice still covers everything.
    fn checked_main_hash(&self) -> Result<Option<Hash>, DiskError> {
        match self.read_patiently(&self.layout.main(), MAX_FILE) {
            Ok(bytes) => Ok(Some(hash(&bytes))),
            Err(DiskError::NotFound) => Ok(None),
            Err(e) => Err(e),
        }
    }

    /// Carries out the user's choice. `unchosen` copies are first put into the
    /// backups of their own period; `chosen` then becomes the main file, or
    /// with `None` there is no main file any more. Every readable copy on disk
    /// must be named. A pending file that cannot be read stays where it is.
    /// The caller must have opened `chosen`. Also how a main file changed
    /// elsewhere is accepted after reloading it.
    pub fn resolve(
        &mut self,
        chosen: Option<Copy>,
        unchosen: &[Copy],
        vault_id: [u8; 16],
        grants: Option<Hash>,
        now: i64,
    ) -> Result<(Swap, Warnings), Error> {
        self.flush_state();
        let main_path = self.layout.main();
        let main_hash = self.checked_main_hash()?;
        let pending = self.pending_files()?;
        // The user was not shown the replaced ones.
        let mut shown = pending.clone();
        drop_replaced(main_hash, self.state().as_ref(), &mut shown);
        let chosen_hash = chosen.map(|c| c.version.hash);
        let named =
            |h: Hash| Some(h) == chosen_hash || unchosen.iter().any(|c| c.version.hash == h);
        let mut on_disk = shown.iter().filter_map(|p| p.hash).chain(main_hash);
        if !on_disk.all(named) {
            return Err(Error::NotCovered);
        }
        let find = |h: Hash| pending.iter().find(|p| p.hash == Some(h));
        if chosen_hash.is_some_and(|h| Some(h) != main_hash && find(h).is_none()) {
            return Err(Error::Missing);
        }

        // Nothing is removed before every unchosen copy is in a backup.
        for c in unchosen {
            let h = c.version.hash;
            if Some(h) == chosen_hash {
                continue;
            }
            let path = match find(h) {
                _ if Some(h) == main_hash => &main_path,
                Some(p) => &p.path,
                None if self.backed_up(&c.key_id, &h) => continue,
                _ => return Err(Error::Missing),
            };
            self.keep_copy(c, path, now)?;
        }
        if self.checked_main_hash()? != main_hash {
            return Err(Error::NotCovered);
        }

        let mut warnings = Warnings::default();
        let mut state = self
            .state()
            .filter(|s| s.vault_id == vault_id)
            .unwrap_or_else(|| State::new(vault_id));
        state.grants = grants;
        state.saved_at = now;
        state.max_revision = unchosen
            .iter()
            .chain(&chosen)
            .map(|c| c.version.revision)
            .fold(state.max_revision, u64::max);
        let in_main = chosen_hash.is_some() && chosen_hash == main_hash;
        let waiting = chosen.map(|c| c.version).filter(|_| !in_main);
        state.current = match chosen {
            None => None,
            Some(c) if in_main => Some(c.version),
            Some(_) => unchosen
                .iter()
                .map(|c| c.version)
                .find(|v| Some(v.hash) == main_hash),
        };
        state.pending = waiting;
        let period_of = |v: Option<Version>| {
            let mut copies = unchosen.iter().chain(&chosen);
            copies
                .find(|c| v.is_some_and(|v| v.hash == c.version.hash))
                .map(|c| c.key_id)
        };
        state.current_key_id = period_of(state.current);
        state.pending_key_id = period_of(state.pending);
        if chosen.is_none()
            && let Some(h) = main_hash
        {
            let copy = unchosen
                .iter()
                .find(|c| c.version.hash == h)
                .ok_or(Error::NotCovered)?;
            self.retire_main(copy.version)?;
        }
        // Everything unchosen is in a backup by now.
        let retired = main_hash.filter(|_| chosen.is_none());
        let unwanted = pending.iter().filter_map(|p| p.hash).chain(retired);
        state.superseded = unwanted
            .filter(|h| Some(*h) != waiting.map(|v| v.hash))
            .collect();
        self.confirmed = chosen_hash;
        warnings.state_not_written = !self.commit(state.clone());
        self.drop_superseded(&mut state, None);
        let written = !self.state_unsaved();
        self.hold(state.clone(), written);
        let Some(new) = waiting else {
            return match self.checked_main_hash() {
                Ok(observed) if observed == chosen_hash => Ok((Swap::Done, warnings)),
                Ok(_) => Err(Error::NotCovered),
                Err(e) => Ok((Swap::Unconfirmed(e), warnings)),
            };
        };
        let file = find(new.hash).ok_or(Error::Missing)?;
        let swap = match self.swap(&file.path, new.hash, state.current) {
            Swapped::Done => {
                warnings.state_not_written = !self.finish(state, new);
                Swap::Done
            }
            Swapped::Waiting => Swap::Waiting,
            Swapped::Unconfirmed(e) => Swap::Unconfirmed(e),
            Swapped::Refused => {
                warnings.refused = true;
                Swap::Waiting
            }
            Swapped::Changed => Swap::NeedsChoice,
        };
        Ok((swap, warnings))
    }

    /// Sets a main file that cannot be opened aside; it is never overwritten.
    pub fn mark_damaged(&mut self, now: i64) -> Result<PathBuf, Error> {
        let stamp = names::stamp(now);
        let named = |suffix: &str| {
            let name = format!("vault.damaged-{stamp}{suffix}.kdbx");
            self.layout.root.join(name)
        };
        let main = self.layout.main();
        let mut path = named("");
        match self.disk.rename(&main, &path) {
            Err(DiskError::AlreadyExists) => {
                path = named(&format!("-{}", names::random()?));
                self.disk.rename(&main, &path)?;
            }
            other => other?,
        }
        // Before a new main file is written, the old name must be gone for good.
        // Windows writes a move through; there this fails for a read-only file
        // or one that somebody is looking at.
        match self.disk.sync(&path) {
            Err(DiskError::Busy | DiskError::Other(ErrorKind::PermissionDenied)) => Ok(path),
            synced => Ok(synced.map(|()| path)?),
        }
    }
}
