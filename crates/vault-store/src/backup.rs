//! Backups per master password period, their retention and the second location.

use std::collections::{BTreeMap, BTreeSet};
use std::ffi::OsString;
use std::path::{Path, PathBuf};

use crate::disk::DiskError;
use crate::names::{self, BackupName, DAY, parse_backup};
use crate::state::{State, VerifiedSecond, Version};
use crate::{Error, Files, Hash, KeyId, MAX_FILE, hash};

const LATEST: usize = 20;
const DAYS: i64 = 30;
const MONTHS: i64 = 12;
pub(crate) const PARTIAL: &str = ".partial";

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BackupKind {
    Saved(BackupName),
    Recovery,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Backup {
    pub path: PathBuf,
    pub kind: BackupKind,
}

enum Transfer {
    Verified,
    Different,
    Retired,
}

#[derive(Default)]
struct Transferred {
    differs: u32,
    // A different recovery file protects its whole period too.
    keep_all: BTreeSet<PathBuf>,
    newest: BTreeMap<PathBuf, PathBuf>,
}

impl Transferred {
    fn retain(&self, files: &Files<'_>, now: i64) {
        for (dir, verified) in &self.newest {
            if !self.keep_all.contains(dir) {
                files.clean(dir, verified, now);
            }
        }
    }
}

fn kind(name: &str) -> Option<BackupKind> {
    if names::is_recovery(name) {
        return Some(BackupKind::Recovery);
    }
    parse_backup(name).map(BackupKind::Saved)
}

fn month(time: i64) -> i64 {
    let (year, month, _) = names::civil(time.div_euclid(DAY));
    year * 12 + month
}

/// Of the names in one period folder, those that retention no longer keeps.
/// Names that are not saved backups are never returned.
pub fn expired(names: &[String], now: i64) -> Vec<String> {
    let mut all: Vec<(BackupName, &String)> = names
        .iter()
        .filter_map(|n| parse_backup(n).map(|b| (b, n)))
        .collect();
    all.sort_by_key(|&(b, n)| std::cmp::Reverse((b.time, b.revision, n)));
    let since = now.saturating_sub(DAYS * DAY);
    let first_month = month(now) - (MONTHS - 1);
    let (mut days, mut months) = (BTreeSet::new(), BTreeSet::new());
    let mut gone = Vec::new();
    for (i, (b, name)) in all.into_iter().enumerate() {
        // Both sets must see every file, so no short-circuit.
        let daily = b.time > since && days.insert(b.time.div_euclid(DAY));
        let monthly = month(b.time) >= first_month && months.insert(month(b.time));
        if i >= LATEST && !daily && !monthly {
            gone.push(name.clone());
        }
    }
    gone
}

/// Another name each time: one may have been left behind.
fn partial(path: &Path) -> Result<PathBuf, Error> {
    let mut name = path.as_os_str().to_owned();
    name.push(format!(".{}{PARTIAL}", names::random()?));
    Ok(name.into())
}

/// The file that something left by an interrupted write was to become.
fn intended(name: &str) -> Option<&str> {
    let name = name.strip_suffix(PARTIAL)?;
    // With or without the random part.
    match name.rsplit_once('.') {
        Some((base, suffix)) if names::is_random(suffix) => Some(base),
        _ => Some(name),
    }
}

/// What is left of earlier periods.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Removed {
    /// Files that could not be removed.
    pub stuck: usize,
    /// Files of periods this vault knows nothing of.
    pub unknown: usize,
}

impl Files<'_> {
    fn put_in_period(&self, key_id: &KeyId, name: &str, bytes: &[u8]) -> Result<PathBuf, Error> {
        if bytes.len() as u64 > MAX_FILE {
            return Err(Error::TooLarge);
        }
        let dir = self.layout.period(key_id);
        self.disk.create_dir(&dir)?;
        let path = dir.join(name);
        self.write_verified(&partial(&path)?, &path, bytes)?;
        Ok(path)
    }

    /// Writes a verified backup of one saved content.
    pub fn backup(
        &self,
        key_id: &KeyId,
        revision: u64,
        now: i64,
        bytes: &[u8],
    ) -> Result<PathBuf, Error> {
        self.put_in_period(key_id, &names::backup_name(now, revision)?, bytes)
    }

    pub fn write_recovery(&self, key_id: &KeyId, now: i64, bytes: &[u8]) -> Result<PathBuf, Error> {
        self.put_in_period(key_id, &names::recovery_name(now)?, bytes)
    }

    /// The recovery files of one period, the local ones first. Places that
    /// cannot be reached are left out.
    pub fn recoveries(&self, key_id: &KeyId) -> Vec<(PathBuf, Vec<u8>)> {
        let mut found = Vec::new();
        for dir in self.period_everywhere(key_id) {
            for item in self.list(&dir).unwrap_or_default() {
                let path = dir.join(&item.name);
                if !item.is_dir
                    && names::is_recovery(&item.name)
                    && let Ok(bytes) = self.read(&path)
                {
                    found.push((path, bytes));
                }
            }
        }
        found
    }

    fn period_everywhere(&self, key_id: &KeyId) -> Vec<PathBuf> {
        let local = self.layout.period(key_id);
        let name = local.file_name().map(PathBuf::from).unwrap_or_default();
        let second = self
            .layout
            .second
            .iter()
            .filter(|s| self.disk.check_location(s).is_ok())
            .map(|s| s.join(&name));
        std::iter::once(local.clone()).chain(second).collect()
    }

    /// Whether this recovery file is there, fetching it from the second
    /// location if only that has it.
    pub fn has_recovery(&self, key_id: &KeyId, wanted: &Hash, now: i64) -> bool {
        let local = self.layout.period(key_id);
        let found = self.recoveries(key_id).into_iter();
        let mut found = found.filter(|(_, bytes)| hash(bytes) == *wanted);
        let Some((path, bytes)) = found.next() else {
            return false;
        };
        if path.parent() == Some(&local) {
            return true;
        }
        // Under the name that is on the user's paper. A damaged file of that
        // name would also keep the second location from ever being cleaned.
        let name = path.file_name().and_then(|n| n.to_str());
        name.is_some_and(|n| {
            let original = local.join(n);
            let aside = match self.read_patiently(&original, MAX_FILE) {
                Ok(current) if hash(&current) == *wanted => return true,
                Ok(_) | Err(DiskError::TooLarge) => {
                    let Ok(random) = names::random() else {
                        return false;
                    };
                    let aside = local.join(format!("{n}.damaged-{random}"));
                    if self.disk.rename(&original, &aside).is_err() {
                        return false;
                    }
                    Some(aside)
                }
                Err(DiskError::NotFound) => None,
                Err(_) => return false,
            };
            if self.put_in_period(key_id, n, &bytes).is_ok() {
                return true;
            }
            if let Some(aside) = aside {
                let _ = self.disk.rename(&aside, &original);
            }
            false
        }) || self.write_recovery(key_id, now, &bytes).is_ok()
    }

    /// Removes the other recovery files of the period, in each place that
    /// holds a good copy of the one to keep.
    ///
    /// Those not older than `created`, the time of the wanted one, stay: their
    /// code may already be on paper, though it was not confirmed.
    pub fn keep_one_recovery(&self, key_id: &KeyId, wanted: &Hash, created: i64) {
        let all = self.recoveries(key_id);
        let earlier = |path: &Path| {
            let name = path.file_name().and_then(|n| n.to_str());
            name.and_then(names::parse_recovery)
                .is_some_and(|made| made < created)
        };
        for dir in self.period_everywhere(key_id) {
            let here = || all.iter().filter(|(path, _)| path.parent() == Some(&dir));
            if here().any(|(_, bytes)| hash(bytes) == *wanted) {
                let others = here().filter(|(_, bytes)| hash(bytes) != *wanted);
                for (path, _) in others.filter(|(path, _)| earlier(path)) {
                    let _ = self.disk.remove(path);
                }
            }
        }
    }

    /// Removes the backups and recovery files of these earlier periods, only
    /// on the user's word. Other folders may belong to another vault with the
    /// same second location, or hold what was set aside when another file was
    /// chosen; they stay and are counted. An unreachable second location is
    /// an error.
    pub fn remove_periods(&self, past: &[KeyId], keep: &KeyId) -> Result<Removed, Error> {
        let folder = |id: &KeyId| self.layout.period(id).file_name().map(OsString::from);
        let past: BTreeSet<_> = past.iter().filter_map(folder).collect();
        let keep = folder(keep);
        let mut removed = Removed::default();
        if let Some(second) = &self.layout.second {
            // Missing is not the same as empty here.
            self.disk.list(second)?;
        }
        let roots = std::iter::once(self.layout.backups()).chain(self.layout.second.clone());
        for root in roots {
            for period in self.list(&root)? {
                let name = OsString::from(&period.name);
                if !period.is_dir || !names::is_period(&period.name) || Some(&name) == keep.as_ref()
                {
                    continue;
                }
                let is_past = past.contains(&name);
                let count = match is_past {
                    true => &mut removed.stuck,
                    false => &mut removed.unknown,
                };
                let dir = root.join(name);
                let Ok(items) = self.list(&dir) else {
                    // Somebody else's, or as good as.
                    *count += 1;
                    continue;
                };
                for item in items.iter().filter(|i| !i.is_dir) {
                    // A set-aside recovery still exists. Report it without
                    // extending deletion to files outside the normal names.
                    if item
                        .name
                        .rsplit_once(".damaged-")
                        .is_some_and(|(name, suffix)| {
                            names::is_recovery(name) && names::is_random(suffix)
                        })
                    {
                        *count += 1;
                        continue;
                    }
                    // Also what an interrupted write left behind.
                    let ours = kind(intended(&item.name).unwrap_or(&item.name)).is_some();
                    if ours && !(is_past && self.disk.remove(&dir.join(&item.name)).is_ok()) {
                        *count += 1;
                    }
                }
            }
        }
        Ok(removed)
    }

    /// Our files in the period folders under `root`.
    pub fn backups(&self, root: &Path) -> Result<Vec<Backup>, Error> {
        let mut found = Vec::new();
        // A new local vault may have no backup folder yet. A configured
        // second location that went missing is not proof of an empty vault.
        let periods = if self.layout.second.as_deref() == Some(root) {
            self.disk.list(root)?
        } else {
            self.list(root)?
        };
        for period in periods {
            if !period.is_dir || !names::is_period(&period.name) {
                continue;
            }
            let dir = root.join(&period.name);
            // The parent already named this folder. If it disappears, the
            // rest of the listing is no longer evidence of an empty vault.
            for item in self.disk.list(&dir)? {
                if let Some(kind) = kind(&item.name).filter(|_| !item.is_dir) {
                    let path = dir.join(&item.name);
                    found.push(Backup { path, kind });
                }
            }
        }
        Ok(found)
    }

    /// Whether this period folder already holds a saved backup of `wanted`.
    pub fn backed_up(&self, key_id: &KeyId, wanted: &Hash) -> bool {
        let dir = self.layout.period(key_id);
        let mut names: Vec<(i64, u64, String)> = self
            .list(&dir)
            .unwrap_or_default()
            .into_iter()
            .filter(|i| !i.is_dir)
            .filter_map(|i| parse_backup(&i.name).map(|b| (b.time, b.revision, i.name)))
            .collect();
        // The newest is the likely match.
        names.sort();
        names
            .iter()
            .rev()
            .any(|(.., n)| self.read(&dir.join(n)).is_ok_and(|b| hash(&b) == *wanted))
    }

    /// Applies retention to one folder. `verified` is the backup just written
    /// and read back; without one nothing may be removed. Failures only mean
    /// that a file stays longer.
    pub fn clean(&self, dir: &Path, verified: &Path, now: i64) {
        let Ok(items) = self.list(dir) else { return };
        let names: Vec<String> = items
            .into_iter()
            .filter(|i| !i.is_dir)
            .map(|i| i.name)
            .collect();
        // Left by an interrupted write. Recovery files are left alone.
        let partials = names
            .iter()
            .filter(|n| intended(n).is_some_and(|n| parse_backup(n).is_some()));
        for name in expired(&names, now).iter().chain(partials) {
            let path = dir.join(name);
            if path != verified {
                let _ = self.disk.remove(&path);
            }
        }
    }

    /// Retention on the saving lane can run between listing and reading.
    /// Check the same retention rule again, with the missing name included.
    /// An unavailable period, a missing recovery or a recent file still fails.
    fn retired(&self, source: &Path, now: i64) -> bool {
        let Some(name) = source.file_name().and_then(|n| n.to_str()) else {
            return false;
        };
        let Some(dir) = source.parent() else {
            return false;
        };
        let Ok(items) = self.disk.list(dir) else {
            return false;
        };
        if parse_backup(name).is_none() || items.iter().any(|i| i.name == name) {
            return false;
        }
        let mut names: Vec<_> = items
            .into_iter()
            .filter(|i| !i.is_dir)
            .map(|i| i.name)
            .collect();
        names.push(name.to_owned());
        expired(&names, now).iter().any(|n| n == name)
    }

    fn sync_copy(
        &self,
        source: &Path,
        dir: &Path,
        copy: &Path,
        now: i64,
    ) -> Result<Transfer, Error> {
        let bytes = match self.read_patiently(source, MAX_FILE) {
            Err(DiskError::NotFound) if self.retired(source, now) => return Ok(Transfer::Retired),
            other => other?,
        };
        // Check the period itself even when this copy is already present.
        self.disk.create_child(dir)?;
        let matches = match self.read_patiently(copy, MAX_FILE) {
            Ok(there) => there == bytes,
            Err(DiskError::TooLarge) => false,
            Err(DiskError::NotFound) => {
                self.write_verified(&partial(copy)?, copy, &bytes)?;
                self.read_patiently(copy, MAX_FILE)? == bytes
            }
            Err(e) => return Err(e.into()),
        };
        Ok(if matches {
            Transfer::Verified
        } else {
            Transfer::Different
        })
    }

    /// Copy without deleting anything. The newest available source may be
    /// older than the main file if its local backup failed.
    fn transfer_second(
        &self,
        second: &Path,
        now: i64,
        transferred: &mut Transferred,
    ) -> Result<(), Error> {
        // Never create the location itself: an unplugged drive must not turn
        // into a folder on the local disk.
        self.disk.list(second)?;
        let mut failure = None;
        // Newest verified copy of each folder.
        let mut newest = BTreeMap::new();
        for backup in self.backups(&self.layout.backups())? {
            let (Some(name), Some(period)) = (
                backup.path.file_name(),
                backup.path.parent().and_then(Path::file_name),
            ) else {
                continue;
            };
            let dir = second.join(period);
            let copy = dir.join(name);
            match self.sync_copy(&backup.path, &dir, &copy, now) {
                Ok(Transfer::Verified) => {}
                Ok(Transfer::Retired) => continue,
                Ok(Transfer::Different) => {
                    transferred.differs = transferred.differs.saturating_add(1);
                    transferred.keep_all.insert(dir);
                    continue;
                }
                Err(e) => {
                    if matches!(
                        e,
                        Error::Disk(DiskError::Other(std::io::ErrorKind::StorageFull))
                    ) {
                        // Retention needs proof of the newest backup. A full
                        // drive must not force deletion to make room for it.
                        return Err(e);
                    }
                    // A bad file need not delay its neighbours. An unavailable
                    // destination would just repeat the same timeout for each.
                    self.disk.list(second)?;
                    failure.get_or_insert(e);
                    continue;
                }
            }
            if let BackupKind::Saved(b) = backup.kind {
                let key = (b.time, b.revision);
                let best = newest.entry(dir).or_insert((key, copy.clone()));
                if key >= best.0 {
                    *best = (key, copy);
                }
            }
        }
        if let Some(e) = failure {
            return Err(e);
        }
        transferred.newest = newest
            .into_iter()
            .map(|(dir, (_, path))| (dir, path))
            .collect();
        Ok(())
    }

    /// Transfer standalone backups, returning how many existing copies differ.
    /// With a vault, only sync_current_to_second can authorize retention.
    pub fn sync_second(&self, now: i64) -> Result<u32, Error> {
        let Some(second) = &self.layout.second else {
            return Ok(0);
        };
        let mut transferred = Transferred::default();
        self.transfer_second(second, now, &mut transferred)?;
        if matches!(self.read(&self.layout.state()), Err(DiskError::NotFound))
            && matches!(self.read(&self.layout.main()), Err(DiskError::NotFound))
        {
            transferred.retain(self, now);
        }
        Ok(transferred.differs)
    }

    /// A complete transfer of older files is still useful when today's
    /// local backup failed. Only certify the version actually present after
    /// retention, and leave all reads of the second location on this lane.
    /// Ok(None) means the transfer worked but a pending or newer save
    /// requires its own check before retention or a success timestamp.
    pub fn sync_current_to_second(&self, now: i64) -> Result<Option<VerifiedSecond>, Error> {
        let mut transferred = Transferred::default();
        let result = self.verify_current_second(now, &mut transferred);
        match (result, transferred.differs) {
            (result, 0) => result,
            (Ok(_), n) => Err(Error::SecondDiffers(n)),
            (Err(error), differs) => Err(Error::SecondIncomplete {
                differs,
                disk: match error {
                    Error::Disk(e) => Some(e),
                    _ => None,
                },
            }),
        }
    }

    fn verify_current_second(
        &self,
        now: i64,
        transferred: &mut Transferred,
    ) -> Result<Option<VerifiedSecond>, Error> {
        let second = self.layout.second.as_ref().ok_or(Error::Missing)?;
        let location = self.second_location().ok_or(Error::Missing)?;
        // A save runs on a different lane. A list made for an older version
        // cannot prove anything about the new one, even in the same period.
        let target = |s: &State| (s.vault_id, s.current, s.current_key_id, s.pending);
        let before = self.state_on_disk();
        self.transfer_second(second, now, transferred)?;
        let state = self.state_on_disk()?.ok_or(Error::Missing)?;
        if state.pending.is_some() || before?.as_ref().map(target) != Some(target(&state)) {
            return Ok(None);
        }
        let current = state.current.ok_or(Error::Missing)?;
        let period = self
            .layout
            .period(&state.current_key_id.ok_or(Error::Missing)?);
        let dir = second.join(period.file_name().ok_or(Error::Missing)?);
        let protected = self.matching_backup(&dir, current);
        // The state write can fail along with the backup. An old state
        // and its matching copy must not authorize retention either.
        let main = self.read_patiently(&self.layout.main(), MAX_FILE);
        let latest = self.state_on_disk()?.ok_or(Error::Missing)?;
        if target(&latest) != target(&state) {
            return Ok(None);
        }
        let protected = protected?;
        if hash(&main?) != current.hash {
            return Err(Error::Verify);
        }
        transferred.newest.insert(dir, protected.clone());
        transferred.retain(self, now);
        if hash(&self.read_patiently(&protected, MAX_FILE)?) != current.hash {
            return Err(Error::Verify);
        }
        Ok(Some(VerifiedSecond {
            version: current,
            location,
        }))
    }

    /// A period may have several copies with the same revision. If none
    /// matches, distinguish an unreadable candidate from different content.
    fn matching_backup(&self, dir: &Path, current: Version) -> Result<PathBuf, Error> {
        let mut unread = None;
        for item in self.disk.list(dir)? {
            if item.is_dir
                || !parse_backup(&item.name).is_some_and(|b| b.revision == current.revision)
            {
                continue;
            }
            let path = dir.join(item.name);
            match self.read_patiently(&path, MAX_FILE) {
                Ok(bytes) if hash(&bytes) == current.hash => return Ok(path),
                Ok(_) => {}
                Err(e) => {
                    unread.get_or_insert(e);
                }
            }
        }
        Err(unread.map_or(Error::Verify, Error::Disk))
    }
}
