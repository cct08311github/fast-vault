//! In-memory disk with a crash model.
//!
//! File content is volatile until `sync`. Creating, renaming and removing a
//! name is volatile until the file is synced; a crash may keep any of those
//! changes and lose the others. `replace` is durable.

use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, MutexGuard};

use crate::disk::{DirItem, Disk, DiskError};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CrashMode {
    Before,
    /// The operation is left half done.
    Partial,
    After,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Content {
    /// Only what was synced.
    Durable,
    Current,
    /// Unsynced content is cut in half.
    Torn,
}

/// One state that may survive a crash: which unsynced name changes are kept
/// (bit per change) and what is in the files.
#[derive(Debug, Clone, Copy)]
pub struct Variant {
    pub names: u64,
    pub content: Content,
}

#[derive(Clone, Default)]
struct Node {
    current: Vec<u8>,
    durable: Vec<u8>,
}

#[derive(Clone)]
enum Change {
    Create(usize, PathBuf),
    Rename(usize, PathBuf, PathBuf),
    Remove(usize, PathBuf),
}

impl Change {
    fn id(&self) -> usize {
        match self {
            Self::Create(id, _) | Self::Rename(id, ..) | Self::Remove(id, _) => *id,
        }
    }

    fn apply(&self, names: &mut BTreeMap<PathBuf, usize>) {
        match self {
            Self::Create(id, path) => {
                names.insert(path.clone(), *id);
            }
            Self::Rename(id, from, to) => {
                if names.get(from) == Some(id) {
                    names.remove(from);
                }
                names.insert(to.clone(), *id);
            }
            Self::Remove(id, path) => {
                if names.get(path) == Some(id) {
                    names.remove(path);
                }
            }
        }
    }
}

type ReadAction = Box<dyn FnOnce(&FakeDisk, &Path) + Send>;

struct ReadEvent {
    matches: Box<dyn Fn(&Path) -> bool + Send>,
    run: ReadAction,
}

#[derive(Default)]
struct Inner {
    nodes: Vec<Node>,
    names: BTreeMap<PathBuf, usize>,
    durable: BTreeMap<PathBuf, usize>,
    pending: Vec<Change>,
    dirs: BTreeSet<PathBuf>,
    ops: u64,
    crash_at: Option<(u64, CrashMode)>,
    crashed: bool,
    /// Another program's write, made before the given operation.
    meddle: Option<(u64, PathBuf, Vec<u8>)>,
    before_read: Option<ReadEvent>,
    missing_on_list: Option<PathBuf>,
    busy: BTreeSet<PathBuf>,
    closed: BTreeSet<PathBuf>,
    offline: Vec<PathBuf>,
    read_only: Vec<PathBuf>,
    fail_sync: bool,
    /// Nothing directly in this folder can be removed.
    keeps: Option<PathBuf>,
    full: bool,
    /// Occupied files are let go after so many waits.
    release: Option<u32>,
}

#[derive(Default)]
pub struct FakeDisk(Arc<Mutex<Inner>>);

fn dead() -> DiskError {
    DiskError::Other(std::io::ErrorKind::BrokenPipe)
}

impl Inner {
    fn reachable(&self, path: &Path) -> Result<(), DiskError> {
        if self.crashed {
            return Err(dead());
        }
        if self.offline.iter().any(|p| path.starts_with(p)) {
            return Err(DiskError::Other(std::io::ErrorKind::NotConnected));
        }
        Ok(())
    }

    fn writable(&self, path: &Path) -> Result<(), DiskError> {
        self.reachable(path)?;
        if self.read_only.iter().any(|p| path.starts_with(p)) {
            return Err(DiskError::Other(std::io::ErrorKind::PermissionDenied));
        }
        Ok(())
    }

    fn unoccupied(&self, path: &Path) -> Result<(), DiskError> {
        if self.busy.contains(path) {
            return Err(DiskError::Busy);
        }
        Ok(())
    }

    /// Counts a changing operation and says how it is to be cut short.
    fn step(&mut self) -> Result<Option<CrashMode>, DiskError> {
        let n = self.ops;
        self.ops += 1;
        if let Some((_, path, bytes)) = self.meddle.take_if(|m| m.0 == n) {
            self.write_durably(&path, &bytes);
        }
        match self.crash_at {
            Some((at, mode)) if at == n => {
                self.crashed = true;
                if mode == CrashMode::Before {
                    return Err(dead());
                }
                Ok(Some(mode))
            }
            _ => Ok(None),
        }
    }

    fn write_durably(&mut self, path: &Path, bytes: &[u8]) {
        let id = self.nodes.len();
        self.nodes.push(Node {
            current: bytes.to_vec(),
            durable: bytes.to_vec(),
        });
        for dir in path.ancestors().skip(1) {
            self.dirs.insert(dir.into());
        }
        self.names.insert(path.into(), id);
        self.durable.insert(path.into(), id);
    }

    fn lookup(&self, path: &Path) -> Result<usize, DiskError> {
        self.names.get(path).copied().ok_or(DiskError::NotFound)
    }

    fn change(&mut self, change: Change) {
        change.apply(&mut self.names);
        self.pending.push(change);
    }

    fn parent_exists(&self, path: &Path) -> Result<(), DiskError> {
        match path.parent() {
            Some(p) if self.dirs.contains(p) => Ok(()),
            _ => Err(DiskError::NotFound),
        }
    }
}

fn finish(cut: Option<CrashMode>) -> Result<(), DiskError> {
    match cut {
        None => Ok(()),
        Some(_) => Err(dead()),
    }
}

impl FakeDisk {
    pub fn new() -> Self {
        Self::default()
    }

    fn lock(&self) -> MutexGuard<'_, Inner> {
        self.0.lock().unwrap_or_else(|e| e.into_inner())
    }

    /// Crash at the `n`th changing operation counted from now.
    pub fn crash_at(&self, n: u64, mode: CrashMode) {
        let mut d = self.lock();
        d.crash_at = Some((d.ops + n, mode));
    }

    pub fn crashed(&self) -> bool {
        self.lock().crashed
    }

    pub fn set_busy(&self, path: &Path, busy: bool) {
        let mut d = self.lock();
        if busy {
            d.busy.insert(path.into());
        } else {
            d.busy.remove(path);
        }
    }

    /// Not even reading works while this is on.
    pub fn set_closed(&self, path: &Path, closed: bool) {
        self.set_busy(path, closed);
        let mut d = self.lock();
        if closed {
            d.closed.insert(path.into());
        } else {
            d.closed.remove(path);
        }
    }

    pub fn set_offline(&self, root: &Path, offline: bool) {
        let mut d = self.lock();
        d.offline.retain(|p| p != root);
        if offline {
            d.offline.push(root.into());
        }
    }

    pub fn set_read_only(&self, root: &Path, read_only: bool) {
        let mut d = self.lock();
        d.read_only.retain(|p| p != root);
        if read_only {
            d.read_only.push(root.into());
        }
    }

    /// A directory observed in its parent disappears before its own listing.
    pub fn miss_next_list(&self, dir: &Path) {
        self.lock().missing_on_list = Some(dir.into());
    }

    pub fn set_fail_sync(&self, fail: bool) {
        self.lock().fail_sync = fail;
    }

    pub fn set_keeps(&self, dir: &Path) {
        self.lock().keeps = Some(dir.into());
    }

    /// Whoever holds a file lets go of it during the `n`th wait from now.
    pub fn release_after(&self, n: u32) {
        self.lock().release = Some(n);
    }

    pub fn set_full(&self, full: bool) {
        self.lock().full = full;
    }

    pub fn get(&self, path: &Path) -> Option<Vec<u8>> {
        let d = self.lock();
        d.names
            .get(path)
            .and_then(|&id| d.nodes.get(id))
            .map(|n| n.current.clone())
    }

    /// Writes a file as another program would, durably.
    pub fn put(&self, path: &Path, bytes: &[u8]) {
        self.lock().write_durably(path, bytes);
    }

    /// Does the same just before the `n`th changing operation from now.
    pub fn put_at(&self, n: u64, path: &Path, bytes: &[u8]) {
        let mut d = self.lock();
        d.meddle = Some((d.ops + n, path.into(), bytes.to_vec()));
    }

    /// Whether a scheduled external write has yet to occur.
    pub fn put_pending(&self) -> bool {
        self.lock().meddle.is_some()
    }

    /// Interleave another operation just before the next matching read.
    pub fn before_read(
        &self,
        matches: impl Fn(&Path) -> bool + Send + 'static,
        run: impl FnOnce(&FakeDisk, &Path) + Send + 'static,
    ) {
        self.lock().before_read = Some(ReadEvent {
            matches: Box::new(matches),
            run: Box::new(run),
        });
    }

    /// Simulate a scanner holding the installed file, not its predecessor.
    pub fn close_after_move(&self, from: PathBuf, to: PathBuf) {
        self.before_read(
            move |p| p == to,
            move |disk, path| {
                if disk.get(&from).is_none() {
                    disk.set_closed(path, true);
                } else {
                    disk.close_after_move(from, path.to_owned());
                }
            },
        );
    }

    pub fn delete(&self, path: &Path) {
        let mut d = self.lock();
        d.names.remove(path);
        d.durable.remove(path);
    }

    pub fn files(&self) -> Vec<PathBuf> {
        self.lock().names.keys().cloned().collect()
    }

    /// The states that may survive if the machine stops now.
    pub fn variants(&self) -> Vec<Variant> {
        let n = self.lock().pending.len().min(63);
        let all = (1u64 << n) - 1;
        let masks: BTreeSet<u64> = if n <= 5 {
            (0..=all).collect()
        } else {
            (0..n)
                .flat_map(|i| [1u64 << i, all & !(1u64 << i)])
                .chain([0, all])
                .collect()
        };
        let contents = [Content::Durable, Content::Current, Content::Torn];
        masks
            .into_iter()
            .flat_map(|names| contents.map(|content| Variant { names, content }))
            .collect()
    }

    /// A new disk holding what survived; injected faults are gone.
    pub fn reboot(&self, v: Variant) -> Self {
        let d = self.lock();
        let mut names = d.durable.clone();
        for (i, change) in d.pending.iter().enumerate() {
            if i >= 63 || v.names & (1 << i) != 0 {
                change.apply(&mut names);
            }
        }
        let nodes = d
            .nodes
            .iter()
            .map(|n| {
                let bytes = match v.content {
                    Content::Durable => n.durable.clone(),
                    Content::Torn if n.current != n.durable => n
                        .current
                        .iter()
                        .take(n.current.len() / 2)
                        .copied()
                        .collect(),
                    Content::Current | Content::Torn => n.current.clone(),
                };
                Node {
                    current: bytes.clone(),
                    durable: bytes,
                }
            })
            .collect();
        Self(Arc::new(Mutex::new(Inner {
            nodes,
            durable: names.clone(),
            names,
            dirs: d.dirs.clone(),
            ..Inner::default()
        })))
    }
}

impl FakeDisk {
    fn move_over(
        &self,
        from: &Path,
        to: &Path,
        check: Option<(Option<crate::Hash>, crate::Hash)>,
    ) -> Result<(), DiskError> {
        let mut d = self.lock();
        d.writable(from)?;
        d.writable(to)?;
        d.unoccupied(from)?;
        d.unoccupied(to)?;
        let cut = d.step()?;
        let id = match d.lookup(from) {
            Err(DiskError::NotFound) if check.is_some() => return Err(DiskError::AlreadyExists),
            result => result?,
        };
        if let Some((expected, new)) = check {
            if d.closed.contains(from) || d.closed.contains(to) {
                return Err(DiskError::Busy);
            }
            let matches = |id: usize, wanted| {
                let bytes = &d.nodes[id].current;
                bytes.len() as u64 <= crate::MAX_FILE && Some(crate::hash(bytes)) == wanted
            };
            if !matches(id, Some(new)) || d.lookup(to).is_ok_and(|i| !matches(i, expected)) {
                return Err(DiskError::AlreadyExists);
            }
        }
        if cut == Some(CrashMode::Partial) {
            // The old target is gone, the source is not moved yet.
            d.names.remove(to);
            d.durable.remove(to);
            return Err(dead());
        }
        d.names.remove(from);
        d.names.insert(to.into(), id);
        d.pending.retain(|c| c.id() != id);
        d.durable.retain(|p, v| *v != id && p != to);
        d.durable.insert(to.into(), id);
        finish(cut)
    }
}

impl Disk for FakeDisk {
    fn read(&self, path: &Path, max: u64) -> Result<Vec<u8>, DiskError> {
        let event = self.lock().before_read.take_if(|e| (e.matches)(path));
        if let Some(event) = event {
            (event.run)(self, path);
        }
        let d = self.lock();
        d.reachable(path)?;
        let id = d.lookup(path)?;
        if d.closed.contains(path) {
            return Err(DiskError::Busy);
        }
        let node = d.nodes.get(id).ok_or(DiskError::NotFound)?;
        if node.current.len() as u64 > max {
            return Err(DiskError::TooLarge);
        }
        Ok(node.current.clone())
    }

    fn create_new(&self, path: &Path, bytes: &[u8]) -> Result<(), DiskError> {
        let mut d = self.lock();
        d.writable(path)?;
        d.parent_exists(path)?;
        if d.names.contains_key(path) {
            return Err(DiskError::AlreadyExists);
        }
        let cut = d.step()?;
        let full = d.full;
        let keep = if full || cut == Some(CrashMode::Partial) {
            bytes.len() / 2
        } else {
            bytes.len()
        };
        let id = d.nodes.len();
        d.nodes.push(Node {
            current: bytes.iter().take(keep).copied().collect(),
            durable: Vec::new(),
        });
        d.change(Change::Create(id, path.into()));
        if full {
            return Err(DiskError::Other(std::io::ErrorKind::StorageFull));
        }
        finish(cut)
    }

    fn sync(&self, path: &Path) -> Result<(), DiskError> {
        let mut d = self.lock();
        d.writable(path)?;
        let id = d.lookup(path)?;
        if d.closed.contains(path) {
            return Err(DiskError::Busy);
        }
        let cut = d.step()?;
        if cut == Some(CrashMode::Partial) {
            return Err(dead());
        }
        if d.fail_sync {
            return Err(DiskError::Other(std::io::ErrorKind::Other));
        }
        if let Some(node) = d.nodes.get_mut(id) {
            node.durable = node.current.clone();
        }
        d.pending.retain(|c| c.id() != id);
        d.durable.retain(|_, v| *v != id);
        d.durable.insert(path.into(), id);
        finish(cut)
    }

    fn rename(&self, from: &Path, to: &Path) -> Result<(), DiskError> {
        let mut d = self.lock();
        d.writable(from)?;
        d.writable(to)?;
        d.unoccupied(from)?;
        let cut = d.step()?;
        let id = d.lookup(from)?;
        if d.names.contains_key(to) {
            return Err(DiskError::AlreadyExists);
        }
        d.change(Change::Rename(id, from.into(), to.into()));
        finish(cut)
    }

    fn replace(&self, from: &Path, to: &Path) -> Result<(), DiskError> {
        self.move_over(from, to, None)
    }

    fn replace_checked(
        &self,
        from: &Path,
        to: &Path,
        expected: Option<crate::state::Version>,
        new: crate::Hash,
    ) -> Result<(), DiskError> {
        self.move_over(from, to, Some((expected.map(|v| v.hash), new)))
    }

    fn remove(&self, path: &Path) -> Result<(), DiskError> {
        let mut d = self.lock();
        d.writable(path)?;
        let id = d.lookup(path)?;
        d.unoccupied(path)?;
        if d.keeps.is_some() && d.keeps.as_deref() == path.parent() {
            return Err(DiskError::Busy);
        }
        let cut = d.step()?;
        d.change(Change::Remove(id, path.into()));
        finish(cut)
    }

    fn list(&self, dir: &Path) -> Result<Vec<DirItem>, DiskError> {
        let mut d = self.lock();
        d.reachable(dir)?;
        if d.missing_on_list.take_if(|p| p == dir).is_some() || !d.dirs.contains(dir) {
            return Err(DiskError::NotFound);
        }
        let inside = |p: &&PathBuf| p.parent() == Some(dir);
        let item = |p: &PathBuf, is_dir| {
            let name = p.file_name()?.to_str()?.to_owned();
            Some(DirItem { name, is_dir })
        };
        let files = d.names.keys().filter(inside).filter_map(|p| item(p, false));
        let dirs = d.dirs.iter().filter(inside).filter_map(|p| item(p, true));
        Ok(files.chain(dirs).collect())
    }

    fn create_dir(&self, path: &Path) -> Result<(), DiskError> {
        let mut d = self.lock();
        d.reachable(path)?;
        if d.dirs.contains(path) {
            return Ok(());
        }
        d.writable(path)?;
        let cut = d.step()?;
        // Folders are taken to survive: losing one only loses files that were
        // never synced, which the name changes already cover.
        for dir in path.ancestors() {
            d.dirs.insert(dir.into());
        }
        finish(cut)
    }

    fn create_child(&self, path: &Path) -> Result<(), DiskError> {
        self.lock().parent_exists(path)?;
        self.create_dir(path)
    }

    fn wait(&self, _millis: u64) {
        let mut d = self.lock();
        d.release = d.release.map(|n| n.saturating_sub(1));
        if d.release.take_if(|n| *n == 0).is_some() {
            d.busy.clear();
            d.closed.clear();
        }
    }
}
