//! The file operations the store needs, so that tests can interrupt each one.

use std::io;
use std::path::Path;

use crate::state::Version;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DiskError {
    NotFound,
    AlreadyExists,
    /// A selected directory redirects to a different location.
    Redirected,
    /// Held by another program (antivirus, sync tool).
    Busy,
    TooLarge,
    Other(io::ErrorKind),
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DirItem {
    pub name: String,
    pub is_dir: bool,
}

/// `Sync` so that work outside the queue can run on another thread.
pub trait Disk: Sync {
    /// Must not follow a link in place of the file.
    fn read(&self, path: &Path, max: u64) -> Result<Vec<u8>, DiskError>;
    /// Creates a file that must not exist yet. In the vault's own folder it is
    /// readable by its owner only; elsewhere, such as on a memory stick, it
    /// gets the rights of its folder. Not durable until `sync`.
    fn create_new(&self, path: &Path, bytes: &[u8]) -> Result<(), DiskError>;
    /// Makes the content and the name of the file durable.
    fn sync(&self, path: &Path) -> Result<(), DiskError>;
    /// Must fail with `AlreadyExists` rather than replace `to`.
    fn rename(&self, from: &Path, to: &Path) -> Result<(), DiskError>;
    /// Moves `from` over `to`; durable once it returns `Ok`.
    fn replace(&self, from: &Path, to: &Path) -> Result<(), DiskError>;
    /// Put a verified waiting file in place. `AlreadyExists` means one of
    /// the copies no longer matches, including files over MAX_FILE. Even with
    /// Some(expected), a missing target may be filled by a non-replacing
    /// rename. A target appearing in the meantime must stay. Platforms with file sharing
    /// controls should keep the checked files open through the move.
    fn replace_checked(
        &self,
        from: &Path,
        to: &Path,
        expected: Option<Version>,
        new: crate::Hash,
    ) -> Result<(), DiskError> {
        match self.read(from, crate::MAX_FILE) {
            Ok(bytes) if crate::hash(&bytes) == new => {}
            Ok(_) | Err(DiskError::NotFound | DiskError::TooLarge) => {
                return Err(DiskError::AlreadyExists);
            }
            Err(e) => return Err(e),
        }
        match self.read(to, crate::MAX_FILE) {
            Ok(bytes) if Some(crate::hash(&bytes)) == expected.map(|v| v.hash) => {
                self.replace(from, to)
            }
            Ok(_) | Err(DiskError::TooLarge) => Err(DiskError::AlreadyExists),
            Err(DiskError::NotFound) => move_into_empty(self, from, to),
            Err(e) => Err(e),
        }
    }
    fn remove(&self, path: &Path) -> Result<(), DiskError>;
    /// Only retire the expected content. Return NotFound when the name is
    /// gone: a waiting file may have moved into place already. Platforms
    /// with file sharing controls keep the checked file open until removal.
    fn remove_checked(&self, path: &Path, version: Version) -> Result<(), DiskError> {
        if crate::hash(&self.read(path, crate::MAX_FILE)?) != version.hash {
            return Err(DiskError::AlreadyExists);
        }
        self.remove(path)
    }
    fn list(&self, dir: &Path) -> Result<Vec<DirItem>, DiskError>;
    /// Inspect the selected directory itself before using its children.
    fn check_location(&self, dir: &Path) -> Result<(), DiskError> {
        self.list(dir).map(|_| ())
    }
    /// Creates the folder and its parents; `Ok` if it already exists.
    fn create_dir(&self, path: &Path) -> Result<(), DiskError>;
    /// Make a period inside a mounted location, never the location itself.
    fn create_child(&self, path: &Path) -> Result<(), DiskError>;
    /// Pause before trying an occupied file again.
    fn wait(&self, millis: u64);
}

// A retry after the name has changed must never try to move the same source
// twice. An unconfirmed flush leaves the save waiting for startup to verify.
fn move_into_empty(disk: &(impl Disk + ?Sized), from: &Path, to: &Path) -> Result<(), DiskError> {
    disk.rename(from, to)?;
    for _ in 0..5 {
        match disk.sync(to) {
            Err(DiskError::Busy) => disk.wait(200),
            done => return done,
        }
    }
    match disk.sync(to) {
        Err(DiskError::Busy) => Err(DiskError::Other(io::ErrorKind::ResourceBusy)),
        done => done,
    }
}

#[test]
fn a_busy_flush_retries_only_the_new_name() {
    use crate::fake::FakeDisk;
    let (from, to) = (Path::new("/r/pending"), Path::new("/r/main"));
    for release in [true, false] {
        let disk = FakeDisk::new();
        disk.put(from, b"saved");
        disk.set_closed(to, true);
        if release {
            disk.release_after(2);
        }
        let result = move_into_empty(&disk, from, to);
        if release {
            assert_eq!(result, Ok(()));
        } else {
            assert_eq!(result, Err(DiskError::Other(io::ErrorKind::ResourceBusy)));
        }
        assert!(disk.get(from).is_none());
        assert_eq!(disk.get(to).unwrap(), b"saved");
    }
}

/// For development and tests only. It keeps none of the promises about links
/// and permissions, and its `rename` relies on there being one writer. The
/// product uses `vault-win`, which implements [`Disk`] with `MoveFileExW`.
#[cfg(any(test, feature = "test-util"))]
pub struct RealDisk;

impl From<io::Error> for DiskError {
    fn from(e: io::Error) -> Self {
        // ERROR_SHARING_VIOLATION and ERROR_LOCK_VIOLATION.
        if cfg!(windows) && matches!(e.raw_os_error(), Some(32 | 33)) {
            return Self::Busy;
        }
        match e.kind() {
            io::ErrorKind::NotFound => Self::NotFound,
            io::ErrorKind::AlreadyExists => Self::AlreadyExists,
            io::ErrorKind::ResourceBusy => Self::Busy,
            kind => Self::Other(kind),
        }
    }
}

#[cfg(any(test, feature = "test-util"))]
fn sync_parent(path: &Path) -> io::Result<()> {
    #[cfg(unix)]
    if let Some(parent) = path.parent() {
        std::fs::File::open(parent)?.sync_all()?;
    }
    #[cfg(not(unix))]
    let _ = path;
    Ok(())
}

#[cfg(any(test, feature = "test-util"))]
impl Disk for RealDisk {
    fn create_child(&self, path: &Path) -> Result<(), DiskError> {
        match std::fs::create_dir(path) {
            Err(e) if e.kind() == io::ErrorKind::AlreadyExists && path.is_dir() => Ok(()),
            result => result.map_err(Into::into),
        }
    }

    fn read(&self, path: &Path, max: u64) -> Result<Vec<u8>, DiskError> {
        use std::io::Read;
        let file = std::fs::File::open(path)?;
        let len = file.metadata()?.len();
        if len > max {
            return Err(DiskError::TooLarge);
        }
        let mut out = Vec::with_capacity(usize::try_from(len).map_err(|_| DiskError::TooLarge)?);
        // The file may grow while it is read, so the cap applies here too.
        file.take(max.saturating_add(1)).read_to_end(&mut out)?;
        if out.len() as u64 > max {
            return Err(DiskError::TooLarge);
        }
        Ok(out)
    }

    fn create_new(&self, path: &Path, bytes: &[u8]) -> Result<(), DiskError> {
        use std::io::Write;
        let mut file = std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(path)?;
        Ok(file.write_all(bytes)?)
    }

    fn sync(&self, path: &Path) -> Result<(), DiskError> {
        // Windows can only flush a handle opened for writing.
        std::fs::OpenOptions::new()
            .write(true)
            .open(path)?
            .sync_all()?;
        Ok(sync_parent(path)?)
    }

    fn rename(&self, from: &Path, to: &Path) -> Result<(), DiskError> {
        match std::fs::symlink_metadata(to) {
            Ok(_) => Err(DiskError::AlreadyExists),
            Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(std::fs::rename(from, to)?),
            Err(e) => Err(e.into()),
        }
    }

    fn replace(&self, from: &Path, to: &Path) -> Result<(), DiskError> {
        std::fs::rename(from, to)?;
        Ok(sync_parent(to)?)
    }

    fn remove(&self, path: &Path) -> Result<(), DiskError> {
        Ok(std::fs::remove_file(path)?)
    }

    fn list(&self, dir: &Path) -> Result<Vec<DirItem>, DiskError> {
        let mut out = Vec::new();
        for entry in std::fs::read_dir(dir)? {
            let entry = entry?;
            // Our own names are ASCII, so anything else is not ours.
            if let Ok(name) = entry.file_name().into_string() {
                let is_dir = entry.file_type()?.is_dir();
                out.push(DirItem { name, is_dir });
            }
        }
        Ok(out)
    }

    fn create_dir(&self, path: &Path) -> Result<(), DiskError> {
        Ok(std::fs::create_dir_all(path)?)
    }

    fn wait(&self, millis: u64) {
        std::thread::sleep(std::time::Duration::from_millis(millis));
    }
}
