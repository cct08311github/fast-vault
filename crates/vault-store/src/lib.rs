//! Byte-level storage of the vault: saving, pending swap, backups, drafts and
//! the local state file. It only sees ciphertext and never needs a key.

#![forbid(unsafe_code)]

pub mod backup;
pub mod disk;
pub mod drafts;
#[cfg(any(test, feature = "test-util"))]
pub mod fake;
pub mod files;
pub mod names;
pub mod state;

use std::path::Path;

use sha2::{Digest, Sha256};

use disk::{DirItem, Disk, DiskError};
use names::Layout;
use state::State;

pub type Hash = [u8; 32];
/// Identifies one master password period.
pub type KeyId = [u8; 16];

/// Largest vault, backup or draft that is read or written.
pub const MAX_FILE: u64 = 64 << 20;

pub fn hash(bytes: &[u8]) -> Hash {
    Sha256::digest(bytes).into()
}

/// Carries no path or content.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Error {
    Disk(DiskError),
    Random,
    TooLarge,
    /// What was read back differs from what was written.
    Verify,
    /// Existing files in the second location differed and were left intact.
    SecondDiffers(u32),
    /// The transfer also failed, so the known difference count is a lower bound.
    SecondIncomplete {
        differs: u32,
        disk: Option<DiskError>,
    },
    /// A copy on disk was neither chosen nor listed as unchosen.
    NotCovered,
    /// The named copy or location does not exist.
    Missing,
    /// Neither the record nor the swap could be written, so this does not
    /// count as saved. If the new file could not be taken back, the user is
    /// asked at the next start.
    NotRecorded,
}

impl From<DiskError> for Error {
    fn from(e: DiskError) -> Self {
        Self::Disk(e)
    }
}

/// File work that needs no record and so stays outside the queue: backups, the
/// second location and drafts. A job may hold its own copy and run while the
/// [`Store`] is busy.
#[derive(Clone)]
pub struct Files<'a> {
    disk: &'a dyn Disk,
    pub layout: Layout,
}

/// The single owner of the vault file and its record. Everything that changes
/// them takes `&mut self`, which makes those operations one queue.
pub struct Store<'a> {
    files: Files<'a>,
    /// The newest record. The copy on disk is read only when this is made.
    state: Option<State>,
    /// There is a record, but it could not be read.
    unread: bool,
    unsaved: bool,
    /// The waiting file of a password change that may be swapped in without
    /// asking: written or opened since the last lock.
    confirmed: Option<Hash>,
}

impl<'a> std::ops::Deref for Store<'a> {
    type Target = Files<'a>;

    fn deref(&self) -> &Self::Target {
        &self.files
    }
}

impl<'a> Store<'a> {
    pub fn new(disk: &'a dyn Disk, layout: Layout) -> Self {
        let files = Files::new(disk, layout);
        let state = files.state_on_disk();
        Self {
            unread: state.is_err(),
            state: state.unwrap_or_default(),
            files,
            unsaved: false,
            confirmed: None,
        }
    }

    /// An independent handle for the work outside the queue.
    pub fn files(&self) -> Files<'a> {
        self.files.clone()
    }
}

impl<'a> Files<'a> {
    pub fn new(disk: &'a dyn Disk, layout: Layout) -> Self {
        Self { disk, layout }
    }

    fn read(&self, path: &Path) -> Result<Vec<u8>, DiskError> {
        self.disk.read(path, MAX_FILE)
    }

    /// Outlasts a program that only has a quick look at the file.
    fn read_patiently(&self, path: &Path, max: u64) -> Result<Vec<u8>, DiskError> {
        self.patiently(|| self.disk.read(path, max))
    }

    fn patiently<T>(&self, act: impl Fn() -> Result<T, DiskError>) -> Result<T, DiskError> {
        for _ in 0..5 {
            match act() {
                Err(DiskError::Busy) => self.disk.wait(200),
                done => return done,
            }
        }
        act()
    }

    /// One of the files named by [`Store::startup`] or [`Files::backups`].
    pub fn read_copy(&self, path: &Path) -> Result<Vec<u8>, Error> {
        Ok(self.read(path)?)
    }

    /// A folder that was never created is empty.
    fn list(&self, dir: &Path) -> Result<Vec<DirItem>, DiskError> {
        match self.disk.list(dir) {
            Err(DiskError::NotFound) => Ok(Vec::new()),
            other => other,
        }
    }

    /// Writes through `tmp`, so that `path` only ever names complete content
    /// that has been read back.
    fn write_verified(&self, tmp: &Path, path: &Path, bytes: &[u8]) -> Result<(), Error> {
        match self.disk.create_new(tmp, bytes) {
            // Not ours to remove.
            Err(DiskError::AlreadyExists) => return Err(DiskError::AlreadyExists.into()),
            made => made.inspect_err(|_| {
                let _ = self.disk.remove(tmp);
            })?,
        }
        let written = (|| {
            // Virus scanners look at new files.
            self.patiently(|| self.disk.sync(tmp))?;
            if self.read_patiently(tmp, MAX_FILE)? != bytes {
                return Err(Error::Verify);
            }
            self.patiently(|| self.disk.rename(tmp, path))?;
            Ok(())
        })();
        if let Err(error) = written {
            let _ = self.disk.remove(tmp);
            return Err(error);
        }
        // The temporary name is no longer ours. A failed final sync can
        // only roll back the exact bytes just installed, even for copies
        // without a revision number.
        match self.disk.sync(path) {
            // Somebody is looking at the finished file. The content was
            // synced before, and Windows writes a move through.
            Ok(()) | Err(DiskError::Busy) => Ok(()),
            Err(error) => {
                let _ = self.disk.remove_checked(path, state::Version::of(bytes, 0));
                Err(error.into())
            }
        }
    }
}
