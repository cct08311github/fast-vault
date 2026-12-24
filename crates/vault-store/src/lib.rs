//! Byte-level storage of the vault: saving, pending swap, backups, drafts and
//! the local state file. It only sees ciphertext and never needs a key.

#![forbid(unsafe_code)]

pub mod backup;
pub mod disk;
pub mod drafts;
#[cfg(any(test, feature = "test-util"))]
pub mod fake;
pub mod names;
pub mod state;

use std::path::Path;

use sha2::{Digest, Sha256};

use disk::{DirItem, Disk, DiskError};
use names::Layout;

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
    /// A copy on disk was neither chosen nor listed as unchosen.
    NotCovered,
    /// The named copy or location does not exist.
    Missing,
}

impl From<DiskError> for Error {
    fn from(e: DiskError) -> Self {
        Self::Disk(e)
    }
}

pub struct Store<'a> {
    disk: &'a dyn Disk,
    pub layout: Layout,
}

impl<'a> Store<'a> {
    pub fn new(disk: &'a dyn Disk, layout: Layout) -> Self {
        Self { disk, layout }
    }

    fn read(&self, path: &Path) -> Result<Vec<u8>, DiskError> {
        self.disk.read(path, MAX_FILE)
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
        let written = (|| {
            self.disk.create_new(tmp, bytes)?;
            self.disk.sync(tmp)?;
            if self.read(tmp)? != bytes {
                return Err(Error::Verify);
            }
            self.disk.rename(tmp, path)?;
            self.disk.sync(path).inspect_err(|_| {
                let _ = self.disk.remove(path);
            })?;
            Ok(())
        })();
        if written.is_err() {
            let _ = self.disk.remove(tmp);
        }
        written
    }
}
