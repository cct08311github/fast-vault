//! Files on Windows (design 7.1): private from the moment they exist, a file or
//! folder of ours never being a link, and never replaced unless asked to.

use std::fs::{self, File, Metadata, OpenOptions};
use std::io::{self, Read, Write};
use std::os::windows::fs::{MetadataExt, OpenOptionsExt};
use std::os::windows::io::{FromRawHandle, OwnedHandle};
use std::path::{Path, PathBuf};
use std::ptr::null_mut;
use std::time::Duration;

use vault_store::disk::{DirItem, Disk, DiskError};
use windows_sys::Win32::Foundation::{
    ERROR_ACCESS_DENIED, ERROR_ALREADY_EXISTS, ERROR_FILE_EXISTS, ERROR_LOCK_VIOLATION,
    ERROR_SHARING_VIOLATION, ERROR_USER_MAPPED_FILE, GENERIC_WRITE, INVALID_HANDLE_VALUE,
};
use windows_sys::Win32::Storage::FileSystem::{
    CREATE_NEW, CreateDirectoryW, CreateFileW, DELETE, FILE_ATTRIBUTE_NORMAL,
    FILE_ATTRIBUTE_REPARSE_POINT, FILE_FLAG_OPEN_REPARSE_POINT, FILE_SHARE_DELETE, FILE_SHARE_READ,
    FILE_SHARE_WRITE, MOVEFILE_REPLACE_EXISTING, MOVEFILE_WRITE_THROUGH, MoveFileExW,
};

use crate::rights::Descriptor;
use crate::{ok, wide};

/// How often, and how long apart in milliseconds, a new file that a virus
/// scanner is looking at is tried again.
const TRIES: u32 = 20;
const PAUSE: u64 = 50;

pub struct WinDisk {
    /// The vault's own folder. Everything in it is made private. Elsewhere
    /// files get the rights of their folder: this user's own rights would
    /// lock a memory stick against the computer that replaces this one, and
    /// a share against the account it is used with. All of it is encrypted.
    root: PathBuf,
}

fn is(e: &io::Error, codes: &[u32]) -> bool {
    let code = e.raw_os_error().and_then(|c| u32::try_from(c).ok());
    code.is_some_and(|c| codes.contains(&c))
}

fn occupied(e: &io::Error) -> bool {
    let codes = [
        ERROR_SHARING_VIOLATION,
        ERROR_LOCK_VIOLATION,
        ERROR_USER_MAPPED_FILE,
    ];
    is(e, &codes)
}

/// To be called by name: handed over as it is, it would note its own place.
#[track_caller]
fn told(e: io::Error) -> DiskError {
    match e.kind() {
        _ if occupied(&e) => DiskError::Busy,
        _ if is(&e, &[ERROR_ALREADY_EXISTS, ERROR_FILE_EXISTS]) => DiskError::AlreadyExists,
        io::ErrorKind::NotFound => DiskError::NotFound,
        kind => {
            // The number of Windows goes no further than here.
            fast_log::error("Disk", &e);
            DiskError::Other(kind)
        }
    }
}

/// Moving over or away a file that somebody has open is reported as "access
/// denied", just like missing rights.
#[track_caller]
fn told_of_move(e: io::Error, paths: &[&Path]) -> DiskError {
    match is(&e, &[ERROR_ACCESS_DENIED]) {
        true if paths.iter().any(|p| refused(p)) => {
            fast_log::error("Disk", &e);
            DiskError::Other(io::ErrorKind::PermissionDenied)
        }
        true => DiskError::Busy,
        false => told(e),
    }
}

/// Whether the file could not be moved away even with nobody using it.
fn refused(path: &Path) -> bool {
    let read_only = fs::symlink_metadata(path).is_ok_and(|m| m.permissions().readonly());
    let opened = OpenOptions::new()
        .access_mode(DELETE)
        .share_mode(FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE)
        .custom_flags(FILE_FLAG_OPEN_REPARSE_POINT)
        .open(path);
    read_only || opened.is_err_and(|e| is(&e, &[ERROR_ACCESS_DENIED]))
}

fn patiently(mut act: impl FnMut() -> io::Result<()>) -> io::Result<()> {
    for _ in 1..TRIES {
        match act() {
            Err(e) if occupied(&e) || is(&e, &[ERROR_ACCESS_DENIED]) => {
                std::thread::sleep(Duration::from_millis(PAUSE));
            }
            done => return done,
        }
    }
    act()
}

fn no_link(about: &Metadata) -> io::Result<()> {
    if about.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT != 0 {
        return Err(io::ErrorKind::PermissionDenied.into());
    }
    Ok(())
}

/// Opens a file; others may read or move it meanwhile, but not write. One of
/// `ours` may be no link. Elsewhere it may: that is also how a folder that is
/// kept in the cloud marks its files.
fn open(path: &Path, write: bool, ours: bool) -> io::Result<(File, Metadata)> {
    let mut how = OpenOptions::new();
    how.read(!write)
        .write(write)
        .share_mode(FILE_SHARE_READ | FILE_SHARE_DELETE);
    if ours {
        how.custom_flags(FILE_FLAG_OPEN_REPARSE_POINT);
    }
    let file = how.open(path)?;
    let about = file.metadata()?;
    if ours {
        no_link(&about)?;
    }
    Ok((file, about))
}

fn move_file(from: &Path, to: &Path, flags: u32) -> io::Result<()> {
    let (from, to) = (wide(from), wide(to));
    // SAFETY: both texts end in zero and live through the call.
    ok(unsafe { MoveFileExW(from.as_ptr(), to.as_ptr(), flags | MOVEFILE_WRITE_THROUGH) })
}

impl WinDisk {
    pub fn new(root: PathBuf) -> Self {
        Self { root }
    }

    fn is_ours(&self, path: &Path) -> bool {
        path.starts_with(&self.root)
    }

    fn create(path: &Path, private: bool) -> io::Result<File> {
        let descriptor = private.then(|| Descriptor::private(false)).transpose()?;
        let attributes = descriptor.as_ref().map(Descriptor::attributes);
        let name = wide(path);
        // SAFETY: the name ends in zero; the attributes, if any, and the
        // descriptor they point to live through the call.
        let handle = unsafe {
            CreateFileW(
                name.as_ptr(),
                GENERIC_WRITE,
                0,
                attributes.as_ref().map_or(std::ptr::null(), |a| a),
                CREATE_NEW,
                FILE_ATTRIBUTE_NORMAL | FILE_FLAG_OPEN_REPARSE_POINT,
                null_mut(),
            )
        };
        if handle == INVALID_HANDLE_VALUE {
            return Err(io::Error::last_os_error());
        }
        // SAFETY: a new handle that nobody else has.
        Ok(unsafe { OwnedHandle::from_raw_handle(handle) }.into())
    }

    fn create_private_dir(path: &Path) -> io::Result<()> {
        let descriptor = Descriptor::private(true)?;
        let attributes = descriptor.attributes();
        let name = wide(path);
        // SAFETY: as in `create`.
        ok(unsafe { CreateDirectoryW(name.as_ptr(), &attributes) })
    }

    fn make_dir(&self, path: &Path) -> io::Result<()> {
        if !self.is_ours(path) {
            return fs::create_dir_all(path);
        }
        if let Some(parent) = path.parent() {
            if path == self.root {
                fs::create_dir_all(parent)?;
            } else {
                self.make_dir(parent)?;
            }
        }
        Self::make_child(path, true)
    }

    fn check_directory(path: &Path, private: bool) -> io::Result<()> {
        let info = fs::symlink_metadata(path)?;
        if private {
            no_link(&info)?;
        }
        // Non-redirecting cloud placeholders can still be directories.
        // A junction or directory symlink must never stand in for a period.
        if !info.is_dir() {
            return Err(io::ErrorKind::PermissionDenied.into());
        }
        Ok(())
    }

    fn make_child(path: &Path, private: bool) -> io::Result<()> {
        if !private {
            match Self::check_directory(path, false) {
                Err(e) if e.kind() == io::ErrorKind::NotFound => {}
                result => return result,
            }
        }
        let made = if private {
            Self::create_private_dir(path)
        } else {
            fs::create_dir(path)
        };
        match made {
            Err(e) if is(&e, &[ERROR_ALREADY_EXISTS]) => Self::check_directory(path, private),
            made => made,
        }
    }
}

impl WinDisk {
    fn read_held(&self, path: &Path, max: u64) -> Result<(File, Vec<u8>), DiskError> {
        let (file, about) = open(path, false, self.is_ours(path)).map_err(|e| told(e))?;
        if about.len() > max {
            return Err(DiskError::TooLarge);
        }
        let mut bytes = Vec::with_capacity(usize::try_from(about.len()).unwrap_or(0));
        (&file)
            .take(max.saturating_add(1))
            .read_to_end(&mut bytes)
            .map_err(|e| told(e))?;
        if bytes.len() as u64 > max {
            return Err(DiskError::TooLarge);
        }
        Ok((file, bytes))
    }
}

impl Disk for WinDisk {
    fn read(&self, path: &Path, max: u64) -> Result<Vec<u8>, DiskError> {
        self.read_held(path, max).map(|(_, bytes)| bytes)
    }

    fn replace_checked(
        &self,
        from: &Path,
        to: &Path,
        expected: Option<vault_store::Hash>,
        new: vault_store::Hash,
    ) -> Result<(), DiskError> {
        // Keep the source read-only through the move. MoveFileExW can
        // refuse to replace an open destination, even with shared delete.
        // Check that file last and release it immediately before the move.
        // This is not an atomic comparison against an outside rename.
        let checked = |path: &Path, wanted: Option<vault_store::Hash>| {
            let (file, bytes) =
                self.read_held(path, vault_store::MAX_FILE)
                    .map_err(|e| match e {
                        DiskError::TooLarge => DiskError::AlreadyExists,
                        _ => e,
                    })?;
            if Some(vault_store::hash(&bytes)) != wanted {
                return Err(DiskError::AlreadyExists);
            }
            Ok(file)
        };
        let _source = checked(from, Some(new)).map_err(|e| match e {
            DiskError::NotFound => DiskError::AlreadyExists,
            _ => e,
        })?;
        match checked(to, expected) {
            Ok(target) => {
                drop(target);
                self.replace(from, to)
            }
            Err(DiskError::NotFound) => self.rename(from, to),
            Err(e) => Err(e),
        }
    }

    fn create_new(&self, path: &Path, bytes: &[u8]) -> Result<(), DiskError> {
        let written = Self::create(path, self.is_ours(path))
            .map_err(|e| told(e))?
            .write_all(bytes);
        written.map_err(|e| {
            let _ = fs::remove_file(path);
            told(e)
        })
    }

    fn sync(&self, path: &Path) -> Result<(), DiskError> {
        let mut synced = Ok(());
        patiently(|| {
            // Only opening is worth another try: a failed flush may have lost
            // what it was to write, and a second one would not say so.
            let (file, _) = open(path, true, self.is_ours(path))?;
            synced = file.sync_all();
            Ok(())
        })
        .map_err(|e| told(e))?;
        synced.map_err(|e| told(e))
    }

    fn rename(&self, from: &Path, to: &Path) -> Result<(), DiskError> {
        patiently(|| move_file(from, to, 0)).map_err(|e| told_of_move(e, &[from, to]))
    }

    fn replace(&self, from: &Path, to: &Path) -> Result<(), DiskError> {
        move_file(from, to, MOVEFILE_REPLACE_EXISTING).map_err(|e| told_of_move(e, &[from, to]))
    }

    fn remove(&self, path: &Path) -> Result<(), DiskError> {
        fs::remove_file(path).map_err(|e| told_of_move(e, &[path]))
    }

    fn list(&self, dir: &Path) -> Result<Vec<DirItem>, DiskError> {
        Self::check_directory(dir, self.is_ours(dir)).map_err(|e| told(e))?;
        let mut found = Vec::new();
        for item in fs::read_dir(dir).map_err(|e| told(e))? {
            let item = item.map_err(|e| told(e))?;
            // Our own names are all plain text; others do not concern us.
            if let Ok(name) = item.file_name().into_string() {
                let is_dir = item.file_type().map_err(|e| told(e))?.is_dir();
                found.push(DirItem { name, is_dir });
            }
        }
        Ok(found)
    }

    fn create_dir(&self, path: &Path) -> Result<(), DiskError> {
        self.make_dir(path).map_err(|e| told(e))
    }

    fn create_child(&self, path: &Path) -> Result<(), DiskError> {
        Self::make_child(path, self.is_ours(path)).map_err(|e| told(e))
    }

    fn wait(&self, millis: u64) {
        std::thread::sleep(Duration::from_millis(millis));
    }
}
