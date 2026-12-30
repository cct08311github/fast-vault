//! Files on Windows (design 7.1): private from the moment they exist, a file or
//! folder of ours never being a link, and never replaced unless asked to.

use std::fs::{self, File, Metadata, OpenOptions};
use std::io::{self, Read, Write};
use std::os::windows::fs::{MetadataExt, OpenOptionsExt};
use std::os::windows::io::{AsRawHandle, FromRawHandle, OwnedHandle};
use std::path::{Path, PathBuf};
use std::ptr::null_mut;
use std::time::Duration;

use vault_store::disk::{DirItem, Disk, DiskError};
use vault_store::state::Version;
use vault_store::{Hash, MAX_FILE, hash};
use windows_sys::Win32::Foundation::{
    ERROR_ACCESS_DENIED, ERROR_ALREADY_EXISTS, ERROR_FILE_EXISTS, ERROR_LOCK_VIOLATION,
    ERROR_SHARING_VIOLATION, ERROR_USER_MAPPED_FILE, GENERIC_READ, GENERIC_WRITE,
    INVALID_HANDLE_VALUE,
};
use windows_sys::Win32::Storage::FileSystem::{
    CREATE_NEW, CreateDirectoryW, CreateFileW, DELETE, FILE_ATTRIBUTE_NORMAL,
    FILE_ATTRIBUTE_REPARSE_POINT, FILE_DISPOSITION_INFO, FILE_FLAG_OPEN_REPARSE_POINT,
    FILE_RENAME_INFO, FILE_SHARE_DELETE, FILE_SHARE_READ, FILE_SHARE_WRITE, FileDispositionInfo,
    FileRenameInfo, MOVEFILE_REPLACE_EXISTING, MOVEFILE_WRITE_THROUGH, MoveFileExW,
    SetFileInformationByHandle,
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

// Move exactly the file that was read, without releasing its sharing lock.
// Neither staging the old version nor putting it back may replace a file.
fn move_held(file: &File, to: &Path) -> io::Result<()> {
    let name = wide(std::path::absolute(to)?);
    if name.len() > 32768 || name[..name.len() - 1].contains(&0) {
        return Err(io::ErrorKind::InvalidInput.into());
    }
    let bytes = size_of::<FILE_RENAME_INFO>() + size_of_val(name.as_slice());
    const { assert!(align_of::<usize>() >= align_of::<FILE_RENAME_INFO>()) };
    let mut buffer = vec![0usize; bytes.div_ceil(size_of::<usize>())];
    let info = buffer.as_mut_ptr().cast::<FILE_RENAME_INFO>();
    // SAFETY: the zeroed, aligned buffer holds the header and the entire
    // UTF-16 name including its terminator. Zero leaves ReplaceIfExists false
    // and RootDirectory null. Both the buffer and handle outlive the call.
    unsafe {
        (*info).FileNameLength = ((name.len() - 1) * size_of::<u16>()) as u32;
        let start = (&raw mut (*info).FileName).cast::<u16>();
        std::ptr::copy_nonoverlapping(name.as_ptr(), start, name.len());
        ok(SetFileInformationByHandle(
            file.as_raw_handle(),
            FileRenameInfo,
            info.cast(),
            bytes as u32,
        ))
    }
}

// Never delete a path that could have acquired another file in the meantime.
fn retire_held(file: &File) -> io::Result<()> {
    let info = FILE_DISPOSITION_INFO { DeleteFile: true };
    // SAFETY: the handle is still open with DELETE access, and the buffer
    // matches FileDispositionInfo in both type and size.
    ok(unsafe {
        SetFileInformationByHandle(
            file.as_raw_handle(),
            FileDispositionInfo,
            (&raw const info).cast(),
            size_of_val(&info) as u32,
        )
    })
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

    fn make_dir(&self, path: &Path) -> Result<(), DiskError> {
        if !self.is_ours(path) {
            match Self::check_directory(path, false) {
                Err(DiskError::NotFound) => {}
                result => return result,
            }
            fs::create_dir_all(path).map_err(|e| told(e))?;
            return Self::check_directory(path, false);
        }
        if let Some(parent) = path.parent() {
            if path == self.root {
                fs::create_dir_all(parent).map_err(|e| told(e))?;
            } else {
                self.make_dir(parent)?;
            }
        }
        Self::make_child(path, true)
    }

    fn check_directory(path: &Path, private: bool) -> Result<(), DiskError> {
        let info = fs::symlink_metadata(path).map_err(|e| told(e))?;
        // A junction or directory symlink must never stand in for a period
        // or for the root that the user selected.
        if info.is_symlink() {
            return Err(DiskError::Redirected);
        }
        if private {
            no_link(&info).map_err(|e| told(e))?;
        }
        // Non-redirecting cloud placeholders can still be directories.
        if !info.is_dir() {
            return Err(DiskError::AlreadyExists);
        }
        Ok(())
    }

    fn make_child(path: &Path, private: bool) -> Result<(), DiskError> {
        if !private {
            match Self::check_directory(path, false) {
                Err(DiskError::NotFound) => {}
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
            made => made.map_err(|e| told(e)),
        }
    }
}

impl WinDisk {
    fn contents(file: &File, about: &Metadata, max: u64) -> Result<Vec<u8>, DiskError> {
        if about.len() > max {
            return Err(DiskError::TooLarge);
        }
        let mut bytes = Vec::with_capacity(usize::try_from(about.len()).unwrap_or(0));
        file.take(max.saturating_add(1))
            .read_to_end(&mut bytes)
            .map_err(|e| told(e))?;
        if bytes.len() as u64 > max {
            return Err(DiskError::TooLarge);
        }
        Ok(bytes)
    }

    fn checked_main(
        path: &Path,
        expected: Option<Version>,
    ) -> Result<Option<(File, Version)>, DiskError> {
        let opened = OpenOptions::new()
            .access_mode(GENERIC_READ | DELETE)
            .share_mode(FILE_SHARE_READ)
            .custom_flags(FILE_FLAG_OPEN_REPARSE_POINT)
            .open(path);
        let file = match opened {
            Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(None),
            other => other.map_err(|e| told(e))?,
        };
        let about = file.metadata().map_err(|e| told(e))?;
        no_link(&about).map_err(|e| told(e))?;
        let expected = expected.ok_or(DiskError::AlreadyExists)?;
        Self::check(&file, &about, expected.hash)?;
        if about.permissions().readonly() {
            return Err(DiskError::Other(io::ErrorKind::PermissionDenied));
        }
        Ok(Some((file, expected)))
    }

    fn check(file: &File, about: &Metadata, wanted: Hash) -> Result<(), DiskError> {
        match Self::contents(file, about, MAX_FILE) {
            Ok(bytes) if hash(&bytes) == wanted => Ok(()),
            Ok(_) | Err(DiskError::TooLarge) => Err(DiskError::AlreadyExists),
            Err(e) => Err(e),
        }
    }

    // The move already succeeded. Retry only the read; returning Busy here
    // would tell the store to try moving a name that no longer exists.
    fn verify_moved(
        new: Hash,
        mut read: impl FnMut() -> Result<Vec<u8>, DiskError>,
    ) -> Result<(), DiskError> {
        let mut left = TRIES;
        loop {
            match read() {
                Ok(bytes) if hash(&bytes) == new => return Ok(()),
                Ok(_) | Err(DiskError::TooLarge) => return Err(DiskError::AlreadyExists),
                Err(DiskError::Busy) if left > 1 => {
                    left -= 1;
                    std::thread::sleep(Duration::from_millis(PAUSE));
                }
                // As in move_into_empty, leave the operation pending for
                // startup or the next check on the saving lane.
                Err(DiskError::Busy) => return Err(DiskError::Other(io::ErrorKind::ResourceBusy)),
                Err(e) => return Err(e),
            }
        }
    }

    // Both moves are non-replacing. If somebody takes the main name between
    // them, that file stays and both of our versions remain visible at startup.
    fn install_checked(
        &self,
        from: &Path,
        to: &Path,
        expected: Option<Version>,
        new: Hash,
        before_move: impl FnOnce() -> Result<(), DiskError>,
    ) -> Result<(), DiskError> {
        let (source, about) = open(from, false, true).map_err(|e| match e.kind() {
            io::ErrorKind::NotFound => DiskError::AlreadyExists,
            _ => told(e),
        })?;
        Self::check(&source, &about, new)?;
        let install = || {
            before_move()?;
            move_file(from, to, 0).map_err(|e| told_of_move(e, &[from, to]))
        };
        let Some((target, version)) = Self::checked_main(to, expected)? else {
            return install();
        };
        let name = vault_store::names::previous_name(version.revision)
            .map_err(|_| DiskError::Other(io::ErrorKind::Other))?;
        let aside = to.with_file_name(name);
        move_held(&target, &aside).map_err(|e| told_of_move(e, &[to, &aside]))?;
        if let Err(error) = install() {
            if move_held(&target, to).is_err() {
                // A failed rollback is a choice, never a reason to force a move.
                return Err(DiskError::AlreadyExists);
            }
            return Err(error);
        }
        // A successful rename moved the name. Verify it before retiring the
        // checked original. A change or an inconclusive read leaves both.
        Self::verify_moved(new, || self.read(to, MAX_FILE))?;
        retire_held(&target).map_err(|e| {
            let _ = told(e);
            DiskError::AlreadyExists
        })
    }
}

impl Disk for WinDisk {
    fn read(&self, path: &Path, max: u64) -> Result<Vec<u8>, DiskError> {
        let (file, about) = open(path, false, self.is_ours(path)).map_err(|e| told(e))?;
        Self::contents(&file, &about, max)
    }

    fn replace_checked(
        &self,
        from: &Path,
        to: &Path,
        expected: Option<Version>,
        new: Hash,
    ) -> Result<(), DiskError> {
        self.install_checked(from, to, expected, new, || Ok(()))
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

    fn remove_checked(&self, path: &Path, version: Version) -> Result<(), DiskError> {
        let (file, _) = Self::checked_main(path, Some(version))?.ok_or(DiskError::NotFound)?;
        retire_held(&file).map_err(|e| told(e))
    }

    fn list(&self, dir: &Path) -> Result<Vec<DirItem>, DiskError> {
        self.check_location(dir)?;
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

    fn check_location(&self, dir: &Path) -> Result<(), DiskError> {
        Self::check_directory(dir, self.is_ours(dir))
    }

    fn create_dir(&self, path: &Path) -> Result<(), DiskError> {
        self.make_dir(path)
    }

    fn create_child(&self, path: &Path) -> Result<(), DiskError> {
        Self::make_child(path, self.is_ours(path))
    }

    fn wait(&self, millis: u64) {
        std::thread::sleep(Duration::from_millis(millis));
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use vault_store::Store;
    use vault_store::files::Action;
    use vault_store::names::Layout;

    struct TestFolder(PathBuf);

    impl Drop for TestFolder {
        fn drop(&mut self) {
            let result = fs::remove_dir_all(&self.0);
            if !std::thread::panicking() {
                result.unwrap();
            }
        }
    }

    fn place() -> (WinDisk, Layout, PathBuf, TestFolder) {
        let root = std::env::current_exe()
            .unwrap()
            .parent()
            .unwrap()
            .join(format!("swap-{:016x}", getrandom::u64().unwrap()));
        let disk = WinDisk::new(root.clone());
        // Reserve a new directory exclusively before taking responsibility
        // for cleanup. Never adopt a pre-existing directory.
        WinDisk::create_private_dir(&root).unwrap();
        let folder = TestFolder(root.clone());
        let new = root.join("vault.pending-2-0123456789abcdef.kdbx");
        disk.create_new(&new, b"new").unwrap();
        (disk, Layout { root, second: None }, new, folder)
    }

    #[test]
    fn a_busy_read_after_installation_never_repeats_the_move() {
        let mut reads = 0;
        let retried = WinDisk::verify_moved(hash(b"new"), || {
            reads += 1;
            if reads == 1 {
                Err(DiskError::Busy)
            } else {
                Ok(b"new".to_vec())
            }
        });
        assert_eq!(retried, Ok(()));
        assert_eq!(reads, 2);
        let mut reads = 0;
        let waiting = WinDisk::verify_moved(hash(b"new"), || {
            reads += 1;
            Err(DiskError::Busy)
        });
        assert_eq!(reads, TRIES);
        assert_eq!(waiting, Err(DiskError::Other(io::ErrorKind::ResourceBusy)));
        assert_eq!(
            WinDisk::verify_moved(hash(b"new"), || Ok(b"different".to_vec())),
            Err(DiskError::AlreadyExists)
        );
    }

    #[test]
    fn another_file_arriving_during_install_survives_the_move_and_rollback() {
        for present in [true, false] {
            let (disk, layout, new, _folder) = place();
            let main = layout.main();
            let old = present.then(|| Version::of(b"old", 1));
            if present {
                disk.create_new(&main, b"old").unwrap();
            }
            let result = disk.install_checked(&new, &main, old, hash(b"new"), || {
                disk.create_new(&main, b"outside").unwrap();
                Ok(())
            });
            assert_eq!(result, Err(DiskError::AlreadyExists));
            assert_eq!(disk.read(&main, 10).unwrap(), b"outside");
            assert_eq!(disk.read(&new, 10).unwrap(), b"new");
            let start = Store::new(&disk, layout).startup().unwrap();
            assert_eq!(start.action, Action::Ask);
            assert_eq!(start.pending.len(), 1 + usize::from(present));
            if present {
                assert!(start.pending.iter().any(|p| p.hash == Some(hash(b"old"))));
            }
        }
    }

    #[test]
    fn failed_install_restores_the_checked_file_and_leaves_the_save_waiting() {
        let (disk, layout, new, _folder) = place();
        let main = layout.main();
        disk.create_new(&main, b"old").unwrap();
        let old = Version::of(b"old", 1);
        let result = disk.install_checked(&new, &main, Some(old), hash(b"new"), || {
            assert!(!main.try_exists().unwrap());
            Err(DiskError::Busy)
        });
        assert_eq!(result, Err(DiskError::Busy));
        assert_eq!(disk.read(&main, 8).unwrap(), b"old");
        assert_eq!(disk.read(&new, 8).unwrap(), b"new");
        assert_eq!(disk.list(&layout.root).unwrap().len(), 2);
        assert_eq!(
            disk.remove_checked(&new, old),
            Err(DiskError::AlreadyExists)
        );
        disk.replace_checked(&new, &main, Some(old), hash(b"new"))
            .unwrap();
        assert_eq!(disk.remove_checked(&new, old), Err(DiskError::NotFound));
        assert_eq!(disk.list(&layout.root).unwrap().len(), 1);
        assert_eq!(disk.read(&main, 8).unwrap(), b"new");
    }
}
