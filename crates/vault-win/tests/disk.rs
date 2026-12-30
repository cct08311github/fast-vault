#![cfg(windows)]
use std::fs::{self, OpenOptions};
use std::os::windows::fs::{OpenOptionsExt, symlink_file};
use std::path::{Path, PathBuf};
use std::process::Command;

use vault_store::disk::{Disk, DiskError};
use vault_win::disk::WinDisk;

/// A new folder inside the build folder, with the vault's own in it.
fn place(name: &str) -> (PathBuf, PathBuf, WinDisk) {
    let outer = Path::new(env!("CARGO_TARGET_TMPDIR")).join(name);
    let _ = fs::remove_dir_all(&outer);
    fs::create_dir_all(&outer).unwrap();
    let root = outer.join("vault");
    let disk = WinDisk::new(root.clone());
    disk.create_dir(&root).unwrap();
    (outer, root, disk)
}

/// What `icacls` says, without the path.
fn rights(path: &Path) -> String {
    let out = Command::new("icacls").arg(path).output().unwrap();
    let text = String::from_utf8_lossy(&out.stdout).into_owned();
    text.replace(path.to_str().unwrap(), "")
}

fn run(program: &str, args: &[&str]) {
    let out = Command::new(program).args(args).output().unwrap();
    assert!(out.status.success(), "{out:?}");
}

#[test]
fn everything_is_private_from_the_start() {
    let (outer, root, disk) = place("private");
    // Anyone may read what is made in the folder above.
    let outer = outer.to_str().unwrap();
    run("icacls", &[outer, "/grant", "*S-1-1-0:(OI)(CI)R"]);
    let deep = root.join("backups").join("0123abcd");
    disk.create_dir(&deep).unwrap();
    let (tmp, file) = (deep.join("a.tmp"), deep.join("a.kdbx"));
    disk.create_new(&tmp, b"content").unwrap();
    disk.sync(&tmp).unwrap();
    disk.rename(&tmp, &file).unwrap();
    disk.sync(&file).unwrap();
    let main = root.join("vault.kdbx");
    disk.create_new(&main, b"old").unwrap();
    disk.replace(&file, &main).unwrap();
    assert_eq!(disk.read(&main, 7).unwrap(), b"content");
    for path in [&root.join("backups"), &deep, &main] {
        let rights = rights(path);
        let entries = rights.lines().filter(|l| l.contains(":(")).count();
        assert_eq!(entries, 3, "{rights}");
        // "(I)" marks what comes from the folder above.
        assert!(!rights.contains("(I)"), "{rights}");
    }
}

#[test]
fn nothing_is_replaced_by_accident() {
    let (_, root, disk) = place("replace");
    let (a, b) = (root.join("a"), root.join("b"));
    disk.create_new(&a, b"a").unwrap();
    disk.create_new(&b, b"b").unwrap();
    assert_eq!(disk.create_new(&a, b"x"), Err(DiskError::AlreadyExists));
    assert_eq!(disk.rename(&a, &b), Err(DiskError::AlreadyExists));
    assert_eq!(disk.read(&b, 10).unwrap(), b"b");
    assert_eq!(disk.read(&b, 0), Err(DiskError::TooLarge));
    disk.replace(&a, &b).unwrap();
    assert_eq!(disk.read(&b, 10).unwrap(), b"a");
    assert_eq!(disk.read(&a, 10), Err(DiskError::NotFound));
    assert_eq!(disk.remove(&a), Err(DiskError::NotFound));
    let names: Vec<_> = disk.list(&root).unwrap();
    assert_eq!(names.len(), 1);
    assert_eq!(
        disk.list(&root.join("none")).err(),
        Some(DiskError::NotFound)
    );
    // A file where a folder should be is no folder.
    let exists = DiskError::AlreadyExists;
    assert_eq!(disk.create_dir(&b), Err(exists));
    assert_eq!(disk.create_child(&b), Err(exists));
    assert_eq!(disk.list(&b), Err(exists));
    let outside = WinDisk::new(root.join("elsewhere"));
    assert_eq!(outside.create_dir(&b), Err(exists));
    assert_eq!(outside.create_child(&b), Err(exists));
    assert_eq!(outside.list(&b), Err(exists));
}

#[test]
fn checked_move_matches_both_files_and_never_overwrites_a_new_target() {
    use vault_store::hash;
    use vault_store::state::Version;
    let (_, root, disk) = place("checked");
    let (new, main) = (root.join("new"), root.join("main"));
    disk.create_new(&new, b"new").unwrap();
    disk.create_new(&main, b"old").unwrap();
    for (before, after) in [
        (None, hash(b"new")),
        (Some(Version::of(b"other", 1)), hash(b"new")),
        (Some(Version::of(b"old", 1)), hash(b"other")),
    ] {
        assert_eq!(
            disk.replace_checked(&new, &main, before, after),
            Err(DiskError::AlreadyExists)
        );
        assert_eq!(disk.read(&main, 4).unwrap(), b"old");
        assert_eq!(disk.read(&new, 4).unwrap(), b"new");
    }
    disk.replace_checked(&new, &main, Some(Version::of(b"old", 1)), hash(b"new"))
        .unwrap();
    assert_eq!(disk.read(&main, 4).unwrap(), b"new");
    disk.replace_checked(&main, &new, None, hash(b"new"))
        .unwrap();
    assert_eq!(disk.read(&new, 4).unwrap(), b"new");
    disk.replace_checked(&new, &main, Some(Version::of(b"old", 1)), hash(b"new"))
        .unwrap();
    assert_eq!(disk.read(&main, 4).unwrap(), b"new");
    fs::File::create_new(&new)
        .unwrap()
        .set_len(vault_store::MAX_FILE + 1)
        .unwrap();
    for (from, to) in [(&main, &new), (&new, &main)] {
        assert_eq!(
            disk.replace_checked(from, to, Some(Version::of(b"new", 2)), hash(b"new")),
            Err(DiskError::AlreadyExists)
        );
    }
    assert_eq!(disk.read(&main, 4).unwrap(), b"new");
    assert_eq!(fs::metadata(&new).unwrap().len(), vault_store::MAX_FILE + 1);
}

#[test]
fn a_file_in_use_is_reported_as_such() {
    let (_, root, disk) = place("busy");
    let (new, main) = (root.join("new"), root.join("main"));
    disk.create_new(&new, b"new").unwrap();
    disk.create_new(&main, b"old").unwrap();
    // Open without letting anybody else in.
    let holder = OpenOptions::new().read(true).share_mode(0).open(&main);
    let holder = holder.unwrap();
    assert_eq!(disk.read(&main, 10), Err(DiskError::Busy));
    assert_eq!(disk.replace(&new, &main), Err(DiskError::Busy));
    drop(holder);
    assert_eq!(disk.read(&main, 10).unwrap(), b"old");
    disk.replace(&new, &main).unwrap();
    assert_eq!(disk.read(&main, 10).unwrap(), b"new");

    // A scanner that lets go after a moment does not get in the way.
    let holder = OpenOptions::new().read(true).share_mode(0).open(&main);
    let holder = holder.unwrap();
    std::thread::scope(|s| {
        s.spawn(move || {
            std::thread::sleep(std::time::Duration::from_millis(200));
            drop(holder);
        });
        disk.rename(&main, &new).unwrap();
    });
}

#[test]
fn links_are_not_followed() {
    let (outer, root, disk) = place("links");
    let secret = outer.join("elsewhere.txt");
    fs::write(&secret, b"elsewhere").unwrap();
    let link = root.join("vault.kdbx");
    symlink_file(&secret, &link).unwrap();
    assert!(disk.read(&link, 100).is_err());
    assert!(disk.sync(&link).is_err());
    assert_eq!(disk.create_new(&link, b"x"), Err(DiskError::AlreadyExists));
    // Replacing puts our file in the place of the link.
    let new = root.join("new");
    disk.create_new(&new, b"new").unwrap();
    disk.replace(&new, &link).unwrap();
    assert_eq!(fs::read(&secret).unwrap(), b"elsewhere");
    assert_eq!(disk.read(&link, 100).unwrap(), b"new");

    // A folder that is really a junction to another one.
    let (there, junction) = (outer.join("there"), root.join("backups"));
    fs::create_dir(&there).unwrap();
    let (j, t) = (junction.to_str().unwrap(), there.to_str().unwrap());
    run("cmd", &["/c", "mklink", "/J", j, t]);
    assert!(disk.create_dir(&junction).is_err());
    assert!(disk.create_dir(&junction.join("0123abcd")).is_err());
    assert!(disk.list(&junction).is_err());
    // An external period may inherit permissions, but must still be a directory.
    let outside = WinDisk::new(outer.join("another"));
    assert_eq!(
        outside.check_location(&junction),
        Err(DiskError::Redirected)
    );
    assert_eq!(outside.create_child(&junction), Err(DiskError::Redirected));
    assert_eq!(outside.list(&junction), Err(DiskError::Redirected));
    assert!(fs::read_dir(&there).unwrap().next().is_none());
}

#[test]
fn outside_the_vault_folder_it_works_as_well() {
    let (outer, _, disk) = place("outside");
    let dir = outer.join("second").join("0123abcd");
    assert_eq!(disk.create_child(&dir), Err(DiskError::NotFound));
    assert!(!outer.join("second").exists());
    disk.create_dir(&dir).unwrap();
    disk.create_dir(&dir).unwrap();
    fs::remove_dir(&dir).unwrap();
    disk.create_child(&dir).unwrap();
    disk.create_child(&dir).unwrap();
    let file = dir.join("a");
    disk.create_new(&file, b"a").unwrap();
    disk.sync(&file).unwrap();
    assert_eq!(disk.read(&file, 10).unwrap(), b"a");
    // Not tied to this user, whom another computer does not know.
    assert!(rights(&file).contains("(I)"), "{}", rights(&file));
    // Folders that are kept in the cloud mark their files like links.
    let link = dir.join("b");
    symlink_file(&file, &link).unwrap();
    assert_eq!(disk.read(&link, 10).unwrap(), b"a");
    disk.sync(&link).unwrap();
    disk.remove(&link).unwrap();
    disk.remove(&file).unwrap();
}

#[test]
fn a_file_that_may_not_be_replaced_is_not_called_busy() {
    let (_, root, disk) = place("read-only");
    let (new, main) = (root.join("new"), root.join("main"));
    disk.create_new(&new, b"new").unwrap();
    disk.create_new(&main, b"old").unwrap();
    let read_only = |yes| {
        let mut about = fs::metadata(&main).unwrap().permissions();
        about.set_readonly(yes);
        fs::set_permissions(&main, about).unwrap();
    };
    read_only(true);
    let refused = DiskError::Other(std::io::ErrorKind::PermissionDenied);
    let old = vault_store::state::Version::of(b"old", 1);
    assert_eq!(
        disk.replace_checked(&new, &main, Some(old), vault_store::hash(b"new")),
        Err(refused)
    );
    assert_eq!(disk.replace(&new, &main), Err(refused));
    assert_eq!(disk.read(&main, 10).unwrap(), b"old");
    read_only(false);
    disk.replace(&new, &main).unwrap();
}
