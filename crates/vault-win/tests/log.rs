//! What a crash leaves behind: one line that says where, and none of what was
//! being worked on.
#![cfg(windows)]
use std::collections::BTreeSet;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::ptr::null;

use vault_store::disk::{Disk, DiskError};
use vault_win::disk::WinDisk;
use vault_win::process::{protect, start_log};
use windows_sys::Win32::System::Threading::{CreateThread, INFINITE, WaitForSingleObject};

const FOLDER: &str = "FASTVAULT_TEST_LOG";
const HOW: &str = "FASTVAULT_TEST_CRASH";
const SECRET: &str = "tulip7 Kanban glacier ox";

#[allow(unconditional_recursion)]
fn endless(depth: u64) -> u64 {
    let room = std::hint::black_box([depth; 64]);
    endless(depth + 1) + room[(depth % 64) as usize]
}

/// As in a thread that an extension of the file window has started.
unsafe extern "system" fn endless_thread(_: *mut std::ffi::c_void) -> u32 {
    endless(1) as u32
}

/// An access violation in such a thread.
unsafe extern "system" fn faulting_thread(_: *mut std::ffi::c_void) -> u32 {
    // SAFETY: none, this is the crash.
    unsafe { std::ptr::without_provenance_mut::<u8>(8).write_volatile(1) };
    0
}

/// Has Windows refuse the disk twice, once in a move and once elsewhere.
fn refused_by_the_disk(root: &Path) {
    let disk = WinDisk::new(root.into());
    let refused = DiskError::Other(std::io::ErrorKind::PermissionDenied);
    let (new, main) = (root.join("new"), root.join("main"));
    disk.create_new(&new, b"new").unwrap();
    disk.create_new(&main, b"old").unwrap();
    let read_only = |yes| {
        let mut about = std::fs::metadata(&main).unwrap().permissions();
        about.set_readonly(yes);
        std::fs::set_permissions(&main, about).unwrap();
    };
    read_only(true);
    assert_eq!(disk.replace(&new, &main), Err(refused));
    read_only(false);
    // A folder cannot be read as a file.
    assert_eq!(disk.read(&root.join("Logs"), 10), Err(refused));
}

/// Does nothing unless a test below starts it as a program of its own.
#[test]
fn child_that_crashes() {
    let Some(folder) = std::env::var_os(FOLDER) else {
        return;
    };
    protect().expect(
        "not protected; maybe the build machine is so busy that the thread that keeps the time \
         did not begin within 2 seconds",
    );
    assert!(
        start_log(Path::new(&folder), "9.8.7"),
        "the log did not start: is this process elevated, or the folder not on a local disk?"
    );
    match std::env::var(HOW).unwrap().as_str() {
        "panic" => panic!("while saving {SECRET}"),
        // SAFETY: none, this is the crash.
        "fault" => unsafe { std::ptr::without_provenance_mut::<u8>(8).write_volatile(1) },
        "overflow" => println!("{}", endless(1)),
        how @ ("foreign" | "foreign-fault") => {
            let start = match how {
                "foreign" => endless_thread,
                _ => faulting_thread,
            };
            // SAFETY: the function takes nothing; the handle is not closed,
            // as the program ends.
            unsafe {
                let thread = CreateThread(null(), 0, Some(start), null(), 0, &mut 0);
                WaitForSingleObject(thread, INFINITE);
            }
        }
        "disk" => {
            refused_by_the_disk(Path::new(&folder));
            fast_log::end();
        }
        _ => fast_log::end(),
    }
}

fn folder(name: &str) -> PathBuf {
    let folder = Path::new(env!("CARGO_TARGET_TMPDIR")).join(format!("log-{name}"));
    let _ = std::fs::remove_dir_all(&folder);
    folder
}

/// How the program ended, and its log.
fn run(folder: &Path, how: &str) -> (Option<i32>, String) {
    let out = Command::new(std::env::current_exe().unwrap())
        .args(["--exact", "child_that_crashes", "--nocapture"])
        .env(FOLDER, folder)
        .env(HOW, how)
        .output()
        .unwrap();
    let log = std::fs::read_to_string(folder.join("Logs/errors.log")).unwrap();
    println!("{how}: {:?}\n{log}", out.status.code());
    (out.status.code(), log)
}

#[test]
fn a_crash_leaves_its_place_and_no_contents() {
    for (how, wanted) in [
        ("panic", "kind=crash stage=Panic at="),
        ("fault", "kind=crash stage=Fault code=0xC0000005"),
        ("overflow", "kind=crash stage=Fault code=0xC00000FD"),
        ("foreign-fault", "kind=crash stage=Fault code=0xC0000005"),
    ] {
        let root = folder(how);
        let (code, log) = run(&root, how);
        // Ended by us, before Windows could write a dump.
        assert_eq!(code, Some(1), "{how}");
        assert!(log.contains(wanted), "{how}: {log}");
        assert_eq!(log.lines().count(), 1, "{how}: {log}");
        tells_nothing(&log, &root);
    }
}

/// Neither what was worked on nor where.
fn tells_nothing(log: &str, root: &Path) {
    assert!(!log.contains("tulip7") && !log.contains("saving"), "{log}");
    // Places in the source are written with `/`, so a `\` is from a path of
    // this computer.
    assert!(!log.contains(root.to_str().unwrap()), "{log}");
    assert!(!log.contains('\\'), "{log}");
}

/// A thread that is not Rust's has no stack set aside for when it runs out.
/// The guard page is gone by then, so if handling the error uses up the little
/// stack that is left, Windows sees an access violation, not another overflow
/// (see `_resetstkoflw` in its documentation), and ends the program at once.
/// The next start then tells. How much is left differs from run to run, so
/// this is tried several times.
#[test]
fn a_full_stack_in_a_foreign_thread_is_told_now_or_at_the_next_start() {
    /// What Windows gives for a full stack.
    const OVERFLOW: i32 = 0xC000_00FD_u32 as i32;
    /// What Windows gives for an access violation.
    const VIOLATION: i32 = 0xC000_0005_u32 as i32;
    for turn in 1..=10 {
        let root = folder("foreign");
        let (code, log) = run(&root, "foreign");
        let seen = format!("turn {turn}, code {code:?}: {log}");
        assert!(matches!(code, Some(1 | OVERFLOW | VIOLATION)), "{seen}");
        tells_nothing(&log, &root);
        let (ending, log, wanted) = if log.is_empty() {
            let (next, log) = run(&root, "end");
            assert_eq!(next, Some(0), "{seen}, then {next:?}: {log}");
            tells_nothing(&log, &root);
            ("told at the next start", log, "kind=interrupted")
        } else {
            (
                "noted at once",
                log,
                "kind=crash stage=Fault code=0xC00000FD",
            )
        };
        println!("foreign, turn {turn}: {code:?}, {ending}");
        assert!(log.contains(wanted), "{seen}, then: {log}");
        assert_eq!(log.lines().count(), 1, "{seen}, then: {log}");
    }
}

/// Elsewhere these errors are left out of the log, as the disk notes them.
#[test]
fn what_the_disk_refuses_is_noted_with_the_number_of_windows() {
    let root = folder("disk");
    let (code, log) = run(&root, "disk");
    assert_eq!(code, Some(0));
    assert_eq!(log.lines().count(), 2, "{log}");
    for line in log.lines() {
        assert!(line.contains(" kind=error stage=Disk "), "{log}");
        assert!(line.contains(" at=vault-win/disk.rs:"), "{log}");
        // Access denied.
        assert!(line.contains(" code=0x00000005"), "{log}");
    }
    tells_nothing(&log, &root);
}

/// The SID of the current user, and those the rights of `path` are for. SIDs,
/// as names go by the language of Windows.
fn who(path: &Path) -> (String, BTreeSet<String>) {
    let script = "$ErrorActionPreference = 'Stop'
        [System.Security.Principal.WindowsIdentity]::GetCurrent().User.Value
        $sid = [System.Security.Principal.SecurityIdentifier]
        (Get-Acl -LiteralPath $env:FASTVAULT_TEST_ACL).GetAccessRules($true, $true, $sid) |
            ForEach-Object { $_.IdentityReference.Value }";
    let out = Command::new("powershell")
        .args(["-NoProfile", "-NonInteractive", "-Command", script])
        .env("FASTVAULT_TEST_ACL", path)
        // One from a newer PowerShell around us would hide `Get-Acl`.
        .env_remove("PSModulePath")
        .output()
        .unwrap();
    assert!(out.status.success(), "{out:?}");
    let text = String::from_utf8(out.stdout).unwrap();
    let mut lines = text.lines().map(str::to_owned);
    (lines.next().unwrap(), lines.collect())
}

/// The log is there before the vault is.
#[test]
fn the_folder_is_private_when_the_log_makes_it() {
    let outer = folder("private");
    std::fs::create_dir_all(&outer).unwrap();
    // Anyone may read what is made in the folder above.
    let shared = Command::new("icacls")
        .arg(&outer)
        .args(["/grant", "*S-1-1-0:(OI)(CI)R"])
        .output()
        .unwrap();
    assert!(shared.status.success(), "{shared:?}");
    let root = outer.join("vault");
    assert_eq!(run(&root, "end").0, Some(0));
    WinDisk::new(root.clone()).create_dir(&root).unwrap();
    for path in [
        root.clone(),
        root.join("Logs"),
        root.join("Logs/errors.log"),
    ] {
        let out = Command::new("icacls").arg(&path).output().unwrap();
        let text = String::from_utf8_lossy(&out.stdout).replace(path.to_str().unwrap(), "");
        let entries: Vec<_> = text.lines().filter(|l| l.contains(":(")).collect();
        assert_eq!(entries.len(), 3, "{text}");
        let (user, found) = who(&path);
        let wanted = [user.as_str(), "S-1-5-18", "S-1-5-32-544"].map(str::to_owned);
        assert_eq!(found, BTreeSet::from(wanted), "{text}");
        // What is in the folder takes its rights over from it alone.
        assert!(path != root || !text.contains("(I)"), "{text}");
    }
}

/// Starts no log in this process, so nothing else here may do so either.
#[test]
fn there_is_no_log_unless_the_root_is_a_real_folder() {
    let outer = folder("unreal");
    std::fs::create_dir_all(&outer).unwrap();

    let file = outer.join("file");
    std::fs::write(&file, "as it was").unwrap();
    assert!(!start_log(&file, "9.8.7"));
    assert_eq!(std::fs::read_to_string(&file).unwrap(), "as it was");

    let (link, elsewhere) = (outer.join("link"), outer.join("elsewhere"));
    std::fs::create_dir(&elsewhere).unwrap();
    // A junction, which anyone may make.
    let made = Command::new("cmd")
        .args(["/c", "mklink", "/J"])
        .args([&link, &elsewhere])
        .output()
        .unwrap();
    assert!(made.status.success(), "{made:?}");
    assert!(!start_log(&link, "9.8.7"));
    assert!(!elsewhere.join("Logs").exists());
}
