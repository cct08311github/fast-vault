//! What a crash leaves behind: one line that says where, and none of what was
//! being worked on.
#![cfg(windows)]
use std::collections::BTreeSet;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::ptr::null;

use vault_store::disk::Disk;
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

/// Does nothing unless a test below starts it as a program of its own.
#[test]
fn child_that_crashes() {
    let Some(folder) = std::env::var_os(FOLDER) else {
        return;
    };
    protect().unwrap();
    assert!(start_log(Path::new(&folder), "9.8.7"));
    match std::env::var(HOW).unwrap().as_str() {
        "panic" => panic!("while saving {SECRET}"),
        // SAFETY: none, this is the crash.
        "fault" => unsafe { std::ptr::without_provenance_mut::<u8>(8).write_volatile(1) },
        "overflow" => println!("{}", endless(1)),
        "foreign" => {
            // SAFETY: the function takes nothing; the handle is not closed,
            // as the program ends.
            unsafe {
                let thread = CreateThread(null(), 0, Some(endless_thread), null(), 0, &mut 0);
                WaitForSingleObject(thread, INFINITE);
            }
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
        ("foreign", "kind=crash stage=Fault code=0xC00000FD"),
    ] {
        let (code, log) = run(&folder(how), how);
        // Ended by us, before Windows could write a dump.
        assert_eq!(code, Some(1), "{how}");
        assert!(log.contains(wanted), "{how}: {log}");
        assert_eq!(log.lines().count(), 1, "{how}: {log}");
        assert!(!log.contains("tulip7") && !log.contains("saving"), "{log}");
    }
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
    run(&root, "end");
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
