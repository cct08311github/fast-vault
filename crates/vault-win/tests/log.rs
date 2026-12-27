//! What a crash leaves behind: one line that says where, and none of what was
//! being worked on.
#![cfg(windows)]
use std::path::Path;
use std::process::Command;

const FOLDER: &str = "FASTVAULT_TEST_LOG";
const HOW: &str = "FASTVAULT_TEST_CRASH";
const SECRET: &str = "tulip7 Kanban glacier ox";

/// Does nothing unless the test below starts it as a program of its own.
#[test]
fn child_that_crashes() {
    let Some(folder) = std::env::var_os(FOLDER) else {
        return;
    };
    vault_win::process::protect().unwrap();
    assert!(fast_log::start(Path::new(&folder), "9.8.7"));
    if std::env::var(HOW).is_ok_and(|how| how == "panic") {
        panic!("while saving {SECRET}");
    }
    // SAFETY: none, this is the crash.
    unsafe { std::ptr::without_provenance_mut::<u8>(8).write_volatile(1) };
}

#[test]
fn a_crash_leaves_its_place_and_no_contents() {
    for (how, wanted) in [
        ("panic", "kind=crash stage=Panic at="),
        ("fault", "kind=crash stage=Fault code=0xC0000005"),
    ] {
        let folder = Path::new(env!("CARGO_TARGET_TMPDIR")).join(format!("log-{how}"));
        let _ = std::fs::remove_dir_all(&folder);
        let out = Command::new(std::env::current_exe().unwrap())
            .args(["--exact", "child_that_crashes", "--nocapture"])
            .env(FOLDER, &folder)
            .env(HOW, how)
            .output()
            .unwrap();
        assert!(!out.status.success());
        let log = std::fs::read_to_string(folder.join("Logs/errors.log")).unwrap();
        assert!(log.contains(wanted), "{how}: {log}");
        assert!(!log.contains("tulip7") && !log.contains("saving"), "{log}");
        println!("{log}");
    }
}
