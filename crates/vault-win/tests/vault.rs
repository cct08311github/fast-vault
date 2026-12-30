//! A real vault on a real disk.
#![cfg(windows)]
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::Duration;

use vault_core::guard::keep_keys_with;
use vault_core::kdf::KdfParams;
use vault_core::random::SystemRandom;
use vault_core::tree::FieldEdit;
use vault_flow::{Desk, Look, Session, World};
use vault_store::Store;
use vault_store::files::Outcome;
use vault_store::names::Layout;
use vault_win::disk::WinDisk;

const PASSWORD: &str = "tulip7 Kanban glacier ox";
const NOW: i64 = 1_798_117_227;
const FOLDER: &str = "FASTVAULT_TEST_FOLDER";

macro_rules! world {
    () => {
        &mut World {
            physical_memory: 8 << 30,
            now: NOW,
            rng: &mut SystemRandom,
        }
    };
}

fn layout(root: &Path) -> Layout {
    Layout {
        root: root.into(),
        second: None,
    }
}

fn open(desk: &mut Desk) -> Session {
    let copies = match desk.look(false).unwrap() {
        Look::New => panic!("the vault is gone"),
        Look::Ready(copies) | Look::Choose(copies) => copies,
    };
    let (_, opened) = desk.open_first(&copies, PASSWORD, world!()).unwrap();
    let on_disk = desk.enter(&opened.facts().unwrap(), &copies, NOW);
    opened.into_session(on_disk.unwrap(), false)
}

fn count(session: &Session) -> u64 {
    let vault = session.vault();
    let entries = vault.entries();
    let text = vault.field(&entries[0].id, "Password").unwrap();
    text.parse().unwrap()
}

/// Saves a higher number, and says on standard output once it is safe.
fn save_next(desk: &mut Desk, session: &mut Session) {
    let next = (count(session) + 1).to_string();
    let mut vault = session.vault().clone();
    let id = vault.entries()[0].id;
    let edit = FieldEdit {
        name: "Password",
        value: Some(&next),
        protected: true,
    };
    vault.edit_entry(&id, &[edit], NOW).unwrap();
    let (cipher, after) = session.begin_save(&vault, world!()).unwrap();
    let report = desk.save(&cipher, NOW);
    assert_eq!(report.outcome, Outcome::Saved);
    session.end_save(after, &report, world!()).unwrap();
    println!("saved {next}");
}

/// Not a test of its own: the program that gets killed below.
#[test]
fn child_that_saves_until_killed() {
    let Some(root) = std::env::var_os(FOLDER).map(PathBuf::from) else {
        return;
    };
    assert!(keep_keys_with(vault_win::memory::keep));
    let disk = WinDisk::new(root.clone());
    let mut desk = Desk::new(Store::new(&disk, layout(&root)));
    let mut session = open(&mut desk);
    loop {
        save_next(&mut desk, &mut session);
    }
}

#[test]
fn killing_the_program_while_it_saves_loses_nothing() {
    let root = Path::new(env!("CARGO_TARGET_TMPDIR")).join("killed");
    assert!(keep_keys_with(vault_win::memory::keep));
    let _ = std::fs::remove_dir_all(&root);
    let disk = WinDisk::new(root.clone());
    let mut desk = Desk::new(Store::new(&disk, layout(&root)));
    assert!(matches!(desk.look(false).unwrap(), Look::New));
    let mut kdf = KdfParams::new_argon2id(3, &mut SystemRandom).unwrap();
    if let KdfParams::Argon2 { memory_bytes, .. } = &mut kdf {
        *memory_bytes = 64 << 10;
    }
    let mut session = Session::create(PASSWORD, kdf, world!()).unwrap();
    let mut vault = session.vault().clone();
    let group = vault.groups()[0].id;
    let edit = FieldEdit {
        name: "Password",
        value: Some("0"),
        protected: true,
    };
    vault
        .add_entry(&group, &[edit], NOW, &mut SystemRandom)
        .unwrap();
    let (cipher, next) = session.begin_save(&vault, world!()).unwrap();
    let report = desk.save(&cipher, NOW);
    assert_eq!(report.outcome, Outcome::Saved);
    session.end_save(next, &report, world!()).unwrap();
    drop((session, desk));

    let rounds: u64 = std::env::var("FASTVAULT_KILLS").map_or(25, |n| n.parse().unwrap());
    let mut last = 0;
    for round in 0..rounds {
        let mut child = Command::new(std::env::current_exe().unwrap())
            .args(["--exact", "child_that_saves_until_killed", "--nocapture"])
            .env(FOLDER, &root)
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
        // A different moment each time.
        std::thread::sleep(Duration::from_millis(150 + round * 37 % 211));
        if let Some(status) = child.try_wait().unwrap() {
            panic!(
                "child exited before interruption in round {round}, code {:?}",
                status.code()
            );
        }
        child.kill().unwrap_or_else(|error| {
            let code = child.try_wait().ok().flatten().and_then(|s| s.code());
            panic!(
                "could not interrupt child in round {round}, code {code:?}, {:?}",
                error.kind()
            );
        });
        let out = child.wait_with_output().unwrap();
        let code = out.status.code();
        assert!(
            !out.status.success(),
            "child completed in round {round}, code {code:?}"
        );
        let errors = String::from_utf8_lossy(&out.stderr);
        assert!(
            !errors.contains("panicked"),
            "child panicked in round {round}, code {code:?}"
        );
        let out = String::from_utf8_lossy(&out.stdout);
        assert!(
            !out.contains("panicked"),
            "child panicked in round {round}, code {code:?}"
        );
        let said = out
            .lines()
            .filter_map(|l| l.split("saved ").nth(1)?.parse().ok());
        let said: u64 = said.max().unwrap_or(last);

        let mut desk = Desk::new(Store::new(&disk, layout(&root)));
        let session = open(&mut desk);
        let now = count(&session);
        // The very last save may have finished without being announced.
        assert!(now == said || now == said + 1, "{now} after {said}");
        last = now;
    }
    assert!(last > rounds, "only {last} saves in {rounds} rounds");
}
