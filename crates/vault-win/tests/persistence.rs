//! Windows file sharing, save failures and recovery using synthetic vaults.
#![cfg(windows)]

use std::collections::BTreeMap;
use std::fs::{self, File};
use std::os::windows::fs::OpenOptionsExt;
use std::path::{Path, PathBuf};
use std::sync::Once;

use vault_core::guard::keep_keys_with;
use vault_core::kdf::KdfParams;
use vault_core::meta::Id;
use vault_core::random::SystemRandom;
use vault_core::tree::FieldEdit;
use vault_core::vault::Vault;
use vault_flow::recovery::{generate, password_by_code};
use vault_flow::{After, Copy, Desk, Error, Look, Place, Session, World};
use vault_store::disk::DiskError;
use vault_store::files::{Outcome, Swap, Warnings};
use vault_store::names::Layout;
use vault_store::{Error as StoreError, Store};
use vault_win::disk::WinDisk;
use windows_sys::Win32::Storage::FileSystem::FILE_SHARE_READ;

#[path = "persistence/volumes.rs"]
mod volumes;

const FIRST: &str = "tulip7 Kanban glacier ox";
const NEXT: &str = "velvet9 Orbit pickle dune";
const NOW: i64 = 1_798_117_227;
const DATA: &[u8] = b"\0sample\xff";

macro_rules! world {
    () => {
        &mut World {
            physical_memory: 8 << 30,
            now: NOW,
            rng: &mut SystemRandom,
        }
    };
}

struct Folder(PathBuf);

impl Folder {
    fn new() -> Self {
        let name = format!("persistence-{:016x}", getrandom::u64().unwrap());
        let root = Path::new(env!("CARGO_TARGET_TMPDIR")).join(name);
        // Take responsibility for cleanup only if we created it exclusively.
        fs::create_dir(&root).unwrap();
        Self(root)
    }
}

impl Drop for Folder {
    fn drop(&mut self) {
        let result = fs::remove_dir_all(&self.0);
        if !std::thread::panicking() {
            result.unwrap();
        }
    }
}

fn local(root: PathBuf) -> (WinDisk, Layout) {
    (WinDisk::new(root.clone()), Layout { root, second: None })
}

fn desk<'a>(disk: &'a WinDisk, layout: &Layout) -> Desk<'a> {
    static INIT: Once = Once::new();
    INIT.call_once(|| assert!(keep_keys_with(vault_win::memory::keep)));
    Desk::new(Store::new(disk, layout.clone()))
}

fn kdf() -> KdfParams {
    KdfParams::new_argon2id(3, &mut SystemRandom).unwrap()
}

fn field<'a>(name: &'a str, value: &'a str) -> FieldEdit<'a> {
    FieldEdit {
        name,
        value: Some(value),
        protected: true,
    }
}

fn start(desk: &mut Desk) -> (Session, Id) {
    assert!(matches!(desk.look(false).unwrap(), Look::New));
    let mut session = Session::create(FIRST, kdf(), world!()).unwrap();
    let mut vault = session.vault().clone();
    let group = vault.groups()[0].id;
    let fields = [
        field("Title", "測試"),
        field("Password", "initial"),
        field("Extra", "sample"),
    ];
    let id = vault
        .add_entry(&group, &fields, NOW, &mut SystemRandom)
        .unwrap();
    vault.attach(&id, "fixture.bin", DATA, NOW).unwrap();
    save(desk, &mut session, &vault, Outcome::Saved);
    (session, id)
}

fn edit(session: &Session, id: Id, value: &str) -> Vault {
    let mut changed = session.vault().clone();
    changed
        .edit_entry(&id, &[field("Password", value)], NOW)
        .unwrap();
    changed
}

fn check(vault: &Vault, id: Id, value: &str) {
    let entries = vault.entries();
    assert_eq!(entries.len(), 1);
    assert_eq!(entries[0].id, id);
    assert!(!entries[0].in_bin);
    assert!(entries[0].title.as_str() == "測試");
    assert!(vault.field(&id, "Password").unwrap().as_str() == value);
    assert!(vault.field(&id, "Extra").unwrap().as_str() == "sample");
    assert!(
        vault
            .field_names(&id)
            .iter()
            .any(|(n, protected)| n == "Extra" && *protected)
    );
    assert!(vault.attachment(&id, "fixture.bin").unwrap().as_slice() == DATA);
}

fn save(desk: &mut Desk, session: &mut Session, vault: &Vault, expected: Outcome) {
    let (cipher, next) = session.begin_save(vault, world!()).unwrap();
    let report = desk.save(&cipher, NOW);
    assert_eq!(report.outcome, expected);
    assert_eq!(report.warnings, Warnings::default());
    let after = session.end_save(next, &report, world!()).unwrap();
    match expected {
        Outcome::Failed(e) => assert!(matches!(after, After::NotSaved(reason) if reason == e)),
        _ => assert!(matches!(after, After::Done(again) if again.is_empty())),
    }
}

fn enter(desk: &mut Desk, copies: &[Copy], password: &str, by_code: bool) -> Session {
    // Never silently fall back to an older copy.
    let opened = desk.open(&copies[0], password, world!()).unwrap();
    let on_disk = desk.enter(&opened.facts().unwrap(), copies, NOW).unwrap();
    opened.into_session(on_disk, by_code)
}

fn reopen(desk: &mut Desk, password: &str) -> Session {
    let Look::Ready(copies) = desk.look(false).unwrap() else {
        panic!("expected a single current vault");
    };
    assert_eq!(copies.len(), 1);
    assert_eq!(copies[0].place, Place::Main);
    let session = enter(desk, &copies, password, false);
    assert!(desk.in_place(&session.standing()));
    session
}

fn prevent_replacement(path: &Path) -> File {
    File::options()
        .read(true)
        .share_mode(FILE_SHARE_READ)
        .open(path)
        .unwrap()
}

#[test]
fn blocked_record_and_main_leave_the_previous_save_intact_and_allow_retry() {
    let folder = Folder::new();
    let (disk, layout) = local(folder.0.join("local"));
    let mut first = desk(&disk, &layout);
    let (mut session, id) = start(&mut first);
    let original = fs::read(layout.main()).unwrap();
    let record = fs::read(layout.state()).unwrap();
    let backups = inventory(&layout.backups());
    let main = prevent_replacement(&layout.main());
    let state = prevent_replacement(&layout.state());
    let changed = edit(&session, id, "retry");
    save(
        &mut first,
        &mut session,
        &changed,
        Outcome::Failed(StoreError::NotRecorded),
    );
    check(session.vault(), id, "initial");
    assert!(fs::read(layout.main()).unwrap() == original);
    assert!(fs::read(layout.state()).unwrap() == record);
    assert!(inventory(&layout.backups()) == backups);
    drop((main, state));
    assert_eq!(first.retry().unwrap().0, Swap::Nothing);
    save(&mut first, &mut session, &changed, Outcome::Saved);
    drop((changed, session, first));
    check(
        reopen(&mut desk(&disk, &layout), FIRST).vault(),
        id,
        "retry",
    );
}

#[test]
fn the_last_waiting_edit_survives_lock_and_restart_while_main_is_held() {
    let folder = Folder::new();
    let (disk, layout) = local(folder.0.join("local"));
    let mut first = desk(&disk, &layout);
    let (mut session, id) = start(&mut first);
    let original = fs::read(layout.main()).unwrap();
    let main = prevent_replacement(&layout.main());
    for value in ["waiting", "latest"] {
        let changed = edit(&session, id, value);
        save(
            &mut first,
            &mut session,
            &changed,
            Outcome::SavedPendingSwap,
        );
        assert!(!first.settled());
        assert!(fs::read(layout.main()).unwrap() == original);
    }
    session.lock(None, world!()).unwrap();
    first.lock();
    drop(first);
    let mut restarted = desk(&disk, &layout);
    assert_eq!(restarted.retry().unwrap().0, Swap::Waiting);
    drop(main);
    assert_eq!(restarted.retry().unwrap().0, Swap::Done);
    check(reopen(&mut restarted, FIRST).vault(), id, "latest");
}

#[test]
fn a_waiting_master_password_change_requires_confirmation_after_restart() {
    let folder = Folder::new();
    let (disk, layout) = local(folder.0.join("local"));
    let mut first = desk(&disk, &layout);
    let (mut session, id) = start(&mut first);
    let original = fs::read(layout.main()).unwrap();
    let main = prevent_replacement(&layout.main());
    let changed = session
        .with_new_password(Some(FIRST), NEXT, kdf(), world!())
        .unwrap();
    save(
        &mut first,
        &mut session,
        &changed,
        Outcome::SavedPendingSwap,
    );
    drop((changed, session, first, main));
    let mut restarted = desk(&disk, &layout);
    assert_eq!(restarted.retry().unwrap().0, Swap::NeedsPassword);
    assert!(fs::read(layout.main()).unwrap() == original);
    let Look::Ready(copies) = restarted.look(false).unwrap() else {
        panic!("expected both password periods");
    };
    assert_eq!(copies.len(), 2);
    assert_eq!(copies[0].place, Place::Pending);
    assert_eq!(copies[1].place, Place::Main);
    let session = enter(&mut restarted, &copies, NEXT, false);
    assert!(restarted.in_place(&session.standing()));
    drop((session, restarted));
    let mut final_desk = desk(&disk, &layout);
    let session = reopen(&mut final_desk, NEXT);
    check(session.vault(), id, "initial");
    let Look::Ready(current) = final_desk.look(false).unwrap() else {
        panic!("expected the new password period");
    };
    assert!(matches!(
        final_desk.open_first(&current, FIRST, world!()),
        Err(Error::WrongPassword)
    ));
    let backups = final_desk.backups().unwrap();
    let old = backups
        .iter()
        .find(|c| fs::read(&c.path).unwrap() == original)
        .unwrap();
    check(
        &final_desk.open(old, FIRST, world!()).unwrap().vault,
        id,
        "initial",
    );
}

// Compare every relative name and byte independently of the product's listing.
fn inventory(root: &Path) -> BTreeMap<PathBuf, Vec<u8>> {
    let mut files = BTreeMap::new();
    for period in fs::read_dir(root).unwrap() {
        let period = period.unwrap();
        assert!(period.file_type().unwrap().is_dir());
        for item in fs::read_dir(period.path()).unwrap() {
            let item = item.unwrap();
            assert!(item.file_type().unwrap().is_file());
            let path = item.path();
            files.insert(
                path.strip_prefix(root).unwrap().to_owned(),
                fs::read(path).unwrap(),
            );
        }
    }
    files
}

fn sync(desk: &mut Desk, now: i64) {
    let verified = desk.files().sync_current_to_second(now).unwrap().unwrap();
    desk.second_done(verified, now).unwrap();
    assert_eq!(desk.second_ok(), Some(now));
}

// This case tests an unavailable local path, not removable media or SMB.
#[test]
fn a_renamed_second_folder_catches_up_and_restores_by_password_and_code() {
    let folder = Folder::new();
    let root = folder.0.join("local");
    let second = folder.0.join("second");
    let away = folder.0.join("away");
    fs::create_dir(&root).unwrap();
    fs::create_dir(&second).unwrap();
    verify_second(
        &root,
        &second,
        || fs::rename(&second, &away).unwrap(),
        || {
            assert!(!second.try_exists().unwrap());
            fs::rename(&away, &second).unwrap();
        },
    );
}

// Both directories must be new and empty. The caller owns cleanup and any
// resources needed to remove and restore access to the second location.
fn verify_second(root: &Path, second: &Path, offline: impl FnOnce(), online: impl FnOnce()) {
    assert!(!root.starts_with(second) && !second.starts_with(root));
    for dir in [root, second] {
        assert!(fs::symlink_metadata(dir).unwrap().is_dir());
        assert!(fs::read_dir(dir).unwrap().next().is_none());
    }
    let (disk, mut layout) = local(root.join("source"));
    layout.second = Some(second.to_owned());
    let mut first = desk(&disk, &layout);
    let (mut session, id) = start(&mut first);
    sync(&mut first, NOW);
    let before = inventory(second);
    assert!(!before.is_empty() && before == inventory(&layout.backups()));
    offline();
    let changed = edit(&session, id, "offline");
    save(&mut first, &mut session, &changed, Outcome::Saved);
    let offline_save = fs::read(layout.main()).unwrap();
    let code = generate(&mut SystemRandom).unwrap();
    let file = session.code_file(FIRST, &code, world!()).unwrap();
    let paper = first
        .store_code(&session.standing(), file)
        .unwrap()
        .with(code);
    let end = &paper.code[paper.code.len() - 9..];
    let confirmed = paper.confirm(&session, end, NOW).unwrap();
    save(&mut first, &mut session, &confirmed, Outcome::Saved);
    let confirmed_save = fs::read(layout.main()).unwrap();
    assert!(first.has_valid_code(&session.standing(), NOW));
    let interrupted = first.files().sync_current_to_second(NOW + 1);
    let unavailable = fs::read_dir(second).is_err();
    online();
    assert!(unavailable);
    assert!(matches!(
        interrupted,
        Err(StoreError::Disk(DiskError::NotFound | DiskError::Other(_)))
    ));
    assert_eq!(first.second_ok(), Some(NOW));
    assert!(inventory(second) == before);

    let latest = edit(&session, id, "reconnected");
    save(&mut first, &mut session, &latest, Outcome::Saved);
    sync(&mut first, NOW + 2);
    let saved = inventory(second);
    assert!(saved == inventory(&layout.backups()));
    assert!(
        before
            .iter()
            .all(|(name, bytes)| saved.get(name) == Some(bytes))
    );
    assert!(saved.values().any(|b| *b == offline_save));
    assert!(saved.values().any(|b| *b == confirmed_save));
    assert!(saved.keys().any(|path| path.ends_with(&paper.file_name)));
    let current = fs::read(layout.main()).unwrap();
    drop((latest, confirmed, changed, session, first));
    fs::rename(&layout.root, root.join("unavailable")).unwrap();

    restore_from_second(root, second, &current, id, &paper.code);
    assert!(inventory(second) == saved);
}

fn restore_from_second(root: &Path, second: &Path, current: &[u8], id: Id, code: &str) {
    for (target, by_code) in [("from-master", false), ("from-code", true)] {
        let (disk, mut dest) = local(root.join(target));
        assert!(!dest.root.try_exists().unwrap());
        dest.second = Some(second.to_owned());
        let mut fresh = desk(&disk, &dest);
        let Look::Choose(copies) = fresh.look(false).unwrap() else {
            panic!("missing local data must lead to backup selection");
        };
        assert!(
            copies
                .iter()
                .all(|c| c.place == Place::Backup && c.path.starts_with(second))
        );
        assert!(fs::read(&copies[0].path).unwrap() == current);
        let mut restored = if by_code {
            let files = fresh.recovery_files(&copies);
            let recovered = password_by_code(&files, code, world!()).unwrap();
            enter(&mut fresh, &copies, &recovered, true)
        } else {
            enter(&mut fresh, &copies, FIRST, false)
        };
        assert!(restored.must_save());
        assert_eq!(restored.must_change_password(), by_code);
        check(restored.vault(), id, "reconnected");
        let mut local = restored.vault().clone();
        if by_code {
            assert!(matches!(
                restored.begin_save(&local, world!()),
                Err(Error::NewPasswordFirst)
            ));
            local = restored
                .with_new_password(None, NEXT, kdf(), world!())
                .unwrap();
        }
        save(&mut fresh, &mut restored, &local, Outcome::Saved);
        assert!(!restored.must_change_password());
        // Restore the matching recovery file too, unless the mandatory
        // password change started a new period with no code of its own.
        assert_eq!(fresh.has_valid_code(&restored.standing(), NOW), !by_code);
        drop((local, restored, fresh));
        dest.second = None;
        let password = if by_code { NEXT } else { FIRST };
        let mut standalone = desk(&disk, &dest);
        let reopened = reopen(&mut standalone, password);
        check(reopened.vault(), id, "reconnected");
        assert_eq!(
            standalone.has_valid_code(&reopened.standing(), NOW),
            !by_code
        );
    }
}
