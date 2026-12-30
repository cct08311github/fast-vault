//! The whole way from file to vault and back, on a disk that can fail.
use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

use vault_core::grant;
use vault_core::kdbx::{Database, Locked};
use vault_core::kdf::{Argon2Variant, Argon2Version, CompositeKey, KdfParams};
use vault_core::meta::Id;
use vault_core::random::SystemRandom;
use vault_core::sidefile::{Draft, DraftField};
use vault_core::tree::FieldEdit;
use vault_core::vault::Vault;
use vault_core::xml::Element;
use vault_flow::drafts::OtherDraft;
use vault_flow::recovery::{NewCode, generate, password_by_code};
use vault_flow::session::as_new_entry;
use vault_flow::{
    After, Copy, Desk, DraftBox, Error, Look, Opened, Place, Replaces, Result, Session, World,
};
use vault_store::Store;
use vault_store::fake::{Content, CrashMode, FakeDisk, Variant};
use vault_store::files::{Outcome, Swap};
use vault_store::names::Layout;
use zeroize::Zeroizing;

const ONE: &str = "tulip7 Kanban glacier ox";
const TWO: &str = "velvet9 Orbit pickle dune";
const NOW: i64 = 1_798_117_227;

fn layout() -> Layout {
    Layout {
        root: PathBuf::from("/r"),
        second: Some(PathBuf::from("/second")),
    }
}

fn main_path() -> PathBuf {
    layout().main()
}

fn disk() -> FakeDisk {
    let d = FakeDisk::new();
    d.put(&PathBuf::from("/second/readme.txt"), b"x");
    d
}

fn desk(d: &FakeDisk) -> Desk<'_> {
    Desk::new(Store::new(d, layout()))
}

fn kdf(salt: u8) -> KdfParams {
    KdfParams::Argon2 {
        variant: Argon2Variant::Id,
        version: Argon2Version::V13,
        memory_bytes: 64 << 10,
        iterations: 1,
        parallelism: 1,
        salt: vec![salt; 32],
    }
}

fn world(rng: &mut SystemRandom) -> World<'_> {
    World {
        physical_memory: 8 << 30,
        now: NOW,
        rng,
    }
}

macro_rules! w {
    () => {
        &mut world(&mut SystemRandom)
    };
}

fn save(desk: &mut Desk, session: &mut Session, changed: &Vault) -> (Outcome, After) {
    let (cipher, next) = session.begin_save(changed, w!()).unwrap();
    let report = desk.save(&cipher, NOW);
    let after = session.end_save(next, &report, w!()).unwrap();
    (report.outcome, after)
}

fn saved(desk: &mut Desk, session: &mut Session, changed: &Vault) {
    let (outcome, after) = save(desk, session, changed);
    assert_eq!(outcome, Outcome::Saved);
    assert!(matches!(after, After::Done(again) if again.is_empty()));
}

#[test]
fn a_view_or_stale_revision_cannot_start_a_save() {
    let d = disk();
    let (mut desk, mut session, _) = start(&d);
    let old = session.vault().clone();
    let mut view = session.view();
    assert!(matches!(
        view.begin_save(&old, w!()),
        Err(Error::Vault(vault_core::error::Error::ReadOnly))
    ));
    let other_disk = disk();
    let (_, other, _) = start(&other_disk);
    assert_eq!(other.vault().revision(), old.revision());
    assert_ne!(other.vault().vault_id().unwrap(), old.vault_id().unwrap());
    assert!(matches!(
        session.begin_save(other.vault(), w!()),
        Err(Error::NotInPlace)
    ));
    saved(&mut desk, &mut session, &old);
    assert!(matches!(
        session.begin_save(&old, w!()),
        Err(Error::NotInPlace)
    ));
}

#[test]
fn entering_an_applied_but_unconfirmed_choice_requires_a_fresh_look() {
    for cannot_write in [false, true] {
        let d = disk();
        let (_, _, id) = start(&d);
        d.delete(&layout().state());
        let mut desk = desk(&d);
        let copies = ready(&mut desk);
        let (_, opened) = desk.open_first(&copies, ONE, w!()).unwrap();
        d.set_read_only(&layout().state(), cannot_write);
        // Startup and the two checks before applying the choice can read it.
        let reads = std::cell::Cell::new(0);
        d.before_read(
            move |p| {
                if p == main_path() {
                    reads.set(reads.get() + 1);
                }
                reads.get() == 4
            },
            |disk, path| disk.set_closed(path, true),
        );
        assert_eq!(
            enter(&mut desk, opened, &copies, false).err(),
            Some(Error::ChoiceUnconfirmed {
                reason: vault_store::disk::DiskError::Busy,
                state_not_written: cannot_write,
            })
        );
        assert_eq!(desk.record_missing(), cannot_write);
        d.set_read_only(&layout().state(), false);
        d.set_closed(&main_path(), false);
        assert_eq!(password(&unlock(&mut desk, ONE), &id), "x1");
        assert!(!desk.record_missing());
    }
}

#[test]
fn a_late_success_cannot_confirm_a_different_folder_even_for_the_same_version() {
    let d = disk();
    let (mut desk, _, _) = start(&d);
    let copying = desk.files();
    let other = PathBuf::from("/different");
    desk.set_second(Some(other.clone()));
    let late = copying.sync_current_to_second(NOW).unwrap().unwrap();
    assert_eq!(desk.second_done(late, NOW), Err(Error::NotInPlace));
    assert_eq!(desk.second_ok(), None);
    d.put(&other.join("readme.txt"), b"test");
    let fresh = desk
        .files()
        .sync_current_to_second(NOW + 1)
        .unwrap()
        .unwrap();
    desk.second_done(fresh, NOW + 1).unwrap();
    assert_eq!(desk.second_ok(), Some(NOW + 1));
    desk.set_second(None);
    assert_eq!(desk.second_done(fresh, NOW + 2), Err(Error::NotInPlace));
    assert_eq!(desk.second_ok(), None);
}

#[test]
fn second_location_confirmation_must_match_the_current_vault() {
    let d = disk();
    let (mut desk, mut session, id) = start(&d);
    let verified = desk.files().sync_current_to_second(NOW).unwrap().unwrap();
    desk.second_done(verified, NOW).unwrap();
    let changed = with_password(&session, &id, "x2");
    saved(&mut desk, &mut session, &changed);
    assert_eq!(desk.second_done(verified, NOW + 1), Err(Error::NotInPlace));
    assert_eq!(desk.second_ok(), Some(NOW));
    let latest = desk
        .files()
        .sync_current_to_second(NOW + 2)
        .unwrap()
        .unwrap();
    desk.second_done(latest, NOW + 2).unwrap();
    assert_eq!(desk.second_ok(), Some(NOW + 2));
}

#[test]
fn an_offline_second_folder_is_not_first_use_when_no_local_file_remains() {
    let missing = FakeDisk::new();
    let d = disk();
    d.set_offline(Path::new("/second"), true);
    for skip in [false, true] {
        assert!(desk(&missing).look(skip).is_err());
        assert!(desk(&d).look(skip).is_err());
    }
    d.set_offline(Path::new("/second"), false);
    assert!(matches!(desk(&d).look(false), Ok(Look::New)));
}

#[test]
fn a_period_disappearing_after_listing_the_second_location_is_not_first_use() {
    let d = disk();
    let period = Path::new("/second/11111111");
    d.put(&period.join("readme.txt"), b"test");
    d.miss_next_list(period);
    assert!(desk(&d).look(false).is_err());
    assert!(matches!(desk(&d).look(false), Ok(Look::New)));
}

#[test]
fn unreadable_backup_is_not_an_empty_vault() {
    let d = disk();
    let s = Store::new(&d, layout());
    let file = s.backup(&[1; 16], 1, NOW, b"synthetic").unwrap();
    d.set_closed(&file, true);
    assert!(desk(&d).look(false).is_err());
}

/// A saved vault with one entry.
fn start(d: &FakeDisk) -> (Desk<'_>, Session, Id) {
    let mut desk = desk(d);
    assert!(matches!(desk.look(false).unwrap(), Look::New));
    let mut session = Session::create(ONE, kdf(1), w!()).unwrap();
    assert!(session.must_save());
    let mut vault = session.vault().clone();
    let group = vault.groups()[0].id;
    let edits = [edit("Title", "a"), edit("Password", "x1")];
    let id = vault
        .add_entry(&group, &edits, NOW, &mut SystemRandom)
        .unwrap();
    saved(&mut desk, &mut session, &vault);
    (desk, session, id)
}

fn edit<'a>(name: &'a str, value: &'a str) -> FieldEdit<'a> {
    FieldEdit {
        name,
        value: Some(value),
        protected: false,
    }
}

fn with_password(session: &Session, id: &Id, password: &str) -> Vault {
    let mut vault = session.vault().clone();
    vault
        .edit_entry(id, &[edit("Password", password)], NOW)
        .unwrap();
    vault
}

fn password(session: &Session, id: &Id) -> String {
    session.vault().field(id, "Password").unwrap().to_string()
}

fn ready(desk: &mut Desk) -> Vec<Copy> {
    match desk.look(false).unwrap() {
        Look::Ready(copies) => copies,
        Look::New => panic!("nothing found"),
        Look::Choose(c) => panic!("asked to choose among {}", c.len()),
    }
}

fn enter(desk: &mut Desk, opened: Opened, seen: &[Copy], by_code: bool) -> Result<Session> {
    let on_disk = desk.enter(&opened.facts()?, seen, NOW)?;
    Ok(opened.into_session(on_disk, by_code))
}

fn load(drafts: &mut DraftBox, session: &mut Session, with: &str) -> Result<Vec<OtherDraft>> {
    let read = drafts.read()?;
    drafts.open(read, session, with, w!())
}

fn make_code(desk: &Desk, session: &Session, password: &str) -> Result<NewCode> {
    code_at(desk, session, password, NOW)
}

fn code_at(desk: &Desk, session: &Session, password: &str, now: i64) -> Result<NewCode> {
    let standing = session.standing();
    if !desk.in_place(&standing) {
        return Err(Error::NotInPlace);
    }
    let code = generate(&mut SystemRandom)?;
    let mut rng = SystemRandom;
    let mut world = world(&mut rng);
    world.now = now;
    let file = session.code_file(password, &code, &mut world)?;
    Ok(desk.store_code(&standing, file)?.with(code))
}

fn by_code(desk: &Desk, copies: &[Copy], code: &str) -> Result<Zeroizing<String>> {
    password_by_code(&desk.recovery_files(copies), code, w!())
}

/// Files that could not be removed, and files not known to be ours.
fn forget(desk: &Desk, session: &Session, password: &str) -> Result<(usize, usize)> {
    let leave = session.forget(password, &world(&mut SystemRandom))?;
    let left = desk.forget_old_periods(&leave)?;
    Ok((left.stuck, left.unknown))
}

fn choose(desk: &mut Desk) -> Vec<Copy> {
    match desk.look(false).unwrap() {
        Look::Choose(copies) => copies,
        _ => panic!("not asked to choose"),
    }
}

fn unlock(desk: &mut Desk, password: &str) -> Session {
    let copies = ready(desk);
    let (n, opened) = desk.open_first(&copies, password, w!()).unwrap();
    assert_eq!(n, 0);
    enter(desk, opened, &copies, false).unwrap()
}

fn draft(session: &Session, entry: Id, password: &str) -> Draft {
    let field = |name: &str, value: &str| DraftField {
        name: name.into(),
        value: value.to_string().into(),
        protected: false,
    };
    Draft {
        entry,
        group: session.vault().groups()[0].id,
        fields: vec![field("Title", "a"), field("Password", password)],
    }
}

/// The main file as another program would save it.
fn elsewhere(d: &FakeDisk, old: &str, new: &str, change: impl FnOnce(&mut Database)) {
    let file = Locked::parse(&d.get(&main_path()).unwrap()).unwrap();
    let key = |k: &KdfParams, p| {
        let p = CompositeKey::from_password(p);
        k.derive(&p, 8 << 30).unwrap()
    };
    let mut db = file.open(&key(file.kdf(), old), &mut SystemRandom).unwrap();
    change(&mut db);
    db.kdf = kdf(77);
    let bytes = db.write(&key(&db.kdf, new), &mut SystemRandom).unwrap();
    d.put(&main_path(), &bytes);
}

fn top(db: &mut Database) -> &mut Element {
    let root = db.root.child_mut("Root").unwrap();
    root.child_mut("Group").unwrap()
}

/// The state after a clean power cut.
fn restart(d: &FakeDisk) -> FakeDisk {
    let all = Variant {
        names: u64::MAX,
        content: Content::Durable,
    };
    d.reboot(all)
}

#[test]
fn save_lock_and_unlock() {
    let d = disk();
    let (mut desk, mut session, id) = start(&d);
    let changed = with_password(&session, &id, "x2");
    saved(&mut desk, &mut session, &changed);
    let changed = with_password(&session, &id, "x3");
    saved(&mut desk, &mut session, &changed);
    assert!(session.lock(None, w!()).unwrap().is_none());
    desk.lock();
    let copies = ready(&mut desk);
    let wrong = desk.open_first(&copies, TWO, w!());
    assert_eq!(wrong.err(), Some(Error::WrongPassword));
    let session = unlock(&mut desk, ONE);
    assert_eq!(password(&session, &id), "x3");
    assert!(!session.must_save());
}

#[test]
fn locking_during_a_save_still_finishes_it() {
    let d = disk();
    let (mut desk, mut session, id) = start(&d);
    let changed = with_password(&session, &id, "x2");
    let (cipher, next) = session.begin_save(&changed, w!()).unwrap();
    assert_eq!(
        session.begin_save(&changed, w!()).err(),
        Some(Error::SaveInProgress)
    );
    // The edit is not reported yet, so it is kept as a draft as well.
    let mut drafts = DraftBox::new(desk.files());
    let bytes = session.lock(Some(&draft_of(&next_password("x2"), id)), w!());
    let name = drafts
        .put(bytes.unwrap().unwrap(), Replaces::Nothing)
        .unwrap();
    drop(next);
    assert_eq!(desk.save(&cipher, NOW).outcome, Outcome::Saved);
    desk.lock();
    drafts.finish(name);
    drafts.tidy();
    assert!(desk.files().drafts().unwrap().is_empty());
    assert_eq!(password(&unlock(&mut desk, ONE), &id), "x2");
}

fn next_password(value: &str) -> Vec<DraftField> {
    vec![DraftField {
        name: "Password".into(),
        value: value.to_string().into(),
        protected: true,
    }]
}

fn draft_of(fields: &[DraftField], entry: Id) -> Draft {
    let copy = |f: &DraftField| DraftField {
        name: f.name.clone(),
        value: f.value.clone(),
        protected: f.protected,
    };
    Draft {
        entry,
        group: [1; 16],
        fields: fields.iter().map(copy).collect(),
    }
}

#[test]
fn an_edit_of_a_file_changed_elsewhere_comes_back_as_a_draft() {
    let d = disk();
    let (mut desk, mut session, id) = start(&d);
    elsewhere(&d, ONE, ONE, |db| {
        let entry = top(db).elements_mut().find(|e| e.name == "Entry").unwrap();
        let mut strings = entry.elements_mut().filter(|e| e.name == "String");
        let title = strings.find(|e| e.text_of("Key").as_deref() == Some("Title"));
        title.unwrap().set_text("Value", "theirs");
    });
    let changed = with_password(&session, &id, "x2");
    let (outcome, after) = save(&mut desk, &mut session, &changed);
    assert_eq!(outcome, Outcome::ChangedElsewhere);
    assert!(matches!(after, After::Reload));
    assert_eq!(password(&session, &id), "x1");
    let mut drafts = DraftBox::new(desk.files());
    let mine = draft(&session, id, "x2");
    let bytes = session.lock(Some(&mine), w!()).unwrap().unwrap();
    drafts.put(bytes, Replaces::Nothing);

    // It is not applied over what the other program wrote; both can stay.
    let mut session = unlock(&mut desk, ONE);
    assert_eq!(load(&mut drafts, &mut session, ONE), Ok(vec![]));
    let (_, open) = session.drafts().next().unwrap();
    let copy = as_new_entry(open, "（衝突副本）", w!()).unwrap();
    let mut vault = session.vault().clone();
    vault.apply_draft(&copy, NOW).unwrap();
    saved(&mut desk, &mut session, &vault);
    assert_eq!(session.vault().entries().len(), 2);
    assert_eq!(password(&session, &id), "x1");
    assert_eq!(password(&session, &copy.entry), "x2");
}

#[test]
fn a_draft_whose_save_went_through_after_all_is_not_offered() {
    let d = disk();
    let (mut desk, mut session, id) = start(&d);
    let mut drafts = DraftBox::new(desk.files());
    let changed = with_password(&session, &id, "x2");
    let (cipher, _) = session.begin_save(&changed, w!()).unwrap();
    // Locked before the answer came.
    let mine = draft(&session, id, "x2");
    let bytes = session.lock(Some(&mine), w!()).unwrap().unwrap();
    assert!(drafts.put(bytes, Replaces::Nothing).is_some());
    assert_eq!(desk.save(&cipher, NOW).outcome, Outcome::Saved);
    desk.lock();

    let mut session = unlock(&mut desk, ONE);
    assert_eq!(load(&mut drafts, &mut session, ONE), Ok(vec![]));
    assert_eq!(session.drafts().count(), 0);
    assert_eq!(password(&session, &id), "x2");
    drafts.tidy();
    assert_eq!(desk.files().drafts().unwrap().len(), 0);
}

#[test]
fn a_grant_cleaned_on_unlock_stays_gone_and_the_others_stay() {
    use base64ct::{Base64, Encoding};
    let d = disk();
    let (mut desk, mut session, a) = start(&d);
    let mut vault = session.vault().clone();
    let group = vault.groups()[0].id;
    let b = vault
        .add_entry(&group, &[edit("Title", "b")], NOW, &mut SystemRandom)
        .unwrap();
    saved(&mut desk, &mut session, &vault);
    drop(session);
    // As if both had been granted here.
    let mut digest = [0; 32];
    elsewhere(&d, ONE, ONE, |db| {
        let meta = db.root.child_mut("Meta").unwrap();
        let data = meta.child_mut("CustomData").unwrap();
        let mut grants = BTreeMap::new();
        for id in [a, b] {
            let key = format!("FastVault.Grant.{}", Base64::encode_string(&id));
            grants.insert(key.clone(), "test".to_owned());
            let item = [
                Element::with_text("Key", &key),
                Element::with_text("Value", "test"),
            ];
            data.push(Element::with("Item", item));
        }
        let is_key = |e: &&Element| e.text_of("Key").as_deref() == Some("FastVault.VersionKey");
        let item = data.elements().find(is_key).unwrap();
        let mut key = [0; 32];
        Base64::decode(item.text_of("Value").unwrap(), &mut key).unwrap();
        digest = grant::digest(&key, &grants);
    });
    let path = layout().state();
    let mut state: serde_json::Value = serde_json::from_slice(&d.get(&path).unwrap()).unwrap();
    state["grants"] = serde_json::json!(digest);
    let bytes = serde_json::to_vec(&state).unwrap();
    d.put(&path, &bytes);
    let mut desk = self::desk(&d);
    let mut session = unlock(&mut desk, ONE);
    assert_eq!(session.vault().grants().len(), 2);
    assert!(!session.must_save());
    let same = session.vault().clone();
    saved(&mut desk, &mut session, &same);
    drop(session);

    // Recycled in another program.
    const BIN: &str = "BwcHBwcHBwcHBwcHBwcHBw==";
    let set_bin = |db: &mut Database, id: &str| {
        let meta = db.root.child_mut("Meta").unwrap();
        meta.set_text("RecycleBinUUID", id);
    };
    elsewhere(&d, ONE, ONE, |db| {
        let id = Base64::encode_string(&a);
        let is_a = |e: &Element| e.text_of("UUID").as_deref() == Some(&id);
        let entry = top(db).elements().find(|e| is_a(e)).unwrap().clone();
        top(db).remove_elements(is_a);
        let bin = [Element::with_text("UUID", BIN), entry];
        top(db).push(Element::with("Group", bin));
        set_bin(db, BIN);
    });
    let session = unlock(&mut desk, ONE);
    assert!(session.must_save());
    // Until that is saved, the record fits what is in the file, so that the
    // other one is not lost with it.
    drop(session);
    let mut session = unlock(&mut desk, ONE);
    assert!(session.must_save());
    assert_eq!(session.vault().grants().len(), 1);
    let same = session.vault().clone();
    saved(&mut desk, &mut session, &same);
    drop(session);
    // Taken out again there.
    elsewhere(&d, ONE, ONE, |db| set_bin(db, "AAAAAAAAAAAAAAAAAAAAAA=="));
    let session = unlock(&mut desk, ONE);
    assert!(session.vault().entries().iter().all(|e| !e.in_bin));
    assert_eq!(session.vault().grants().len(), 1);
}

/// Puts the main file in use by another program, saves `changed`.
fn save_waiting(d: &FakeDisk, desk: &mut Desk, session: &mut Session, changed: &Vault) -> After {
    d.set_busy(&main_path(), true);
    let (outcome, after) = save(desk, session, changed);
    d.set_busy(&main_path(), false);
    assert_eq!(outcome, Outcome::SavedPendingSwap);
    after
}

#[test]
fn a_pending_copy_opens_while_waiting_but_not_after_an_unconfirmed_move() {
    for recorded in [false, true] {
        for installed in [false, true] {
            let d = disk();
            let (mut writer, mut session, id) = start(&d);
            let changed = with_password(&session, &id, "x2");
            save_waiting(&d, &mut writer, &mut session, &changed);
            drop((writer, session));
            d.set_busy(&main_path(), true);
            if !recorded {
                d.delete(&layout().state());
            }
            let mut desk = desk(&d);
            let copies = if recorded {
                ready(&mut desk)
            } else {
                choose(&mut desk)
            };
            let pending = copies.iter().find(|c| c.place == Place::Pending).unwrap();
            let path = pending.path.clone();
            let opened = desk.open(pending, ONE, w!()).unwrap();
            if installed {
                d.set_busy(&main_path(), false);
                d.close_after_move(path.clone(), main_path());
            }
            let result = enter(&mut desk, opened, &copies, false);
            if installed {
                assert!(d.get(&path).is_none());
                assert_eq!(
                    result.err(),
                    Some(Error::ChoiceUnconfirmed {
                        reason: vault_store::disk::DiskError::Busy,
                        state_not_written: false,
                    })
                );
            } else {
                assert!(d.get(&path).is_some());
                assert_eq!(password(&result.unwrap(), &id), "x2");
            }
            d.set_closed(&main_path(), false);
            assert_eq!(password(&unlock(&mut desk, ONE), &id), "x2");
            assert!(desk.settled());
        }
    }
}

#[test]
fn an_occupied_main_file_loses_nothing() {
    let d = disk();
    let (mut desk, mut session, id) = start(&d);
    d.set_busy(&main_path(), true);
    for n in 2..5 {
        let changed = with_password(&session, &id, &format!("x{n}"));
        let (cipher, next) = session.begin_save(&changed, w!()).unwrap();
        let report = desk.save(&cipher, NOW);
        assert_eq!(report.outcome, Outcome::SavedPendingSwap);
        session.end_save(next, &report, w!()).unwrap();
    }
    drop(session);
    desk.lock();
    let d = restart(&d);
    let mut desk = self::desk(&d);
    d.set_busy(&main_path(), false);
    let session = unlock(&mut desk, ONE);
    assert_eq!(password(&session, &id), "x4");
}

#[test]
fn open_first_distinguishes_a_busy_newer_backup_from_a_rejected_key() {
    let d = disk();
    let (desk, _, _) = start(&d);
    let copies = desk.backups().unwrap();
    let good = &copies[0];
    let mut busy = good.clone();
    busy.path = good.path.with_file_name("temporary.kdbx");
    d.put(&busy.path, &d.get(&good.path).unwrap());
    d.set_closed(&busy.path, true);
    let (at, opened) = desk.open_first([&busy, good], ONE, w!()).unwrap();
    assert_eq!(at, 1);
    assert_eq!(
        opened.skipped_error,
        Some(Error::Files(vault_store::Error::Disk(
            vault_store::disk::DiskError::Busy
        )))
    );
    for order in [[&busy, good], [good, &busy]] {
        assert_eq!(
            desk.open_first(order, TWO, w!()).err(),
            Some(Error::MixedOpenFailure)
        );
    }
}

#[test]
fn a_waiting_password_change_opens_with_either_password() {
    for newer in [true, false] {
        let d = disk();
        let (mut desk, mut session, id) = start(&d);
        let changed = session
            .with_new_password(Some(ONE), TWO, kdf(2), w!())
            .unwrap();
        save_waiting(&d, &mut desk, &mut session, &changed);
        assert_eq!(
            make_code(&desk, &session, TWO).err(),
            Some(Error::NotInPlace)
        );
        drop(session);
        desk.lock();
        let d = restart(&d);
        let mut desk = self::desk(&d);
        assert_eq!(desk.retry().unwrap().0, Swap::NeedsPassword);
        let copies = ready(&mut desk);
        assert_eq!(copies.len(), 2);
        assert_eq!(copies[0].place, Place::Pending);
        let with = if newer { TWO } else { ONE };
        let (n, opened) = desk.open_first(&copies, with, w!()).unwrap();
        assert_eq!(n, usize::from(!newer));
        let mut session = enter(&mut desk, opened, &copies, false).unwrap();
        assert!(desk.settled());
        assert_eq!(password(&session, &id), "x1");
        let changed = with_password(&session, &id, "x2");
        saved(&mut desk, &mut session, &changed);
        assert_eq!(ready(&mut desk).len(), 1);
        // What was not chosen is still among the backups.
        let other = if newer { ONE } else { TWO };
        let backups = desk.backups().unwrap();
        assert!(desk.open_first(&backups, other, w!()).is_ok());
    }
}

#[test]
fn an_interrupted_rekey_preserves_both_choices_until_the_password_is_confirmed() {
    for installed in [false, true] {
        for newer in [true, false] {
            let d = disk();
            let (mut desk, mut session, id) = start(&d);
            let changed = session
                .with_new_password(Some(ONE), TWO, kdf(2), w!())
                .unwrap();
            save_waiting(&d, &mut desk, &mut session, &changed);
            drop((desk, session));
            let start = Store::new(&d, layout()).startup().unwrap();
            let old = start.state.unwrap().current.unwrap();
            let waiting = &start.pending[0].path;
            let previous = layout()
                .root
                .join(vault_store::names::previous_name(old.revision).unwrap());
            let before = d.get(&main_path()).unwrap();
            let after = d.get(waiting).unwrap();
            d.put(&previous, &before);
            d.delete(&main_path());
            if installed {
                d.put(&main_path(), &after);
                d.delete(waiting);
            }
            let mut desk = self::desk(&d);
            assert_eq!(
                desk.retry().unwrap().0,
                Swap::NeedsPassword,
                "installed={installed}"
            );
            let choices = ready(&mut desk);
            assert_eq!(choices.len(), 2);
            assert_eq!(choices[0].hash, vault_store::hash(&after));
            assert_eq!(
                choices[0].place,
                if installed {
                    Place::Main
                } else {
                    Place::Pending
                }
            );
            assert_eq!(choices[1].place, Place::Previous);
            assert_eq!(choices[1].path, previous);
            assert_eq!(d.get(&previous).unwrap(), before);
            let with = if newer { TWO } else { ONE };
            let (at, opened) = desk.open_first(&choices, with, w!()).unwrap();
            assert_eq!(at, usize::from(!newer));
            let session = enter(&mut desk, opened, &choices, false).unwrap();
            assert_eq!(password(&session, &id), "x1");
            assert!(desk.settled());
            assert_eq!(
                d.get(&main_path()).unwrap(),
                if newer { after } else { before }
            );
            assert!(d.get(&previous).is_none());
            let other = if newer { ONE } else { TWO };
            assert!(
                desk.open_first(&desk.backups().unwrap(), other, w!())
                    .is_ok()
            );
        }
    }
}

#[test]
fn drafts_survive_locking_and_a_new_password() {
    let d = disk();
    let (mut desk, session, id) = start(&d);
    let mut drafts = DraftBox::new(desk.files());
    let mine = draft(&session, id, "from the draft");
    let bytes = session.lock(Some(&mine), w!()).unwrap().unwrap();
    // The disk is full at first.
    d.set_full(true);
    assert!(drafts.put(bytes, Replaces::Nothing).is_none());
    assert!(!drafts.retry());
    d.set_full(false);
    assert!(drafts.retry());
    desk.lock();

    let mut session = unlock(&mut desk, ONE);
    assert_eq!(load(&mut drafts, &mut session, ONE), Ok(vec![]));
    assert_eq!(session.drafts().count(), 1);
    let changed = session
        .with_new_password(Some(ONE), TWO, kdf(2), w!())
        .unwrap();
    let After::Done(again) = save_waiting(&d, &mut desk, &mut session, &changed) else {
        panic!("not saved");
    };
    assert_eq!(again.len(), 1);
    for (old, bytes) in again {
        assert!(drafts.put(bytes, Replaces::Same(old)).is_some());
    }
    assert_eq!(desk.files().drafts().unwrap().len(), 2);
    drop(session);

    // After a restart either file leads to the draft, once.
    for (with, waits) in [(TWO, false), (ONE, true)] {
        let d = restart(&d);
        let mut desk = self::desk(&d);
        let mut drafts = DraftBox::new(desk.files());
        let copies = ready(&mut desk);
        let (_, opened) = desk.open_first(&copies, with, w!()).unwrap();
        let mut session = enter(&mut desk, opened, &copies, false).unwrap();
        let other = load(&mut drafts, &mut session, with).unwrap();
        assert_eq!(other.len(), usize::from(waits));
        let all: Vec<_> = session.drafts().map(|(n, d)| (n.to_owned(), d)).collect();
        assert_eq!(all.len(), 1);
        drafts.tidy();
        assert_eq!(desk.files().drafts().unwrap().len(), 1 + other.len());
        let (name, mine) = &all[0];
        let mut changed = session.vault().clone();
        changed.apply_draft(mine, NOW).unwrap();
        saved(&mut desk, &mut session, &changed);
        session.drop_draft(name);
        drafts.finish(name.clone());
        drafts.tidy();
        assert_eq!(desk.files().drafts().unwrap().len(), other.len());
        assert_eq!(password(&session, &id), "from the draft");
    }
}

/// What the user last typed was not written yet when the older draft goes.
#[test]
fn a_newer_draft_outlives_the_one_it_replaces() {
    for back_in_time in [false, true] {
        let d = disk();
        let (mut desk, session, id) = start(&d);
        let mut drafts = DraftBox::new(desk.files());
        let mine = draft(&session, id, "older");
        let bytes = session.lock(Some(&mine), w!()).unwrap().unwrap();
        let older = drafts.put(bytes, Replaces::Nothing).unwrap();
        let session = unlock(&mut desk, ONE);
        let mine = draft(&session, id, "newer");
        let bytes = session.lock(Some(&mine), w!()).unwrap().unwrap();
        d.set_full(true);
        drafts.lock();
        assert!(drafts.put(bytes, Replaces::Older(older.clone())).is_none());

        let mut session = unlock(&mut desk, ONE);
        load(&mut drafts, &mut session, ONE).unwrap();
        assert_eq!(session.drafts().next().unwrap().0, older);
        d.set_full(false);
        if back_in_time {
            assert!(drafts.retry());
        }
        session.drop_draft(&older);
        drafts.finish(older);
        assert!(drafts.retry());
        drafts.tidy();
        drafts.lock();

        let mut session = unlock(&mut desk, ONE);
        load(&mut drafts, &mut session, ONE).unwrap();
        let (_, found) = session.drafts().next().unwrap();
        let field = found.fields.iter().find(|f| f.name == "Password").unwrap();
        assert_eq!(&**field.value, "newer");
        assert_eq!(session.drafts().count(), 1);
    }
}

/// The rewritten draft gets to the disk only after a lock, and then the old
/// main file is chosen.
#[test]
fn a_late_rewrite_does_not_cost_the_older_draft() {
    let d = disk();
    let (mut desk, session, id) = start(&d);
    let mut drafts = DraftBox::new(desk.files());
    let mine = draft(&session, id, "mine");
    let bytes = session.lock(Some(&mine), w!()).unwrap().unwrap();
    drafts.put(bytes, Replaces::Nothing).unwrap();
    desk.lock();
    let mut session = unlock(&mut desk, ONE);
    load(&mut drafts, &mut session, ONE).unwrap();
    let changed = session
        .with_new_password(Some(ONE), TWO, kdf(2), w!())
        .unwrap();
    let After::Done(again) = save_waiting(&d, &mut desk, &mut session, &changed) else {
        panic!("not saved");
    };
    d.set_full(true);
    for (old, bytes) in again {
        assert!(drafts.put(bytes, Replaces::Same(old)).is_none());
    }
    drafts.lock();
    desk.lock();
    drop(session);
    d.set_full(false);

    let copies = ready(&mut desk);
    let (n, opened) = desk.open_first(&copies, ONE, w!()).unwrap();
    assert_eq!(n, 1);
    let mut session = enter(&mut desk, opened, &copies, false).unwrap();
    assert!(drafts.retry());
    drafts.tidy();
    let other = load(&mut drafts, &mut session, ONE).unwrap();
    assert_eq!((session.drafts().count(), other.len()), (1, 1));
    // The other password opens that one as well and takes neither away.
    let other = load(&mut drafts, &mut session, TWO).unwrap();
    assert_eq!((session.drafts().count(), other.len()), (2, 0));
}

/// The password is changed twice, and the disk is full at the first of them.
#[test]
fn a_draft_follows_the_last_of_two_new_passwords() {
    const THREE: &str = "a third password for this vault";
    let d = disk();
    let (mut desk, session, id) = start(&d);
    let mut drafts = DraftBox::new(desk.files());
    let mine = draft(&session, id, "mine");
    let bytes = session.lock(Some(&mine), w!()).unwrap().unwrap();
    drafts.put(bytes, Replaces::Nothing).unwrap();
    desk.lock();
    let mut session = unlock(&mut desk, ONE);
    load(&mut drafts, &mut session, ONE).unwrap();
    for (n, (old, new)) in [(ONE, TWO), (TWO, THREE)].into_iter().enumerate() {
        let kdf = kdf(n as u8 + 2);
        let changed = session.with_new_password(Some(old), new, kdf, w!());
        let (_, after) = save(&mut desk, &mut session, &changed.unwrap());
        let After::Done(again) = after else {
            panic!("not saved");
        };
        assert_eq!(again.len(), 1);
        d.set_full(new == TWO);
        for (old, bytes) in again {
            assert_eq!(
                drafts.put(bytes, Replaces::Same(old)).is_some(),
                new == THREE
            );
        }
        d.set_full(false);
    }
    assert!(drafts.retry());
    drafts.tidy();
    drafts.lock();
    desk.lock();

    let mut session = unlock(&mut desk, THREE);
    assert_eq!(load(&mut drafts, &mut session, THREE), Ok(vec![]));
    assert_eq!(session.drafts().count(), 1);
}

/// Two drafts from before two changes of password, opened one after the other.
#[test]
fn drafts_of_two_old_passwords_are_open_together() {
    const THREE: &str = "a third password for this vault";
    let d = disk();
    let (mut desk, mut session, id) = start(&d);
    let mut drafts = DraftBox::new(desk.files());
    for (n, (old, new)) in [(ONE, TWO), (TWO, THREE)].into_iter().enumerate() {
        let mine = draft(&session, id, old);
        let bytes = session.lock(Some(&mine), w!()).unwrap().unwrap();
        drafts.put(bytes, Replaces::Nothing).unwrap();
        desk.lock();
        session = unlock(&mut desk, old);
        let kdf = kdf(n as u8 + 2);
        let changed = session.with_new_password(Some(old), new, kdf, w!());
        save_waiting(&d, &mut desk, &mut session, &changed.unwrap());
    }

    let other = load(&mut drafts, &mut session, ONE).unwrap();
    assert_eq!((session.drafts().count(), other.len()), (1, 1));
    let other = load(&mut drafts, &mut session, TWO).unwrap();
    assert_eq!((session.drafts().count(), other.len()), (2, 0));
}

/// The state after a change of password and one more edit, written late.
#[test]
fn a_late_draft_replaces_the_rewritten_one() {
    let d = disk();
    let (mut desk, session, id) = start(&d);
    let mut drafts = DraftBox::new(desk.files());
    let mine = draft(&session, id, "mine");
    let bytes = session.lock(Some(&mine), w!()).unwrap().unwrap();
    drafts.put(bytes, Replaces::Nothing).unwrap();
    desk.lock();
    let mut session = unlock(&mut desk, ONE);
    load(&mut drafts, &mut session, ONE).unwrap();
    let changed = session
        .with_new_password(Some(ONE), TWO, kdf(2), w!())
        .unwrap();
    let cipher_and_next = session.begin_save(&changed, w!()).unwrap();
    let report = desk.save(&cipher_and_next.0, NOW);
    let After::Done(again) = session.end_save(cipher_and_next.1, &report, w!()).unwrap() else {
        panic!("not saved");
    };
    for (old, bytes) in again {
        drafts.put(bytes, Replaces::Same(old)).unwrap();
    }
    drafts.tidy();
    let name = session.drafts().next().unwrap().0.to_owned();
    let mine = draft(&session, id, "newer");
    let bytes = session.lock(Some(&mine), w!()).unwrap().unwrap();
    drafts.lock();
    d.set_full(true);
    assert!(drafts.put(bytes, Replaces::Older(name)).is_none());
    let mut session = unlock(&mut desk, TWO);
    load(&mut drafts, &mut session, TWO).unwrap();
    d.set_full(false);
    assert!(drafts.retry());
    drafts.tidy();
    drafts.lock();
    let mut session = unlock(&mut desk, TWO);
    assert_eq!(load(&mut drafts, &mut session, TWO), Ok(vec![]));
    let (_, found) = session.drafts().next().unwrap();
    let field = found.fields.iter().find(|f| f.name == "Password").unwrap();
    assert_eq!(&**field.value, "newer");
    assert_eq!(session.drafts().count(), 1);
}

/// The main file is chosen again after a change of password that waits.
#[test]
fn the_older_file_still_has_its_draft() {
    let d = disk();
    let (mut desk, session, id) = start(&d);
    let mut drafts = DraftBox::new(desk.files());
    let mine = draft(&session, id, "from the draft");
    let bytes = session.lock(Some(&mine), w!()).unwrap().unwrap();
    drafts.put(bytes, Replaces::Nothing).unwrap();
    desk.lock();
    let mut session = unlock(&mut desk, ONE);
    load(&mut drafts, &mut session, ONE).unwrap();
    let changed = session
        .with_new_password(Some(ONE), TWO, kdf(2), w!())
        .unwrap();
    let After::Done(again) = save_waiting(&d, &mut desk, &mut session, &changed) else {
        panic!("not saved");
    };
    for (old, bytes) in again {
        drafts.put(bytes, Replaces::Same(old)).unwrap();
    }
    // Locked without a restart, with the draft changed once more.
    let name = session.drafts().next().unwrap().0.to_owned();
    let mine = draft(&session, id, "changed again");
    let bytes = session.lock(Some(&mine), w!()).unwrap().unwrap();
    drafts.lock();
    drafts.put(bytes, Replaces::Older(name)).unwrap();
    desk.lock();

    let copies = ready(&mut desk);
    let (n, opened) = desk.open_first(&copies, ONE, w!()).unwrap();
    assert_eq!(n, 1);
    let mut session = enter(&mut desk, opened, &copies, false).unwrap();
    let other = load(&mut drafts, &mut session, ONE).unwrap();
    let (_, found) = session.drafts().next().unwrap();
    let field = found.fields.iter().find(|f| f.name == "Password").unwrap();
    assert_eq!(&**field.value, "from the draft");
    // The last one needs the password that was not chosen; the one between
    // was replaced by it.
    assert_eq!(other.len(), 1);
}

fn new_code(desk: &mut Desk, session: &mut Session, password: &str) -> String {
    new_code_at(desk, session, password, NOW)
}

fn new_code_at(desk: &mut Desk, session: &mut Session, password: &str, now: i64) -> String {
    let code = code_at(desk, session, password, now).unwrap();
    let end = code.code[code.code.len() - 9..].to_lowercase();
    let wrong = code.confirm(session, "AAAA-AAAA", NOW);
    assert_eq!(wrong.err(), Some(Error::RecoveryCode));
    let vault = code.confirm(session, &end, NOW).unwrap();
    saved(desk, session, &vault);
    desk.files().sync_second(NOW).unwrap();
    desk.drop_earlier_codes(&session.standing(), NOW);
    code.code.to_string()
}

/// The clock was put back between two codes.
#[test]
fn a_later_code_counts_as_later() {
    let d = disk();
    let (mut desk, mut session, _) = start(&d);
    new_code_at(&mut desk, &mut session, ONE, NOW);
    let code = code_at(&desk, &session, ONE, NOW - 300).unwrap();
    desk.drop_earlier_codes(&session.standing(), NOW - 300);
    let copies = ready(&mut desk);
    assert!(by_code(&desk, &copies, &code.code).is_ok());
}

#[test]
fn the_recovery_code_leads_to_a_new_password() {
    let d = disk();
    let (mut desk, mut session, id) = start(&d);
    assert!(!desk.has_valid_code(&session.standing(), NOW));
    let first = new_code(&mut desk, &mut session, ONE);
    let code = new_code_at(&mut desk, &mut session, ONE, NOW + 1);
    assert!(desk.has_valid_code(&session.standing(), NOW));
    let mut drafts = DraftBox::new(desk.files());
    let bytes = session.lock(Some(&draft(&unlock(&mut desk, ONE), id, "draft")), w!());
    drafts
        .put(bytes.unwrap().unwrap(), Replaces::Nothing)
        .unwrap();
    desk.lock();

    let copies = ready(&mut desk);
    // The file of the first code was removed when the second was confirmed.
    assert!(by_code(&desk, &copies, &first).is_err());
    // The local recovery file is gone; the second location still has it.
    for path in d.files() {
        if path.starts_with("/r") && path.to_str().unwrap().contains("recovery-") {
            d.delete(&path);
        }
    }
    let found = by_code(&desk, &copies, &code).unwrap();
    let (_, opened) = desk.open_first(&copies, &found, w!()).unwrap();
    let mut session = enter(&mut desk, opened, &copies, true).unwrap();
    assert!(session.must_change_password());
    assert_eq!(load(&mut drafts, &mut session, &found), Ok(vec![]));
    assert!(desk.has_valid_code(&session.standing(), NOW));
    let changed = with_password(&session, &id, "x2");
    assert_eq!(
        session.begin_save(&changed, w!()).err(),
        Some(Error::NewPasswordFirst)
    );
    let weak = session.with_new_password(None, "12345678", kdf(3), w!());
    assert!(matches!(weak.err(), Some(Error::WeakPassword(_))));
    let changed = session.with_new_password(None, TWO, kdf(3), w!()).unwrap();
    let (outcome, after) = save(&mut desk, &mut session, &changed);
    assert_eq!(outcome, Outcome::Saved);
    assert!(matches!(after, After::Done(again) if again.len() == 1));
    assert!(!session.must_change_password());
    assert!(!desk.has_valid_code(&session.standing(), NOW));

    // The old code opens the backups of its time, until those are given up.
    let old = desk.backups().unwrap();
    let found = by_code(&desk, &old, &code).unwrap();
    assert!(desk.open_first(&old, &found, w!()).is_ok());
    assert_eq!(forget(&desk, &session, TWO), Ok((0, 0)));
    let left = desk.backups().unwrap();
    assert!(!left.is_empty());
    assert!(desk.open_first(&left, ONE, w!()).is_err());
    assert!(by_code(&desk, &left, &code).is_err());
}

#[test]
fn a_code_on_paper_works_even_if_it_was_never_confirmed() {
    let d = disk();
    let (mut desk, mut session, _) = start(&d);
    let first = new_code(&mut desk, &mut session, ONE);
    let printed = code_at(&desk, &session, ONE, NOW + 60).unwrap();
    // As at every start.
    desk.files().sync_second(NOW).unwrap();
    desk.drop_earlier_codes(&session.standing(), NOW + 90);
    let copies = ready(&mut desk);
    assert_eq!(*by_code(&desk, &copies, &first).unwrap(), ONE);
    assert_eq!(*by_code(&desk, &copies, &printed.code).unwrap(), ONE);
    let third = new_code_at(&mut desk, &mut session, ONE, NOW + 120);
    let copies = ready(&mut desk);
    assert_eq!(*by_code(&desk, &copies, &third).unwrap(), ONE);
    assert!(by_code(&desk, &copies, &printed.code).is_err());
}

#[test]
fn a_code_from_before_a_new_password_cannot_be_confirmed_after_it() {
    let d = disk();
    let (mut desk, mut session, _) = start(&d);
    let code = code_at(&desk, &session, ONE, NOW).unwrap();
    let changed = session.with_new_password(Some(ONE), TWO, kdf(2), w!());
    saved(&mut desk, &mut session, &changed.unwrap());
    let end = &code.code[code.code.len() - 9..];
    assert!(code.confirm(&session, end, NOW).is_err());
}

#[test]
fn a_code_leads_to_a_new_password_for_a_vault_with_shared_ids() {
    let d = disk();
    let (mut desk, mut session, id) = start(&d);
    let code = new_code(&mut desk, &mut session, ONE);
    drop(session);
    elsewhere(&d, ONE, ONE, |db| {
        let twin = top(db).child_mut("Entry").unwrap().clone();
        top(db).push(twin);
    });
    let copies = ready(&mut desk);
    let found = by_code(&desk, &copies, &code).unwrap();
    let (_, opened) = desk.open_first(&copies, &found, w!()).unwrap();
    let mut session = enter(&mut desk, opened, &copies, true).unwrap();
    assert!(session.vault().is_read_only() && session.must_change_password());
    // Repairing alone does not lead past the new password.
    let mut repaired = session.vault().clone();
    repaired.repair(&mut SystemRandom).unwrap();
    let refused = session.begin_save(&repaired, w!());
    assert_eq!(refused.err(), Some(Error::NewPasswordFirst));
    let changed = session.with_new_password(None, TWO, kdf(3), w!()).unwrap();
    saved(&mut desk, &mut session, &changed);
    assert!(!session.vault().is_read_only() && !session.must_change_password());
    assert_eq!(password(&session, &id), "x1");
}

#[test]
fn a_changed_password_elsewhere_voids_the_code_but_keeps_its_file() {
    let d = disk();
    let (mut desk, mut session, id) = start(&d);
    let code = new_code(&mut desk, &mut session, ONE);
    drop(session);
    elsewhere(&d, ONE, TWO, |_| {});
    let mut session = unlock(&mut desk, TWO);
    assert!(!desk.has_valid_code(&session.standing(), NOW));
    // One save first, so that the new recovery file gets a period of its own.
    let refused = make_code(&desk, &session, TWO);
    assert_eq!(refused.err(), Some(Error::NotInPlace));
    let same = session.vault().clone();
    saved(&mut desk, &mut session, &same);
    let new = new_code(&mut desk, &mut session, TWO);
    let copies = ready(&mut desk);
    assert_eq!(*by_code(&desk, &copies, &new).unwrap(), TWO);
    let backups = desk.backups().unwrap();
    let old = by_code(&desk, &backups, &code).unwrap();
    let (_, opened) = desk.open_first(&backups, &old, w!()).unwrap();
    assert_eq!(*opened.vault.field(&id, "Password").unwrap(), "x1");
}

#[test]
fn without_a_main_file_a_backup_takes_its_place() {
    for damaged in [false, true] {
        let d = disk();
        let (mut desk, mut session, id) = start(&d);
        let changed = with_password(&session, &id, "x2");
        saved(&mut desk, &mut session, &changed);
        drop(session);
        if damaged {
            d.put(&main_path(), b"not a vault");
            let copies = ready(&mut desk);
            assert!(copies[0].head.is_err());
            desk.set_damaged_aside(NOW).unwrap();
        } else {
            d.delete(&main_path());
        }
        let copies = choose(&mut desk);
        assert!(copies.iter().all(|c| c.place == Place::Backup));
        let (n, opened) = desk.open_first(&copies, ONE, w!()).unwrap();
        assert_eq!(n, 0);
        let mut session = enter(&mut desk, opened, &copies, false).unwrap();
        assert!(session.must_save());
        let same = session.vault().clone();
        saved(&mut desk, &mut session, &same);
        drop(session);
        assert_eq!(password(&unlock(&mut desk, ONE), &id), "x2");
    }
}

#[test]
fn a_forgotten_new_password_leaves_the_old_period() {
    let d = disk();
    let (mut desk, mut session, id) = start(&d);
    let changed = session
        .with_new_password(Some(ONE), TWO, kdf(2), w!())
        .unwrap();
    saved_with_new_key(&mut desk, &mut session, &changed);
    let changed = with_password(&session, &id, "newer");
    saved(&mut desk, &mut session, &changed);
    drop(session);
    let mut seen = ready(&mut desk);
    seen.extend(desk.backups().unwrap());
    let (n, opened) = desk.open_first(&seen, ONE, w!()).unwrap();
    assert_eq!(seen[n].place, Place::Backup);
    let mut session = enter(&mut desk, opened, &seen, false).unwrap();
    let same = session.vault().clone();
    saved(&mut desk, &mut session, &same);
    assert_eq!(password(&unlock(&mut desk, ONE), &id), "x1");
    let backups = desk.backups().unwrap();
    let (_, opened) = desk.open_first(&backups, TWO, w!()).unwrap();
    assert_eq!(*opened.vault.field(&id, "Password").unwrap(), "newer");
}

fn saved_with_new_key(desk: &mut Desk, session: &mut Session, changed: &Vault) {
    let (outcome, after) = save(desk, session, changed);
    assert_eq!(outcome, Outcome::Saved);
    assert!(matches!(after, After::Done(_)));
}

#[test]
fn an_older_file_is_pointed_out() {
    let d = disk();
    let (mut desk, mut session, id) = start(&d);
    let old = d.get(&main_path()).unwrap();
    let changed = with_password(&session, &id, "x2");
    saved(&mut desk, &mut session, &changed);
    drop(session);
    d.put(&main_path(), &old);
    let copies = ready(&mut desk);
    let (_, opened) = desk.open_first(&copies, ONE, w!()).unwrap();
    assert_eq!(opened.notices.older_than, Some(2));
    let mut session = enter(&mut desk, opened, &copies, false).unwrap();
    let changed = with_password(&session, &id, "x3");
    saved(&mut desk, &mut session, &changed);
    assert_eq!(session.vault().revision(), 3);
}

/// Every state a power cut at any moment of `act` can leave behind.
fn cut_everywhere(prepare: impl Fn(&FakeDisk), act: impl Fn(&FakeDisk), check: impl Fn(&FakeDisk)) {
    let base = disk();
    prepare(&base);
    let mut cuts = 0;
    for n in 1.. {
        let mut went_through = false;
        for mode in [CrashMode::Before, CrashMode::Partial, CrashMode::After] {
            let d = restart(&base);
            d.crash_at(n, mode);
            act(&d);
            went_through |= !d.crashed();
            for v in d.variants() {
                check(&d.reboot(v));
                cuts += 1;
            }
        }
        if went_through {
            break;
        }
    }
    assert!(cuts > 100, "{cuts}");
}

/// Opens whatever is there with one of the passwords, choosing the newest if
/// asked, and proves that it can be saved again.
fn open_any(d: &FakeDisk, passwords: &[&str]) -> (Session, bool) {
    let mut desk = desk(d);
    let (copies, asked) = match desk.look(false).unwrap() {
        Look::New => panic!("the vault is gone"),
        Look::Ready(c) => (c, false),
        Look::Choose(c) => (c, true),
    };
    let mut found: Option<Opened> = None;
    for password in passwords {
        for copy in &copies {
            if let Ok(o) = desk.open(copy, password, w!()) {
                let newer = |f: &Opened| f.vault.revision() < o.vault.revision();
                if found.as_ref().is_none_or(newer) {
                    found = Some(o);
                }
            }
        }
    }
    let found = found.expect("no password opens anything");
    let mut session = enter(&mut desk, found, &copies, false).unwrap();
    let same = session.vault().clone();
    let (outcome, _) = save(&mut desk, &mut session, &same);
    assert_eq!(outcome, Outcome::Saved);
    (session, asked)
}

fn first_id(session: &Session) -> Id {
    session.vault().entries()[0].id
}

#[test]
fn a_power_cut_while_saving_leaves_old_or_new() {
    let reported = std::cell::Cell::new(false);
    cut_everywhere(
        |d| drop(start(d)),
        |d| {
            reported.set(false);
            let mut desk = desk(d);
            let Ok(Look::Ready(copies)) = desk.look(false) else {
                return;
            };
            let (_, opened) = desk.open_first(&copies, ONE, w!()).unwrap();
            let Ok(mut session) = enter(&mut desk, opened, &copies, false) else {
                return;
            };
            let changed = with_password(&session, &first_id(&session), "x2");
            let after = save(&mut desk, &mut session, &changed).1;
            reported.set(matches!(after, After::Done(_)));
        },
        |d| {
            let (session, _) = open_any(d, &[ONE]);
            let now = password(&session, &first_id(&session));
            assert!(now == "x2" || (now == "x1" && !reported.get()), "{now}");
        },
    );
}

#[test]
fn a_power_cut_while_changing_the_password_leaves_one_that_works() {
    cut_everywhere(
        |d| {
            let (desk, session, id) = start(d);
            let mine = draft(&session, id, "draft");
            let bytes = session.lock(Some(&mine), w!()).unwrap().unwrap();
            DraftBox::new(desk.files())
                .put(bytes, Replaces::Nothing)
                .unwrap();
        },
        |d| {
            let mut desk = desk(d);
            let mut drafts = DraftBox::new(desk.files());
            let Ok(Look::Ready(copies)) = desk.look(false) else {
                return;
            };
            let (_, opened) = desk.open_first(&copies, ONE, w!()).unwrap();
            let Ok(mut session) = enter(&mut desk, opened, &copies, false) else {
                return;
            };
            if load(&mut drafts, &mut session, ONE).is_err() {
                return;
            }
            let new = session.with_new_password(Some(ONE), TWO, kdf(2), w!());
            if let (_, After::Done(again)) = save(&mut desk, &mut session, &new.unwrap()) {
                for (old, bytes) in again {
                    drafts.put(bytes, Replaces::Same(old));
                }
                if desk.settled() {
                    drafts.tidy();
                }
            }
        },
        |d| {
            let (session, _) = open_any(d, &[ONE, TWO]);
            assert_eq!(password(&session, &first_id(&session)), "x1");
            // The draft opens with one of the two as well.
            let mut session = session;
            let desk = desk(d);
            let opens = [ONE, TWO].iter().any(|p| {
                let mut drafts = DraftBox::new(desk.files());
                load(&mut drafts, &mut session, p).unwrap();
                session
                    .drafts()
                    .any(|(_, d)| d.fields.iter().any(|f| *f.value == "draft"))
            });
            assert!(opens);
        },
    );
}

#[test]
fn a_power_cut_while_making_a_code_never_shows_a_dead_one() {
    let codes = std::cell::RefCell::new(String::new());
    let codes = &codes;
    cut_everywhere(
        |d| {
            let (mut desk, mut session, _) = start(d);
            new_code(&mut desk, &mut session, ONE);
        },
        |d| {
            codes.borrow_mut().clear();
            let mut desk = desk(d);
            let Ok(Look::Ready(copies)) = desk.look(false) else {
                return;
            };
            let (_, opened) = desk.open_first(&copies, ONE, w!()).unwrap();
            let Ok(mut session) = enter(&mut desk, opened, &copies, false) else {
                return;
            };
            let Ok(code) = make_code(&desk, &session, ONE) else {
                return;
            };
            *codes.borrow_mut() = code.code.to_string();
            let end = &code.code[code.code.len() - 9..];
            let vault = code.confirm(&session, end, NOW).unwrap();
            if save(&mut desk, &mut session, &vault).0 == Outcome::Saved {
                desk.drop_earlier_codes(&session.standing(), NOW);
            }
        },
        |d| {
            let (session, _) = open_any(d, &[ONE]);
            let mut desk = desk(d);
            let copies = ready(&mut desk);
            // The paper in hand works as soon as it exists.
            let code = codes.borrow();
            if !code.is_empty() {
                assert_eq!(*by_code(&desk, &copies, &code).unwrap(), ONE);
            }
            assert!(desk.has_valid_code(&session.standing(), NOW));
        },
    );
}

#[test]
fn newer_content_that_cannot_be_read_is_never_passed_over_in_silence() {
    let d = disk();
    let (mut desk, mut session, id) = start(&d);
    d.set_busy(&main_path(), true);
    let changed = with_password(&session, &id, "x2");
    let (outcome, _) = save(&mut desk, &mut session, &changed);
    assert_eq!(outcome, Outcome::SavedPendingSwap);
    drop(session);
    d.set_busy(&main_path(), false);
    let files = d.files().into_iter();
    let mut waiting = files.filter(|p| p.to_str().unwrap().contains("vault.pending-"));
    let waiting = waiting.next().unwrap();

    let mut desk = self::desk(&d);
    d.set_closed(&waiting, true);
    assert_eq!(desk.look(false).err(), Some(Error::Unread));
    // On the user's word the older content opens, and nothing is lost.
    let Look::Choose(copies) = desk.look(true).unwrap() else {
        panic!("not asked");
    };
    let (_, opened) = desk.open_first(&copies, ONE, w!()).unwrap();
    let session = enter(&mut desk, opened, &copies, false).unwrap();
    assert_eq!(password(&session, &id), "x1");
    drop(session);
    d.set_closed(&waiting, false);
    let copies = choose(&mut desk);
    assert_eq!(copies.len(), 2);

    // It can also become unreadable between looking and entering.
    let (_, opened) = desk.open_first(&copies, ONE, w!()).unwrap();
    d.set_closed(&waiting, true);
    let entered = enter(&mut desk, opened, &copies, false);
    assert_eq!(entered.err(), Some(Error::Unread));
}

#[test]
fn forgetting_old_passwords_spares_another_vault_in_the_same_place() {
    let d = disk();
    let (mut desk, mut session, _) = start(&d);
    // Another computer with the same second location.
    let there = Layout {
        root: PathBuf::from("/other"),
        ..layout()
    };
    let mut other = Desk::new(Store::new(&d, there));
    let mut its = Session::create(ONE, kdf(9), w!()).unwrap();
    let vault = its.vault().clone();
    saved(&mut other, &mut its, &vault);
    new_code(&mut other, &mut its, ONE);
    other.files().sync_second(NOW).unwrap();
    desk.files().sync_second(NOW).unwrap();

    let changed = session
        .with_new_password(Some(ONE), TWO, kdf(3), w!())
        .unwrap();
    save(&mut desk, &mut session, &changed);
    desk.files().sync_second(NOW).unwrap();
    let on_second = |d: &FakeDisk| {
        let files = d.files().into_iter();
        files.filter(|p| p.starts_with("/second/")).count()
    };
    let before = on_second(&d);
    let refused = forget(&desk, &session, ONE);
    assert_eq!(refused, Err(Error::WrongPassword));
    assert_eq!(on_second(&d), before);
    let (stuck, unknown) = forget(&desk, &session, TWO).unwrap();
    assert_eq!(stuck, 0);
    assert!(unknown > 0);
    // One backup of ours under the first password, and nothing else.
    assert_eq!(on_second(&d), before - 1);
}
