//! Opening, changing and preparing a vault, including files another program
//! has changed in between.
use vault_core::error::Error;
use vault_core::grant;
use vault_core::kdbx::{Binary, Database, Locked};
use vault_core::kdf::{Argon2Variant, Argon2Version, CompositeKey, KdfParams};
use vault_core::meta::{Id, Recovery};
use vault_core::random::SystemRandom;
use vault_core::tree::FieldEdit;
use vault_core::vault::{Known, Notices, Prepared, Vault};
use vault_core::xml::{Element, Node};

const RAM: u64 = 8 << 30;
const NOW: i64 = 1_798_117_227;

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

fn pw(text: &str) -> CompositeKey {
    CompositeKey::from_password(text)
}

fn create() -> Vault {
    Vault::create(&pw("one"), kdf(1), RAM, NOW, &mut SystemRandom).unwrap()
}

fn prepare(vault: &Vault) -> Prepared {
    vault.prepare(NOW, &mut SystemRandom).unwrap()
}

fn known(p: &Prepared) -> Known {
    Known {
        vault_id: p.vault_id,
        max_revision: p.revision,
        grants: Some(p.grants),
    }
}

fn unlock(bytes: &[u8], password: &str, known: Option<&Known>) -> (Vault, Notices) {
    let file = Locked::parse(bytes).unwrap();
    Vault::unlock(&file, &pw(password), known, RAM, NOW, &mut SystemRandom).unwrap()
}

/// What a clean unlock of these weak test parameters says.
const FINE: Notices = Notices {
    new_period: false,
    older_than: None,
    grants_reset: false,
    grants_cleaned: false,
    read_only: false,
    weak_kdf: true,
};

fn set<'a>(name: &'a str, value: &'a str) -> FieldEdit<'a> {
    FieldEdit {
        name,
        value: Some(value),
        protected: false,
    }
}

fn add(vault: &mut Vault, title: &str, password: &str) -> Id {
    let top = vault.groups()[0].id;
    let edits = [set("Title", title), set("Password", password)];
    vault
        .add_entry(&top, &edits, NOW, &mut SystemRandom)
        .unwrap()
}

/// Rewrites the file as another program would, with its own salt and password.
fn elsewhere(
    bytes: &[u8],
    password: &str,
    new_password: &str,
    change: impl FnOnce(&mut Database),
) -> Vec<u8> {
    let file = Locked::parse(bytes).unwrap();
    let key = file.kdf().derive(&pw(password), RAM).unwrap();
    let mut db = file.open(&key, &mut SystemRandom).unwrap();
    change(&mut db);
    db.kdf = kdf(77);
    let key = db.kdf.derive(&pw(new_password), RAM).unwrap();
    db.write(&key, &mut SystemRandom).unwrap().to_vec()
}

fn raw(bytes: &[u8], password: &str) -> Database {
    let file = Locked::parse(bytes).unwrap();
    let key = file.kdf().derive(&pw(password), RAM).unwrap();
    file.open(&key, &mut SystemRandom).unwrap()
}

fn custom_data(db: &mut Database) -> &mut Element {
    let meta = db.root.child_mut("Meta").unwrap();
    meta.child_mut("CustomData").unwrap()
}

fn put_grant(db: &mut Database, id: &Id) {
    use base64ct::{Base64, Encoding};
    let key = format!("FastVault.Grant.{}", Base64::encode_string(id));
    custom_data(db).push(Element::with(
        "Item",
        [
            Element::with_text("Key", &key),
            Element::with_text("Value", "test grant"),
        ],
    ));
}

fn top(db: &mut Database) -> &mut Element {
    let root = db.root.child_mut("Root").unwrap();
    root.child_mut("Group").unwrap()
}

/// The file with a grant for `id`, and the record that vouches for it.
fn with_grant(p: &Prepared, ids: &[Id]) -> (Vec<u8>, Known) {
    let bytes = elsewhere(&p.bytes, "one", "one", |db| {
        ids.iter().for_each(|id| put_grant(db, id))
    });
    let mut grants = std::collections::BTreeMap::new();
    let mut version_key = [0; 32];
    for item in custom_data(&mut raw(&bytes, "one")).elements() {
        let (key, value) = (item.text_of("Key").unwrap(), item.text_of("Value").unwrap());
        if key == "FastVault.VersionKey" {
            use base64ct::{Base64, Encoding};
            Base64::decode(&value, &mut version_key).unwrap();
        } else if key.starts_with("FastVault.Grant.") {
            grants.insert(key, value);
        }
    }
    let mut known = known(p);
    known.grants = Some(grant::digest(&version_key, &grants));
    (bytes, known)
}

#[test]
fn a_new_vault_saves_and_opens_again() {
    let mut vault = create();
    let id = add(&mut vault, "主機", "test-Password-1");
    let first = prepare(&vault);
    assert_eq!(first.revision, 1);
    let (again, notices) = unlock(&first.bytes, "one", Some(&known(&first)));
    assert_eq!(notices, FINE);
    assert_eq!(*again.field(&id, "Password").unwrap(), "test-Password-1");
    assert_eq!(*again.entries()[0].title, "主機");
    assert_eq!(again.key_id().unwrap(), first.key_id);
    assert!(again.field_names(&id).contains(&("Password".into(), true)));
    assert!(again.field_names(&id).contains(&("Title".into(), false)));

    // Each save has a higher revision, also on top of the prepared one.
    assert_eq!(prepare(&first.vault).revision, 2);
    let file = Locked::parse(&first.bytes).unwrap();
    let wrong = Vault::unlock(&file, &pw("two"), None, RAM, NOW, &mut SystemRandom);
    assert_eq!(wrong.err(), Some(Error::WrongKeyOrDamaged));
}

#[test]
fn without_a_record_nothing_is_older_and_a_lower_revision_never_returns() {
    let vault = create();
    let first = prepare(&vault);
    let second = prepare(&first.vault);
    let (old, notices) = unlock(&first.bytes, "one", Some(&known(&second)));
    assert_eq!(notices.older_than, Some(2));
    // Carrying on from the older file still counts upwards.
    assert_eq!(prepare(&old).revision, 3);
    assert_eq!(unlock(&first.bytes, "one", None).1, FINE);
}

#[test]
fn a_renewed_salt_keeps_the_period_and_a_new_password_ends_it() {
    let mut vault = create();
    vault
        .set_recovery(
            &Recovery {
                key_id: vault.key_id().unwrap(),
                sha256: [7; 32],
                created: NOW,
            },
            NOW,
        )
        .unwrap();
    let p = prepare(&vault);

    let same = elsewhere(&p.bytes, "one", "one", |_| {});
    let (vault, notices) = unlock(&same, "one", Some(&known(&p)));
    assert_eq!(notices, FINE);
    assert_eq!(vault.key_id().unwrap(), p.key_id);
    assert!(vault.recovery().is_some());
    // The next save records the new salt, so later checks cost nothing extra.
    let next = prepare(&vault);
    assert_eq!(unlock(&next.bytes, "one", Some(&known(&next))).1, FINE);

    let changed = elsewhere(&p.bytes, "one", "two", |_| {});
    let (vault, notices) = unlock(&changed, "two", Some(&known(&p)));
    assert!(notices.new_period);
    assert_ne!(vault.key_id().unwrap(), p.key_id);
    assert!(vault.recovery().is_none());
    // Decided once: the saved file opens without another change.
    let next = prepare(&vault);
    assert_eq!(next.key_id, vault.key_id().unwrap());
    assert_eq!(unlock(&next.bytes, "two", Some(&known(&next))).1, FINE);
}

#[test]
fn each_missing_or_doubled_value_falls_back_to_the_safe_side() {
    let mut vault = create();
    let id = add(&mut vault, "a", "test-Password-1");
    let p = prepare(&vault);
    let (bytes, seen) = with_grant(&p, &[id]);
    assert_eq!(unlock(&bytes, "one", Some(&seen)).0.grants().len(), 1);
    for name in ["VaultId", "VersionKey", "KeyCheck", "Revision"] {
        for double in [false, true] {
            let is =
                |e: &Element| e.text_of("Key").as_deref() == Some(&format!("FastVault.{name}"));
            let bytes = elsewhere(&bytes, "one", "one", |db| {
                let data = custom_data(db);
                if double {
                    let item = data.elements().find(|e| is(e)).unwrap().clone();
                    data.push(item);
                } else {
                    data.remove_elements(is);
                }
            });
            let (vault, notices) = unlock(&bytes, "one", Some(&seen));
            let what = format!("{name} double={double}");
            assert_eq!(
                notices.new_period,
                matches!(name, "VersionKey" | "KeyCheck"),
                "{what}"
            );
            let reset = matches!(name, "VaultId" | "VersionKey");
            assert_eq!(notices.grants_reset, reset, "{what}");
            assert_eq!(vault.grants().is_empty(), reset, "{what}");
            assert_eq!(*vault.field(&id, "Password").unwrap(), "test-Password-1");
            let next = prepare(&vault);
            assert!(next.revision > p.revision || name == "VaultId", "{what}");
            let again = known(&next);
            assert_eq!(unlock(&next.bytes, "one", Some(&again)).1, FINE, "{what}");
        }
    }
}

#[test]
fn grants_only_count_as_last_seen_here() {
    let mut vault = create();
    let (a, b) = (add(&mut vault, "a", "x1"), add(&mut vault, "b", "x2"));
    let p = prepare(&vault);
    let (bytes, seen) = with_grant(&p, &[a, b]);
    let (vault, notices) = unlock(&bytes, "one", Some(&seen));
    assert_eq!((notices, vault.grants().len()), (FINE, 2));

    // No record, another vault's record, or an older digest: all gone.
    let mut other = seen;
    other.vault_id = [9; 16];
    let mut stale = seen;
    stale.grants = Some([0; 32]);
    let mut never = seen;
    never.grants = None;
    for record in [None, Some(&other), Some(&stale), Some(&never)] {
        let (vault, notices) = unlock(&bytes, "one", record);
        assert!(notices.grants_reset);
        assert!(vault.grants().is_empty());
    }

    // The same grant twice is not understood.
    let doubled = elsewhere(&bytes, "one", "one", |db| put_grant(db, &a));
    assert!(unlock(&doubled, "one", Some(&seen)).0.grants().is_empty());
}

#[test]
fn a_grant_of_a_recycled_entry_does_not_come_back() {
    let mut vault = create();
    let (a, b) = (add(&mut vault, "a", "x1"), add(&mut vault, "b", "x2"));
    let p = prepare(&vault);
    let (bytes, seen) = with_grant(&p, &[a, b]);

    // Recycled here.
    let (mut vault, _) = unlock(&bytes, "one", Some(&seen));
    vault.recycle(&a, NOW, &mut SystemRandom).unwrap();
    assert_eq!(vault.grants().len(), 1);
    assert!(vault.entries().iter().any(|e| e.id == a && e.in_bin));

    // Recycled elsewhere: the grants still match the record, then one goes.
    let recycled = elsewhere(&bytes, "one", "one", |db| {
        let moved: Vec<Element> = top(db)
            .elements()
            .filter(|e| e.name == "Entry")
            .cloned()
            .collect();
        top(db).remove_elements(|e| e.name == "Entry");
        let mut bin = Element::with_text("UUID", "BwcHBwcHBwcHBwcHBwcHBw==");
        bin = Element::with("Group", [bin]);
        bin.push(moved[0].clone());
        top(db).push(moved[1].clone());
        top(db).push(bin);
        let meta = db.root.child_mut("Meta").unwrap();
        meta.set_text("RecycleBinUUID", "BwcHBwcHBwcHBwcHBwcHBw==");
    });
    let (vault, notices) = unlock(&recycled, "one", Some(&seen));
    assert!(notices.grants_cleaned && !notices.grants_reset);
    assert_eq!(vault.grants().len(), 1);
    // Saved, and then moved out of the bin again elsewhere: still gone.
    let saved = prepare(&vault);
    let back = elsewhere(&saved.bytes, "one", "one", |db| {
        let meta = db.root.child_mut("Meta").unwrap();
        meta.set_text("RecycleBinUUID", "AAAAAAAAAAAAAAAAAAAAAA==");
    });
    let record = known(&saved);
    let (vault, notices) = unlock(&back, "one", Some(&record));
    assert_eq!((notices, vault.grants().len()), (FINE, 1));
}

#[test]
fn shared_ids_make_the_vault_read_only_until_repaired() {
    let mut vault = create();
    let (a, b) = (add(&mut vault, "a", "x1"), add(&mut vault, "b", "x2"));
    vault.edit_entry(&a, &[set("Title", "a2")], NOW).unwrap();
    let p = prepare(&vault);
    // An entry and its own history share an id, which is no problem.
    assert!(!unlock(&p.bytes, "one", None).1.read_only);

    let (bytes, seen) = with_grant(&p, &[a, b]);
    let doubled = elsewhere(&bytes, "one", "one", |db| {
        let copy = top(db)
            .elements()
            .find(|e| e.name == "Entry")
            .unwrap()
            .clone();
        let group = Element::with_text("UUID", "BwcHBwcHBwcHBwcHBwcHBw==");
        let group = Element::with("Group", [group]);
        top(db).push(copy);
        top(db).push(group.clone());
        top(db).push(group);
        // No id at all counts too.
        top(db).push(Element::new("Entry"));
    });
    let (mut vault, notices) = unlock(&doubled, "one", Some(&seen));
    assert!(notices.read_only && !notices.grants_reset);
    assert!(vault.grants().is_empty());
    assert_eq!(vault.edit_entry(&a, &[], NOW).err(), Some(Error::ReadOnly));
    assert_eq!(
        vault.prepare(NOW, &mut SystemRandom).err(),
        Some(Error::ReadOnly)
    );
    assert_eq!(*vault.field(&a, "Password").unwrap(), "x1");

    vault.repair(&mut SystemRandom).unwrap();
    // Of the shared entry neither copy keeps the grant; the other one does.
    assert_eq!(vault.grants().len(), 1);
    let titles: Vec<String> = vault
        .entries()
        .iter()
        .map(|e| e.title.to_string())
        .collect();
    assert_eq!(titles, ["a2", "b", "a2", ""]);
    let next = prepare(&vault);
    let db = raw(&next.bytes, "one");
    let group = db.root.child("Root").unwrap().child("Group").unwrap();
    for entry in group.elements().filter(|e| e.name == "Entry") {
        let old = entry
            .child("History")
            .into_iter()
            .flat_map(Element::elements);
        old.for_each(|o| assert_eq!(o.text_of("UUID"), entry.text_of("UUID")));
    }
    let record = known(&next);
    assert_eq!(unlock(&next.bytes, "one", Some(&record)).1, FINE);
}

fn attach(db: &mut Database, entry: usize, name: &str, data: &[u8]) {
    let n = db.binaries.len();
    db.binaries.push(Binary::new(false, data, &db.sealer));
    let mut value = Element::new("Value");
    value.attributes.push(("Ref".into(), n.to_string()));
    let key = Element::with_text("Key", name);
    let binary = Element::with("Binary", [key, value]);
    let mut entries = top(db).elements_mut().filter(|e| e.name == "Entry");
    entries.nth(entry).unwrap().push(binary);
}

#[test]
fn editing_keeps_the_old_version_and_everything_it_does_not_know() {
    let mut vault = create();
    let a = add(&mut vault, "a", "x0");
    let p = prepare(&vault);
    let bytes = elsewhere(&p.bytes, "one", "one", |db| {
        attach(db, 0, "f", b"attachment");
        let entry = top(db).elements_mut().find(|e| e.name == "Entry").unwrap();
        entry.push(Element::with_text("SomethingNew", "kept"));
        entry.children.push(Node::Comment(" note ".into()));
    });
    let (mut vault, _) = unlock(&bytes, "one", None);
    // Nothing changes when nothing is changed.
    vault.edit_entry(&a, &[set("Password", "x0")], NOW).unwrap();
    for n in 1..=12 {
        let password = format!("x{n}");
        let custom = FieldEdit {
            name: "PIN",
            value: Some("1234"),
            protected: true,
        };
        let edits = [set("Password", &password), custom];
        vault.edit_entry(&a, &edits, NOW + n).unwrap();
    }
    assert!(vault.field_names(&a).contains(&("PIN".into(), true)));
    let remove = FieldEdit {
        name: "PIN",
        value: None,
        protected: false,
    };
    vault.edit_entry(&a, &[remove], NOW + 20).unwrap();
    assert!(vault.field(&a, "PIN").is_none());

    let db = raw(&prepare(&vault).bytes, "one");
    let group = db.root.child("Root").unwrap().child("Group").unwrap();
    let entry = group.child("Entry").unwrap();
    assert_eq!(entry.text_of("SomethingNew").unwrap(), "kept");
    assert_eq!(entry.elements().filter(|e| e.name == "Binary").count(), 1);
    let history: Vec<&Element> = entry.child("History").unwrap().elements().collect();
    assert_eq!(history.len(), 10);
    assert!(history.iter().all(|e| e.child("History").is_none()));
    let old = |e: &Element| {
        let mut strings = e.elements().filter(|s| s.name == "String");
        let found = strings.find(|s| s.text_of("Key").unwrap() == "Password");
        let value = found.unwrap().child("Value").unwrap();
        db.sealer.open(value.sealed.as_ref().unwrap())
    };
    assert_eq!(*old(history[0]), b"x3");
    assert_eq!(*old(history[9]), b"x12");
    assert_eq!(db.binaries.len(), 1);
}

#[test]
fn deleting_takes_only_its_own_attachments_along() {
    let mut vault = create();
    let a = add(&mut vault, "a", "x1");
    let b = add(&mut vault, "b", "x2");
    let p = prepare(&vault);
    let bytes = elsewhere(&p.bytes, "one", "one", |db| {
        attach(db, 0, "only a", b"first");
        attach(db, 1, "only b", b"second");
        // Shared by both.
        attach(db, 0, "both", b"third");
        let shared = top(db).elements().find(|e| e.name == "Entry").unwrap();
        let shared = shared
            .elements()
            .filter(|e| e.name == "Binary")
            .nth(1)
            .unwrap()
            .clone();
        let entries = top(db).elements_mut().filter(|e| e.name == "Entry");
        entries.last().unwrap().push(shared);
        // Nobody refers to this one; not ours to remove.
        db.binaries.push(Binary::new(false, b"loose", &db.sealer));
    });
    let (mut vault, _) = unlock(&bytes, "one", None);
    vault.delete(&a, NOW).unwrap();
    assert!(vault.field(&a, "Title").is_none());
    assert!(vault.field(&b, "Title").is_some());

    let db = raw(&prepare(&vault).bytes, "one");
    let data: Vec<Vec<u8>> = db
        .binaries
        .iter()
        .map(|b| b.data(&db.sealer).to_vec())
        .collect();
    assert_eq!(data, [&b"second"[..], b"third", b"loose"]);
    let root = db.root.child("Root").unwrap();
    let entry = root.child("Group").unwrap().child("Entry").unwrap();
    let refs: Vec<&str> = entry
        .elements()
        .filter(|e| e.name == "Binary")
        .map(|e| e.child("Value").unwrap().attribute("Ref").unwrap())
        .collect();
    assert_eq!(refs, ["0", "1"]);
    assert_eq!(root.child("DeletedObjects").unwrap().elements().count(), 1);
}

#[test]
fn moving_never_loses_anything() {
    let mut vault = create();
    let rng = &mut SystemRandom;
    let top = vault.groups()[0].id;
    let outer = vault.add_group(&top, "outer", NOW, rng).unwrap();
    let inner = vault.add_group(&outer, "inner", NOW, rng).unwrap();
    let edits = [set("Title", "e")];
    let e = vault.add_entry(&inner, &edits, NOW, rng).unwrap();
    for (id, target) in [
        (outer, inner),
        (outer, outer),
        (top, inner),
        (e, [1; 16]),
        ([1; 16], top),
        (e, e),
    ] {
        assert_eq!(
            vault.move_to(&id, &target, NOW).err(),
            Some(Error::NotFound)
        );
        assert_eq!((vault.groups().len(), vault.entries().len()), (3, 1));
    }
    vault.move_to(&e, &top, NOW).unwrap();
    assert_eq!(vault.entries()[0].group, top);
    vault.move_to(&e, &inner, NOW).unwrap();
    vault.recycle(&outer, NOW, rng).unwrap();
    assert!(vault.entries()[0].in_bin);
    let bin = vault.groups().iter().find(|g| g.in_bin).unwrap().id;
    assert!(vault.recycle(&bin, NOW, rng).is_err());
    assert!(vault.recycle(&top, NOW, rng).is_err());
    vault.move_to(&outer, &top, NOW).unwrap();
    assert!(!vault.entries()[0].in_bin);
    vault.rename_group(&outer, "名稱", NOW).unwrap();
    assert!(vault.groups().iter().any(|g| g.name == "名稱"));
    prepare(&vault);
}

#[test]
fn changing_the_password_starts_a_new_period() {
    let mut vault = create();
    let id = add(&mut vault, "a", "x1");
    let old = prepare(&vault);
    let mut vault = old.vault.clone();
    let rng = &mut SystemRandom;
    vault
        .change_password(&pw("two"), kdf(2), RAM, NOW, rng)
        .unwrap();
    assert!(vault.is_password(&pw("two"), RAM).unwrap());
    assert!(!vault.is_password(&pw("one"), RAM).unwrap());
    let p = prepare(&vault);
    assert_ne!(p.key_id, old.key_id);
    let (opened, notices) = unlock(&p.bytes, "two", Some(&known(&p)));
    assert_eq!(notices, FINE);
    assert_eq!(*opened.field(&id, "Password").unwrap(), "x1");
    let file = Locked::parse(&p.bytes).unwrap();
    assert!(Vault::unlock(&file, &pw("one"), None, RAM, NOW, rng).is_err());

    // Other parameters need the password itself and keep the period.
    assert_eq!(
        vault.change_kdf(&pw("one"), kdf(3), RAM, NOW).err(),
        Some(Error::WrongPassword)
    );
    vault.change_kdf(&pw("two"), kdf(3), RAM, NOW).unwrap();
    let q = prepare(&vault);
    assert_eq!(q.key_id, p.key_id);
    assert_eq!(unlock(&q.bytes, "two", Some(&known(&q))).1, FINE);
}
