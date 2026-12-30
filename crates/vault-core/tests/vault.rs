//! Opening, changing and preparing a vault, including files another program
//! has changed in between.
use vault_core::error::Error;
use vault_core::grant;
use vault_core::import::{self, Columns};
use vault_core::kdbx::{Binary, Cipher, Database, Locked};
use vault_core::kdf::{Argon2Variant, Argon2Version, CompositeKey, KdfParams};
use vault_core::meta::{Id, Recovery};
use vault_core::random::SystemRandom;
use vault_core::recovery_code;
use vault_core::sidefile::{Draft, DraftField, open_recovery};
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

#[test]
fn a_repeated_id_cannot_change_an_existing_record() {
    struct Repeated(Id);
    impl vault_core::random::Random for Repeated {
        fn fill(&mut self, bytes: &mut [u8]) -> Result<(), Error> {
            bytes.copy_from_slice(&self.0);
            Ok(())
        }
    }
    let mut v = create();
    let group = v.groups()[0].id;
    let id = v.add_entry(&group, &[], NOW, &mut SystemRandom).unwrap();
    let mut clash = Repeated(id);
    assert_eq!(
        v.add_entry(&group, &[], NOW, &mut clash),
        Err(Error::Random)
    );
    assert_eq!(
        v.add_group(&group, "new", NOW, &mut clash),
        Err(Error::Random)
    );
    assert_eq!(v.entries().len(), 1);
    assert_eq!(v.entries()[0].id, id);
    assert_eq!(v.groups().len(), 1);
    assert_eq!(v.groups()[0].id, group);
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
    another_vault: false,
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

fn assert_grants(vault: &Vault, ids: &[Id]) {
    use base64ct::{Base64, Encoding};
    let expected = ids
        .iter()
        .map(|id| {
            (
                format!("FastVault.Grant.{}", Base64::encode_string(id)),
                "test grant".to_owned(),
            )
        })
        .collect();
    assert_eq!(vault.grants(), expected);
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
    let mut known = known(p);
    known.grants = Some(digest_of(&bytes, "one"));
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

/// KeePassXC renewed the salt, and then the file came to another computer.
#[test]
fn a_costly_vault_keeps_its_period_on_a_new_computer() {
    let costly = |salt, mib: u64| KdfParams::Argon2 {
        variant: Argon2Variant::Id,
        version: Argon2Version::V13,
        memory_bytes: mib << 20,
        iterations: 1,
        parallelism: 1,
        salt: vec![salt; 32],
    };
    let vault = Vault::create(&pw("one"), costly(1, 257), RAM, NOW, &mut SystemRandom).unwrap();
    let p = prepare(&vault);
    // The same cost again is fine. More than the file itself asked for is not.
    for (mib, new_period) in [(257, false), (1, true)] {
        let kdf = costly(9, mib);
        let mut db = raw(&p.bytes, "one");
        let key = kdf.derive(&pw("one"), RAM).unwrap();
        db.kdf = kdf;
        let bytes = db.write(&key, &mut SystemRandom).unwrap();
        assert_eq!(unlock(&bytes, "one", None).1.new_period, new_period);
    }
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
    assert_grants(&vault, &[b]);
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

fn password(vault: &Vault, id: &Id) -> String {
    vault.field(id, "Password").unwrap().to_string()
}

#[test]
fn a_new_password_may_not_be_a_substitution() {
    let mut vault = create();
    let group = vault.groups()[0].id;
    let bad = [set("Password", "x{REF:P@T:a}")];
    let rng = &mut SystemRandom;
    assert_eq!(
        vault.add_entry(&group, &bad, NOW, rng).err(),
        Some(Error::Placeholder)
    );
    let id = add(&mut vault, "a", "x{3}y");
    assert_eq!(
        vault.edit_entry(&id, &bad, NOW).err(),
        Some(Error::Placeholder)
    );
    // One that came from elsewhere does not stand in the way of other edits.
    let bytes = elsewhere(&prepare(&vault).bytes, "one", "one", |db| {
        let sealed = db.sealer.seal(b"x{REF:P@T:a}");
        let entry = top(db).elements_mut().find(|e| e.name == "Entry").unwrap();
        for string in entry.elements_mut() {
            if string.name == "String" && string.text_of("Key").unwrap() == "Password" {
                string.child_mut("Value").unwrap().sealed = Some(sealed.clone());
            }
        }
    });
    let (mut vault, _) = unlock(&bytes, "one", None);
    let edits = [set("Title", "b"), set("Password", "x{REF:P@T:a}")];
    vault.edit_entry(&id, &edits, NOW).unwrap();
}

#[test]
fn the_recovery_file_opens_with_the_printed_text_only() {
    let mut vault = create();
    add(&mut vault, "a", "x1");
    let rng = &mut SystemRandom;
    let code = recovery_code::generate(rng).unwrap();
    let wrong = vault.recovery_file("two", &code, RAM, NOW, rng);
    assert_eq!(wrong.err(), Some(Error::WrongPassword));
    let bytes = vault.recovery_file("one", &code, RAM, NOW, rng).unwrap();
    assert_eq!(*open_recovery(&bytes, &code, RAM, rng).unwrap(), "one");
    let typed = recovery_code::parse(&code.to_lowercase().replace('-', " ")).unwrap();
    assert_eq!(*open_recovery(&bytes, &typed, RAM, rng).unwrap(), "one");
    let other = recovery_code::generate(rng).unwrap();
    assert!(open_recovery(&bytes, &other, RAM, rng).is_err());
    assert!(open_recovery(&bytes, "one", RAM, rng).is_err());

    // It names the period, has a salt of its own and holds nothing else.
    let db = raw(&bytes, &code);
    assert_eq!(db.key_id(), Some(vault.key_id().unwrap()));
    assert!(db.kdf != raw(&prepare(&vault).bytes, "one").kdf);
    assert_eq!(db.entries().len(), 1);
}

#[test]
fn new_files_are_aes256() {
    let mut vault = create();
    let id = add(&mut vault, "a", "x1");
    let rng = &mut SystemRandom;
    assert!(raw(&prepare(&vault).bytes, "one").cipher == Cipher::Aes256);

    let code = recovery_code::generate(rng).unwrap();
    let recovery = vault.recovery_file("one", &code, RAM, NOW, rng).unwrap();
    assert!(raw(&recovery, &code).cipher == Cipher::Aes256);

    let mine = draft(&vault, id, &[("Title", "a"), ("Password", "x2")]);
    let bytes = vault.draft_file(&mine, None, NOW, rng).unwrap();
    assert!(raw(&bytes, "one").cipher == Cipher::Aes256);
}

#[test]
fn an_existing_chacha20_vault_stays_chacha20() {
    let mut vault = create();
    let id = add(&mut vault, "a", "x1");
    let bytes = elsewhere(&prepare(&vault).bytes, "one", "one", |db| {
        db.cipher = Cipher::ChaCha20
    });

    let (mut vault, _) = unlock(&bytes, "one", None);
    let other = add(&mut vault, "b", "x2");
    let saved = prepare(&vault);
    assert!(raw(&saved.bytes, "one").cipher == Cipher::ChaCha20);
    let (again, _) = unlock(&saved.bytes, "one", Some(&known(&saved)));
    assert_eq!(password(&again, &id), "x1");
    assert_eq!(password(&again, &other), "x2");
    assert_eq!(again.entries().len(), 2);
}

#[test]
fn both_ciphers_work_side_by_side() {
    let chacha = |bytes: &[u8]| elsewhere(bytes, "one", "one", |db| db.cipher = Cipher::ChaCha20);
    let mut vault = create();
    let id = add(&mut vault, "a", "x1");
    let old = chacha(&prepare(&vault).bytes);
    let rng = &mut SystemRandom;

    // A ChaCha20 vault writes AES-256 drafts and reads them back.
    let (mut old_vault, _) = unlock(&old, "one", None);
    let mine = draft(&old_vault, id, &[("Title", "a"), ("Password", "x2")]);
    let bytes = old_vault.draft_file(&mine, None, NOW, rng).unwrap();
    assert!(raw(&bytes, "one").cipher == Cipher::Aes256);
    let open = old_vault.open_draft(&bytes, None, RAM, rng).unwrap();
    old_vault.apply_draft(&open.draft(), NOW).unwrap();
    assert_eq!(password(&old_vault, &id), "x2");

    // An AES-256 vault reads a ChaCha20 draft.
    let mine = draft(&vault, id, &[("Title", "a"), ("Password", "x3")]);
    let bytes = vault.draft_file(&mine, None, NOW, rng).unwrap();
    let file = Locked::parse(&bytes).unwrap();
    let key = file.kdf().derive(&pw("one"), RAM).unwrap();
    let mut db = file.open(&key, rng).unwrap();
    db.cipher = Cipher::ChaCha20;
    let bytes = db.write(&key, rng).unwrap();
    assert!(raw(&bytes, "one").cipher == Cipher::ChaCha20);
    let open = vault.open_draft(&bytes, None, RAM, rng).unwrap();
    vault.apply_draft(&open.draft(), NOW).unwrap();
    assert_eq!(password(&vault, &id), "x3");

    // A new password keeps ChaCha20.
    old_vault
        .change_password(&pw("two"), kdf(2), RAM, NOW, rng)
        .unwrap();
    let saved = prepare(&old_vault);
    assert!(raw(&saved.bytes, "two").cipher == Cipher::ChaCha20);
    let (again, _) = unlock(&saved.bytes, "two", Some(&known(&saved)));
    assert_eq!(password(&again, &id), "x2");

    // Restoring a ChaCha20 version keeps the present AES-256.
    let (backup, _) = unlock(&old, "one", None);
    vault.restore(&backup, NOW).unwrap();
    let saved = prepare(&vault);
    assert!(raw(&saved.bytes, "one").cipher == Cipher::Aes256);
    let (again, _) = unlock(&saved.bytes, "one", Some(&known(&saved)));
    assert_eq!(password(&again, &id), "x1");
}

fn draft(vault: &Vault, entry: Id, fields: &[(&str, &str)]) -> Draft {
    let field = |(name, value): &(&str, &str)| DraftField {
        name: name.to_string(),
        value: value.to_string().into(),
        protected: *name == "Password",
    };
    Draft {
        entry,
        group: vault.groups()[0].id,
        fields: fields.iter().map(field).collect(),
    }
}

#[test]
fn a_draft_comes_back_after_locking() {
    let mut vault = create();
    let rng = &mut SystemRandom;
    let id = add(&mut vault, "a", "x1");
    let note = [set("Notes", "gone in the draft")];
    vault.edit_entry(&id, &note, NOW).unwrap();
    let mine = draft(&vault, id, &[("Title", "a"), ("Password", "x2")]);
    let bytes = vault.draft_file(&mine, None, NOW, rng).unwrap();
    let saved = prepare(&vault);

    let (mut vault, _) = unlock(&saved.bytes, "one", Some(&known(&saved)));
    let open = vault.open_draft(&bytes, None, RAM, rng).unwrap();
    assert_eq!(open.replaces, None);
    vault.apply_draft(&open.draft(), NOW).unwrap();
    assert_eq!(password(&vault, &id), "x2");
    assert_eq!(*vault.field(&id, "Notes").unwrap(), "");
    assert_eq!(vault.entries().len(), 1);

    // Its entry is gone: added again, in the same group.
    vault.delete(&id, NOW).unwrap();
    vault.apply_draft(&open.draft(), NOW).unwrap();
    assert_eq!(password(&vault, &id), "x2");

    // After a new password it needs the old one, and is then replaced.
    vault
        .change_password(&pw("two"), kdf(2), RAM, NOW, rng)
        .unwrap();
    let with = |p: Option<&str>, bytes: &[u8]| {
        let p = p.map(pw);
        vault.open_draft(bytes, p.as_ref(), RAM, &mut SystemRandom)
    };
    assert_eq!(with(None, &bytes).err(), Some(Error::WrongPassword));
    assert_eq!(
        with(Some("two"), &bytes).err(),
        Some(Error::WrongKeyOrDamaged)
    );
    let old = with(Some("one"), &bytes).unwrap().draft();
    let new = vault.draft_file(&old, Some("old.kdbx"), NOW, rng).unwrap();
    let again = with(None, &new).unwrap();
    assert_eq!(again.replaces.as_deref(), Some("old.kdbx"));
    let fields = again.draft().fields;
    let password = fields.iter().find(|f| f.name == "Password").unwrap();
    assert_eq!(*password.value, "x2");
}

#[test]
fn restoring_takes_the_contents_and_nothing_else() {
    let mut vault = create();
    let (a, b) = (add(&mut vault, "a", "x1"), add(&mut vault, "b", "x2"));
    let gone = add(&mut vault, "gone", "x3");
    let old = prepare(&vault);
    let mut vault = old.vault.clone();
    vault.delete(&gone, NOW).unwrap();
    vault.edit_entry(&a, &[set("Password", "x9")], NOW).unwrap();
    let rng = &mut SystemRandom;
    vault
        .change_password(&pw("two"), kdf(2), RAM, NOW, rng)
        .unwrap();
    let p = prepare(&vault);
    let bytes = elsewhere(&p.bytes, "two", "two", |db| {
        put_grant(db, &a);
        put_grant(db, &b);
    });
    let record = Known {
        grants: Some(digest_of(&bytes, "two")),
        ..known(&p)
    };
    let (mut vault, notices) = unlock(&bytes, "two", Some(&record));
    assert_eq!(notices, FINE);

    // The backup has a grant of its own, which must not come along.
    let (backup, seen) = with_grant(&old, &[gone]);
    let (backup, notices) = unlock(&backup, "one", Some(&seen));
    assert_eq!(notices, FINE);
    assert_grants(&backup, &[gone]);
    assert_grants(&vault, &[a, b]);
    vault.restore(&backup, NOW).unwrap();
    assert_eq!(
        [a, b, gone].map(|id| password(&vault, &id)),
        ["x1", "x2", "x3"]
    );
    assert_grants(&vault, &[b]);
    let q = prepare(&vault);
    assert_eq!((q.key_id, q.vault_id), (p.key_id, p.vault_id));
    assert!(q.revision > p.revision);
    let (again, notices) = unlock(&q.bytes, "two", Some(&known(&q)));
    assert_eq!(notices, FINE);
    assert_grants(&again, &[b]);
    assert!(again.changes_to(&backup).is_empty());
}

fn digest_of(bytes: &[u8], password: &str) -> [u8; 32] {
    let mut db = raw(bytes, password);
    let mut grants = std::collections::BTreeMap::new();
    let mut version_key = [0; 32];
    for item in custom_data(&mut db).elements() {
        let (key, value) = (item.text_of("Key").unwrap(), item.text_of("Value").unwrap());
        if key == "FastVault.VersionKey" {
            use base64ct::{Base64, Encoding};
            Base64::decode(&value, &mut version_key).unwrap();
        } else if key.starts_with("FastVault.Grant.") {
            grants.insert(key, value);
        }
    }
    grant::digest(&version_key, &grants)
}

#[test]
fn restoring_an_old_version_keeps_the_history() {
    let mut vault = create();
    let a = add(&mut vault, "a", "x1");
    vault
        .edit_entry(&a, &[set("Password", "x2")], NOW + 1)
        .unwrap();
    vault
        .edit_entry(&a, &[set("Title", "a2")], NOW + 2)
        .unwrap();
    let p = prepare(&vault);
    let (bytes, seen) = with_grant(&p, &[a]);
    let (mut vault, _) = unlock(&bytes, "one", Some(&seen));
    assert_eq!(vault.version_times(&a), [Some(NOW), Some(NOW + 1)]);
    // Same credentials: the grant stays.
    vault.restore_version(&a, 1, NOW + 3).unwrap();
    assert_eq!(
        (password(&vault, &a).as_str(), vault.grants().len()),
        ("x2", 1)
    );
    vault.restore_version(&a, 0, NOW + 4).unwrap();
    assert_eq!(
        (password(&vault, &a).as_str(), vault.grants().len()),
        ("x1", 0)
    );
    assert_eq!(vault.version_times(&a).len(), 4);
    assert_eq!(vault.version_field(&a, 2, "Title").unwrap().as_str(), "a2");
    assert!(vault.restore_version(&a, 9, NOW).is_err());
    prepare(&vault);
}

#[test]
fn importing_a_vault_renames_only_what_clashes() {
    let mut vault = create();
    let a = add(&mut vault, "a", "x1");
    vault.edit_entry(&a, &[set("Password", "x2")], NOW).unwrap();
    let p = prepare(&vault);
    let bytes = elsewhere(&p.bytes, "one", "one", |db| {
        attach(db, 0, "f", b"attachment");
        put_grant(db, &a);
    });
    let seen = Known {
        grants: Some(digest_of(&bytes, "one")),
        ..known(&p)
    };
    let (mut other, notices) = unlock(&bytes, "one", Some(&seen));
    assert_eq!(notices, FINE);
    let rng = &mut SystemRandom;
    let new = add(&mut other, "new", "x5");
    let trash = add(&mut other, "trash", "x6");
    other.recycle(&trash, NOW, rng).unwrap();

    assert_grants(&other, &[a]);
    let group = vault.import_vault(&other, "匯入", NOW, rng).unwrap();
    assert!(vault.grants().is_empty());
    let entries = vault.entries();
    assert_eq!(entries.len(), 3);
    let copy = entries
        .iter()
        .find(|e| *e.title == "a" && e.id != a)
        .unwrap();
    assert_eq!(copy.group, group);
    assert_eq!(
        vault.attachment(&copy.id, "f").unwrap().as_slice(),
        b"attachment"
    );
    assert_eq!(password(&vault, &copy.id), "x2");
    assert_eq!(password(&vault, &new), "x5");
    assert!(entries.iter().any(|e| e.id == new && e.group == group));
    let old = vault.version_field(&copy.id, 0, "Password").unwrap();
    assert_eq!(*old, "x1");

    let p = prepare(&vault);
    let db = raw(&p.bytes, "one");
    assert_eq!(db.binaries.len(), 1);
    assert_eq!(*db.binaries[0].data(&db.sealer), *b"attachment");
    // Twice is fine as well.
    let (mut vault, notices) = unlock(&p.bytes, "one", Some(&known(&p)));
    assert_eq!(notices, FINE);
    assert_grants(&vault, &[]);
    vault.import_vault(&other, "匯入", NOW, rng).unwrap();
    assert_eq!(vault.entries().len(), 5);
    prepare(&vault);
}

#[test]
fn importing_rows_makes_their_groups_once() {
    let csv = "Group,Title,Username,Password,URL,Notes,TOTP\n\
        Root/主機,a,u,x1{REF:P@T:a},https://example.test,n,JBSWY3DPEHPK3PXP\n\
        Root/主機,b,u,x2,,,otpauth://totp/x?secret=JBSWY3DPEHPK3PXP\n\
        ,c,,x3,,,\n";
    let import = import::parse(csv.as_bytes(), None, &Columns::Auto, &[]).unwrap();
    let rows: Vec<_> = import.rows.iter().collect();
    let mut vault = create();
    let into = vault
        .import_rows(&rows, "匯入", NOW, &mut SystemRandom)
        .unwrap();
    let names: Vec<String> = vault.groups().iter().map(|g| g.name.to_string()).collect();
    assert_eq!(names, ["FastVault", "匯入", "Root", "主機"]);
    let entries = vault.entries();

    let by = |title: &str| entries.iter().find(|e| *e.title == title).unwrap().id;
    let ungrouped = entries.iter().find(|e| *e.title == "c").unwrap();
    assert_eq!(ungrouped.group, into);
    // Text stays text.
    assert_eq!(password(&vault, &by("a")), "x1{REF:P@T:a}");
    assert!(vault.field(&by("a"), "TOTP Seed").is_some());
    assert!(vault.field(&by("b"), "otp").is_some());
    prepare(&vault);
}

#[test]
fn attachments_can_be_added_replaced_and_removed() {
    let mut vault = create();
    let a = add(&mut vault, "a", "x1");
    vault.attach(&a, "f.txt", b"one", NOW).unwrap();
    vault.attach(&a, "f.txt", b"two", NOW).unwrap();
    vault.attach(&a, "g.txt", b"", NOW).unwrap();
    let p = prepare(&vault);
    let (mut vault, _) = unlock(&p.bytes, "one", None);
    assert_eq!(vault.attachment_names(&a), ["f.txt", "g.txt"]);
    assert_eq!(*vault.attachment(&a, "f.txt").unwrap(), b"two");
    vault.remove_attachment(&a, "f.txt", NOW).unwrap();
    assert_eq!(vault.attachment_names(&a), ["g.txt"]);
    assert!(vault.remove_attachment(&a, "f.txt", NOW).is_err());
    // The earlier versions still have theirs.
    vault.restore_version(&a, 2, NOW).unwrap();
    assert_eq!(*vault.attachment(&a, "f.txt").unwrap(), b"two");
    vault.restore_version(&a, 1, NOW).unwrap();
    assert_eq!(*vault.attachment(&a, "f.txt").unwrap(), b"one");
    prepare(&vault);
    vault.delete(&a, NOW).unwrap();
    let db = raw(&prepare(&vault).bytes, "one");
    assert!(db.binaries.is_empty());
}

#[test]
fn changes_name_what_would_go_and_come() {
    let mut vault = create();
    let a = add(&mut vault, "a", "x1");
    let b = add(&mut vault, "b", "x2");
    let same = add(&mut vault, "same", "x3");
    let old = prepare(&vault);
    vault.edit_entry(&a, &[set("Password", "x9")], NOW).unwrap();
    vault.delete(&b, NOW).unwrap();
    let c = add(&mut vault, "c", "x4");
    let file = Locked::parse(&old.bytes).unwrap();
    let rng = &mut SystemRandom;
    let backup = vault.open_other(&file, None, RAM, rng).unwrap();
    let changes = vault.changes_to(&backup);
    let all: Vec<_> = changes.iter().map(|c| (c.id, c.kind)).collect();
    use vault_core::vault::ChangeKind::{Added, Different, Gone};
    assert_eq!(all, [(c, Gone), (a, Different), (b, Added)]);
    assert!(!all.iter().any(|(id, _)| *id == same));

    vault
        .change_password(&pw("two"), kdf(2), RAM, NOW, rng)
        .unwrap();
    let locked = vault.open_other(&file, None, RAM, rng).err();
    assert_eq!(locked, Some(Error::WrongPassword));
    assert!(vault.open_other(&file, Some(&pw("one")), RAM, rng).is_ok());
}

#[test]
fn another_file_with_the_same_salt_still_asks_for_its_password() {
    let vault = create();
    let rng = &mut SystemRandom;
    let other = Vault::create(&pw("two"), kdf(1), RAM, NOW, rng).unwrap();
    assert!(vault.kdf() == other.kdf());
    let file = Locked::parse(&prepare(&other).bytes).unwrap();
    let refused = vault.open_other(&file, None, RAM, rng).err();
    assert_eq!(refused, Some(Error::WrongKeyOrDamaged));
    assert!(vault.open_other(&file, Some(&pw("two")), RAM, rng).is_ok());
}

#[test]
fn a_vault_knows_its_earlier_periods_and_no_others() {
    let mut vault = create();
    let first = vault.key_id().unwrap();
    assert!(vault.past_periods().is_empty());
    let rng = &mut SystemRandom;
    vault
        .change_password(&pw("two"), kdf(2), RAM, NOW, rng)
        .unwrap();
    let second = vault.key_id().unwrap();
    vault
        .change_password(&pw("three"), kdf(3), RAM, NOW, rng)
        .unwrap();
    let (vault, _) = unlock(&prepare(&vault).bytes, "three", None);
    assert_eq!(vault.past_periods(), [first, second]);

    // A new password from another program ends a period as well.
    let third = vault.key_id().unwrap();
    let bytes = elsewhere(&prepare(&vault).bytes, "three", "four", |_| {});
    let (vault, notices) = unlock(&bytes, "four", None);
    assert!(notices.new_period);
    assert_eq!(vault.past_periods(), [first, second, third]);
}

#[test]
fn a_revision_no_vault_can_have_does_not_count() {
    let p = prepare(&create());
    let known = known(&p);
    let bytes = elsewhere(&p.bytes, "one", "one", |db| {
        let items = custom_data(db).elements_mut();
        let mut found = items.filter(|e| e.text_of("Key").as_deref() == Some("FastVault.Revision"));
        let max = u64::MAX.to_string();
        found.next().unwrap().set_text("Value", &max);
    });
    let (vault, _) = unlock(&bytes, "one", Some(&known));
    assert_eq!(vault.revision(), p.revision);
    assert_eq!(prepare(&vault).revision, p.revision + 1);
}

#[test]
fn another_vault_in_its_place_is_pointed_out() {
    let mine = known(&prepare(&create()));
    let other = prepare(&create());
    let (_, notices) = unlock(&other.bytes, "one", Some(&mine));
    assert!(notices.another_vault);
    assert!(!unlock(&other.bytes, "one", None).1.another_vault);
    assert!(
        !unlock(&other.bytes, "one", Some(&known(&other)))
            .1
            .another_vault
    );
}

/// With one walk through the tree for every entry this takes minutes.
#[test]
fn many_entries_are_compared_and_restored_in_moments() {
    let mut vault = create();
    let csv = "Title,Username,Password\n".to_owned() + &"t,u,p\n".repeat(10_000);
    let found = import::parse(csv.as_bytes(), None, &Columns::Auto, &[]).unwrap();
    let rows: Vec<_> = found.rows.iter().collect();
    let rng = &mut SystemRandom;
    vault.import_rows(&rows, "many", NOW, rng).unwrap();
    let other = vault.clone();
    let start = std::time::Instant::now();
    assert!(vault.changes_to(&other).is_empty());
    vault.restore(&other, NOW).unwrap();
    assert!(start.elapsed().as_secs() < 20);
}

#[test]
fn protected_draft_values_and_valid_names_survive() {
    let vault = create();
    let rng = &mut SystemRandom;
    let mut mine = draft(
        &vault,
        Vault::new_id(rng).unwrap(),
        &[
            ("Password", "p\0x"),
            ("Notes", "n\u{1}"),
            ("PIN\u{1}", "a\u{b}"),
            ("PIN", "b"),
        ],
    );
    mine.fields[1].protected = true;
    mine.fields[2].protected = true;
    let bytes = vault.draft_file(&mine, None, NOW, rng).unwrap();
    let open = vault.open_draft(&bytes, None, RAM, rng).unwrap().draft();
    for (name, value, protected) in [
        ("Password", "p\0x", true),
        ("Notes", "n\u{1}", true),
        ("PIN_", "a\u{b}", true),
        ("PIN", "b", false),
    ] {
        let field = open.fields.iter().find(|f| f.name == name).unwrap();
        assert_eq!((field.value.as_str(), field.protected), (value, protected));
    }
}

#[test]
fn restore_keeps_the_current_password_date_even_when_protected_or_missing() {
    let backup = create();
    let p = prepare(&backup);
    for protected in [true, false] {
        let file = elsewhere(&p.bytes, "one", "one", |db| {
            let meta = db.root.child_mut("Meta").unwrap();
            meta.remove_elements(|e| e.name == "MasterKeyChanged");
            if protected {
                meta.push(Element::protected(
                    "MasterKeyChanged",
                    db.sealer.seal(b"current"),
                ));
            }
        });
        let (mut current, _) = unlock(&file, "one", None);
        current.restore(&backup, NOW).unwrap();
        let db = raw(&prepare(&current).bytes, "one");
        let changed = db.root.child("Meta").unwrap().child("MasterKeyChanged");
        if protected {
            assert_eq!(
                *db.sealer.open(changed.unwrap().sealed.as_ref().unwrap()),
                b"current"
            );
        } else {
            assert!(changed.is_none());
        }
    }
}

#[test]
fn a_restored_version_keeps_its_current_location() {
    let mut vault = create();
    let a = add(&mut vault, "old", "v");
    vault
        .edit_entry(&a, &[set("Title", "current")], NOW + 1)
        .unwrap();
    let file = elsewhere(&prepare(&vault).bytes, "one", "one", |db| {
        db.minor_version = 1
    });
    let (mut vault, _) = unlock(&file, "one", None);
    let root = vault.groups()[0].id;
    let group = vault
        .add_group(&root, "inside", NOW + 2, &mut SystemRandom)
        .unwrap();
    vault.move_to(&a, &group, NOW + 3).unwrap();
    let location = |v: &Vault| {
        let mut db = raw(&prepare(v).bytes, "one");
        let e = top(&mut db).child("Group").unwrap().child("Entry").unwrap();
        (
            e.text_of("PreviousParentGroup").unwrap(),
            e.child("Times")
                .unwrap()
                .text_of("LocationChanged")
                .unwrap(),
        )
    };
    let before = location(&vault);
    let prior = vault.clone();
    vault.restore_version(&a, 0, NOW + 4).unwrap();
    assert_eq!(before, location(&vault));
    assert_eq!(prior.changes_to(&vault)[0].title.as_str(), "current");
}

#[test]
fn importing_deleted_ids_updates_their_references() {
    let mut vault = create();
    let id = add(&mut vault, "once", "v1");
    vault
        .edit_entry(&id, &[set("Password", "v2")], NOW + 1)
        .unwrap();
    let file = elsewhere(&prepare(&vault).bytes, "one", "one", |db| {
        let top = top(db);
        let entry = top.child("Entry").unwrap().text_of("UUID").unwrap();
        top.set_text("LastTopVisibleEntry", &entry);
    });
    let (other, _) = unlock(&file, "one", None);
    vault.delete(&id, NOW + 2).unwrap();
    vault
        .import_vault(&other, "copy", NOW + 3, &mut SystemRandom)
        .unwrap();
    assert_ne!(vault.entries()[0].id, id);
    let mut db = raw(&prepare(&vault).bytes, "one");
    let group = top(&mut db).child("Group").unwrap();
    let entry = group.child("Entry").unwrap();
    assert_eq!(group.text_of("LastTopVisibleEntry"), entry.text_of("UUID"));
    assert_eq!(
        entry
            .child("History")
            .unwrap()
            .child("Entry")
            .unwrap()
            .text_of("UUID"),
        entry.text_of("UUID")
    );
}

#[test]
fn imported_csv_values_round_trip_including_line_endings() {
    let csv = "Group,Title,Username,Password,URL,Notes,TOTP\r\n\"g\r\n0\",\"a\r\n1\",\"u\r\n2\",\"p\r\n3\",\"v\r\n4\",\"n\r\n5\",\"OtPaUtH://totp/\r\n6\"\r\n";
    let found = import::parse(csv.as_bytes(), None, &Columns::Auto, &[]).unwrap();
    let mut vault = create();
    vault
        .import_rows(&[&found.rows[0]], "copy", NOW, &mut SystemRandom)
        .unwrap();
    let (vault, _) = unlock(&prepare(&vault).bytes, "one", None);
    let id = vault.entries()[0].id;
    assert_eq!(vault.groups()[2].name, "g\r\n0");
    for (name, expected) in [
        ("Title", "a\r\n1"),
        ("UserName", "u\r\n2"),
        ("Password", "p\r\n3"),
        ("URL", "v\r\n4"),
        ("Notes", "n\r\n5"),
        ("otp", "OtPaUtH://totp/\r\n6"),
    ] {
        assert_eq!(*vault.field(&id, name).unwrap(), expected);
    }
    assert!(vault.field(&id, "TOTP Seed").is_none());
}

#[test]
fn a_draft_with_an_impossible_character_is_still_kept() {
    let vault = create();
    let id = Vault::new_id(&mut SystemRandom).unwrap();
    let mine = draft(&vault, id, &[("Title", "a\u{1}b"), ("Password", "x2")]);
    let bytes = vault
        .draft_file(&mine, None, NOW, &mut SystemRandom)
        .unwrap();
    let open = vault
        .open_draft(&bytes, None, RAM, &mut SystemRandom)
        .unwrap();
    let draft = open.draft();
    assert!(draft.fields.iter().any(|f| *f.value == "ab"));
}

#[test]
fn two_names_that_differ_in_an_impossible_character_stay_two_fields() {
    let vault = create();
    let id = Vault::new_id(&mut SystemRandom).unwrap();
    let mine = draft(&vault, id, &[("PIN", "1"), ("PIN\u{1}", "2")]);
    let rng = &mut SystemRandom;
    let bytes = vault.draft_file(&mine, None, NOW, rng).unwrap();
    let draft = vault.open_draft(&bytes, None, RAM, rng).unwrap().draft();
    let value = |name| &*draft.fields.iter().find(|f| f.name == name).unwrap().value;
    assert_eq!((value("PIN").as_str(), value("PIN_").as_str()), ("1", "2"));
}

/// The one after the highest would count as none when it is opened.
#[test]
fn nothing_is_saved_beyond_the_highest_revision() {
    let p = prepare(&create());
    let at = |revision: u64| {
        let bytes = elsewhere(&p.bytes, "one", "one", |db| {
            let items = custom_data(db).elements_mut();
            let mut found =
                items.filter(|e| e.text_of("Key").as_deref() == Some("FastVault.Revision"));
            let text = revision.to_string();
            found.next().unwrap().set_text("Value", &text);
        });
        unlock(&bytes, "one", None).0
    };
    let highest = 1 << 62;
    assert_eq!(prepare(&at(highest - 1)).revision, highest);
    let refused = at(highest).prepare(NOW, &mut SystemRandom);
    assert_eq!(refused.err(), Some(Error::SelfCheck));
}

/// Another program may write a field twice. The first is the one on show.
#[test]
fn a_field_written_twice_is_compared_by_the_first() {
    let mut vault = create();
    let id = add(&mut vault, "a", "x1");
    let p = prepare(&vault);
    let twice = |first: &str, second: &str| {
        let bytes = elsewhere(&p.bytes, "one", "one", |db| {
            let entry = top(db).child_mut("Entry").unwrap();
            entry.remove_elements(|e| e.text_of("Key").as_deref() == Some("UserName"));
            for value in [first, second] {
                let mut field = Element::new("String");
                field.set_text("Key", "UserName");
                field.set_text("Value", value);
                entry.push(field);
            }
        });
        unlock(&bytes, "one", None).0
    };
    let mine = twice("u1", "u2");
    assert_eq!(*mine.field(&id, "UserName").unwrap(), "u1");
    assert_eq!(mine.changes_to(&twice("u9", "u2")).len(), 1);
    assert!(mine.changes_to(&twice("u1", "u9")).is_empty());

    // Nothing in the first is not the same as something.
    let empty = |value: Option<&str>| {
        let bytes = elsewhere(&p.bytes, "one", "one", |db| {
            let entry = top(db).child_mut("Entry").unwrap();
            for value in [value, Some("later")] {
                let mut field = Element::new("String");
                field.set_text("Key", "PIN");
                value.into_iter().for_each(|v| field.set_text("Value", v));
                entry.push(field);
            }
        });
        unlock(&bytes, "one", None).0
    };
    assert_eq!(empty(None).changes_to(&empty(Some("1"))).len(), 1);
    assert!(empty(None).changes_to(&empty(None)).is_empty());

    // The same with attachments.
    let twice = |first: &[u8], second: &[u8]| {
        let bytes = elsewhere(&p.bytes, "one", "one", |db| {
            attach(db, 0, "f", first);
            attach(db, 0, "f", second);
        });
        unlock(&bytes, "one", None).0
    };
    let mine = twice(b"1", b"2");
    assert_eq!(**mine.attachment(&id, "f").unwrap(), *b"1");
    assert_eq!(mine.changes_to(&twice(b"9", b"2")).len(), 1);
    assert!(mine.changes_to(&twice(b"1", b"9")).is_empty());
}

/// Marks a text element as protected, as another program may do anywhere.
fn protect(db: &mut Database, find: impl Fn(&mut Database) -> &mut Element, name: &str) {
    let text = find(db).text_of(name).unwrap();
    let sealed = db.sealer.seal(text.as_bytes());
    let parent = find(db);
    parent.remove_elements(|e| e.name == name);
    parent.push(Element::protected(name, sealed));
}

#[test]
fn an_entry_and_a_group_may_not_share_an_id() {
    let mut vault = create();
    let a = add(&mut vault, "a", "x1");
    let root = vault.groups()[0].id;
    let rng = &mut SystemRandom;
    let group = vault.add_group(&root, "g", NOW, rng).unwrap();
    vault
        .add_entry(&group, &[set("Title", "inside")], NOW, rng)
        .unwrap();
    let (bytes, seen) = with_grant(&prepare(&vault), &[a]);
    let shared = elsewhere(&bytes, "one", "one", |db| {
        let entry = top(db).child("Entry").unwrap().text_of("UUID").unwrap();
        top(db).child_mut("Group").unwrap().set_text("UUID", &entry);
    });
    let (mut vault, notices) = unlock(&shared, "one", Some(&seen));
    assert!(notices.read_only);
    vault.repair(rng).unwrap();
    assert!(vault.grants().is_empty());
    let groups = vault.groups();
    let group = groups.iter().find(|g| g.name == "g").unwrap().id;
    let entries = vault.entries();
    let a = entries.iter().find(|e| *e.title == "a").unwrap().id;
    vault.move_to(&a, &group, NOW).unwrap();
    assert_eq!(vault.entries().len(), 2);
    prepare(&vault);
}

#[test]
fn a_field_can_be_protected_without_changing_it() {
    let mut vault = create();
    let a = add(&mut vault, "a", "x1");
    let pin = |protected| FieldEdit {
        protected,
        ..set("PIN", "1234")
    };
    vault.edit_entry(&a, &[pin(false)], NOW).unwrap();
    let is = |vault: &Vault| {
        let names = vault.field_names(&a);
        names.iter().find(|(n, _)| n == "PIN").unwrap().1
    };
    assert!(!is(&vault));
    vault.edit_entry(&a, &[pin(true)], NOW).unwrap();
    assert!(is(&vault));
    // The same again is no change.
    let versions = vault.version_times(&a).len();
    vault.edit_entry(&a, &[pin(true)], NOW).unwrap();
    assert_eq!(vault.version_times(&a).len(), versions);
    // Opened up again, which is one.
    vault.edit_entry(&a, &[pin(false)], NOW).unwrap();
    assert!(!is(&vault));
    assert_eq!(vault.version_times(&a).len(), versions + 1);
    let (again, _) = unlock(&prepare(&vault).bytes, "one", None);
    assert!(!is(&again));
    // A standard field stays as the file protects it.
    let open = set("Password", "x1");
    vault.edit_entry(&a, &[open], NOW).unwrap();
    assert!(vault.field_names(&a).contains(&("Password".into(), true)));
}

/// The fields of an entry, or of an earlier version of it.
fn holds(vault: &Vault, id: &Id, version: Option<usize>) -> Vec<(String, bool, String)> {
    let names = match version {
        Some(n) => vault.version_names(id, n),
        None => vault.field_names(id),
    };
    let fields = names.into_iter().map(|(name, protected)| {
        let value = match version {
            Some(n) => vault.version_field(id, n, &name),
            None => vault.field(id, &name),
        };
        (name, protected, value.unwrap().to_string())
    });
    fields.collect()
}

fn all_versions(vault: &Vault, id: &Id) -> Vec<Vec<(String, bool, String)>> {
    let count = vault.version_times(id).len();
    (0..count).map(|n| holds(vault, id, Some(n))).collect()
}

#[test]
fn each_change_adds_one_version_which_is_told_by_names() {
    let mut vault = create();
    let a = add(&mut vault, "a", "x1");
    let count = |vault: &Vault| vault.version_times(&a).len();
    let pin = |value, protected| FieldEdit {
        protected,
        ..set("PIN", value)
    };
    let gone = FieldEdit {
        name: "PIN",
        value: None,
        protected: false,
    };
    let steps = [
        vec![set("Password", "x2"), set("Notes", "n")],
        vec![pin("1234", false)],
        vec![pin("1234", true)],
        vec![pin("5678", true)],
        vec![gone],
        vec![set("Title", "b"), set("UserName", "u"), set("URL", "w")],
    ];
    // What the entry held before each change, oldest first.
    let mut was = Vec::new();
    for (n, edits) in steps.iter().enumerate() {
        was.push(holds(&vault, &a, None));
        vault.edit_entry(&a, edits, NOW).unwrap();
        assert_eq!(count(&vault), n + 1);
        vault.edit_entry(&a, edits, NOW).unwrap();
        assert_eq!(count(&vault), n + 1);
    }
    was.push(holds(&vault, &a, None));
    vault.attach(&a, "f", b"data", NOW).unwrap();
    let told: [&[&str]; 7] = [
        &["Password", "Notes"],
        &["PIN"],
        &["PIN"],
        &["PIN"],
        &["PIN"],
        &["Title", "UserName", "URL"],
        &[],
    ];
    for (n, fields) in told.iter().enumerate() {
        let changes = vault.version_changes(&a, n).unwrap();
        assert_eq!(changes.fields, *fields, "{n}");
        assert_eq!(changes.attachments, n == 6, "{n}");
    }
    assert!(vault.version_changes(&a, 7).is_none());
    // Ten are kept, the oldest going first.
    for n in 0..5 {
        let password = format!("y{n}");
        was.push(holds(&vault, &a, None));
        vault
            .edit_entry(&a, &[set("Password", &password)], NOW)
            .unwrap();
    }
    assert_eq!(count(&vault), 10);
    assert_eq!(vault.history_limit(), Some(10));
    assert_eq!(all_versions(&vault, &a), was[was.len() - 10..]);
    was.push(holds(&vault, &a, None));

    // As another program may set it.
    for (set_to, limit, kept) in [("-1", None, 11), ("3", Some(3), 3), ("0", Some(0), 0)] {
        let bytes = elsewhere(&prepare(&vault).bytes, "one", "one", |db| {
            let meta = db.root.child_mut("Meta").unwrap();
            meta.set_text("HistoryMaxItems", set_to);
        });
        let (mut other, _) = unlock(&bytes, "one", None);
        assert_eq!(other.history_limit(), limit);
        other.edit_entry(&a, &[set("Password", "z")], NOW).unwrap();
        // The newest ones, by what they hold.
        let newest = &was[was.len() - kept..];
        assert_eq!(all_versions(&other, &a), newest, "{set_to}");
    }
}

#[test]
fn standard_fields_protected_elsewhere_stay_so_without_a_new_version() {
    let mut vault = create();
    let id = add(&mut vault, "a", "x1");
    let fields = [
        set("UserName", "user01"),
        set("URL", "https://host.example.test/"),
    ];
    vault.edit_entry(&id, &fields, NOW).unwrap();
    let bytes = elsewhere(&prepare(&vault).bytes, "one", "one", |db| {
        for name in ["UserName", "URL"] {
            protect(
                db,
                |db| {
                    let entry = top(db).child_mut("Entry").unwrap();
                    let mut all = entry.elements_mut().filter(|e| e.name == "String");
                    all.find(|e| e.text_of("Key").as_deref() == Some(name))
                        .unwrap()
                },
                "Value",
            );
        }
    });
    let (mut vault, _) = unlock(&bytes, "one", None);
    let is = |vault: &Vault| {
        let names = vault.field_names(&id);
        ["UserName", "URL"].map(|name| names.iter().find(|(n, _)| n == name).unwrap().1)
    };
    assert_eq!(is(&vault), [true, true]);
    let versions = vault.version_times(&id).len();
    vault.edit_entry(&id, &fields, NOW).unwrap();
    assert_eq!(vault.version_times(&id).len(), versions);
    assert_eq!(is(&vault), [true, true]);
    vault
        .edit_entry(&id, &[set("UserName", "user02")], NOW)
        .unwrap();
    assert_eq!(vault.version_times(&id).len(), versions + 1);
    assert_eq!(is(&vault), [true, true]);
    let (again, _) = unlock(&prepare(&vault).bytes, "one", None);
    assert_eq!(is(&again), [true, true]);
}

#[test]
fn ten_versions_are_kept_when_the_file_names_no_number() {
    let mut vault = create();
    let a = add(&mut vault, "a", "x0");
    let bytes = prepare(&vault).bytes;
    for set_to in [None, Some(""), Some("abc"), Some("1.5")] {
        let bytes = elsewhere(&bytes, "one", "one", |db| {
            let meta = db.root.child_mut("Meta").unwrap();
            match set_to {
                Some(text) => meta.set_text("HistoryMaxItems", text),
                None => meta.remove_elements(|e| e.name == "HistoryMaxItems"),
            }
        });
        let (mut vault, _) = unlock(&bytes, "one", None);
        assert_eq!(vault.history_limit(), Some(10), "{set_to:?}");
        let mut was = Vec::new();
        for n in 1..=12 {
            let password = format!("x{n}");
            was.push(holds(&vault, &a, None));
            vault
                .edit_entry(&a, &[set("Password", &password)], NOW)
                .unwrap();
        }
        assert_eq!(all_versions(&vault, &a), was[2..], "{set_to:?}");
    }
}

#[test]
fn saving_protects_a_password_another_program_left_open() {
    let mut vault = create();
    let id = add(&mut vault, "a", "same");
    let bytes = elsewhere(&prepare(&vault).bytes, "one", "one", |db| {
        let entry = top(db).child_mut("Entry").unwrap();
        let mut fields = entry.elements_mut().filter(|e| e.name == "String");
        let field = fields.find(|e| e.text_of("Key").as_deref() == Some("Password"));
        *field.unwrap().child_mut("Value").unwrap() = {
            let mut open = Element::new("Value");
            open.children.push(Node::Text("same".to_string()));
            open
        };
    });
    let (mut vault, _) = unlock(&bytes, "one", None);
    let is = |vault: &Vault| {
        let names = vault.field_names(&id);
        names.iter().find(|(n, _)| n == "Password").unwrap().1
    };
    assert!(!is(&vault));
    vault
        .edit_entry(&id, &[set("Password", "same")], NOW)
        .unwrap();
    assert!(is(&vault));
    let (again, _) = unlock(&prepare(&vault).bytes, "one", None);
    assert!(is(&again));
}

#[test]
fn anything_may_be_marked_protected_by_another_program() {
    let mut vault = create();
    let id = vault.vault_id().unwrap();
    add(&mut vault, "a", "x1");
    let bytes = elsewhere(&prepare(&vault).bytes, "one", "one", |db| {
        protect(db, top, "Name");
        protect(
            db,
            |db| db.root.child_mut("Meta").unwrap(),
            "MasterKeyChanged",
        );
        let icon = Element::with(
            "Icon",
            [Element::with_text("UUID", "BwcHBwcHBwcHBwcHBwcHBw==")],
        );
        let icons = Element::with("CustomIcons", [icon]);
        db.root.child_mut("Meta").unwrap().push(icons);
        fn icon_of(db: &mut Database) -> &mut Element {
            let icons = db.root.child_mut("Meta").unwrap().child_mut("CustomIcons");
            icons.unwrap().child_mut("Icon").unwrap()
        }
        icon_of(db).set_text("Data", "AAAA");
        protect(db, icon_of, "Data");
        // One of ours, though no version of this program makes it.
        let value = db.sealer.seal(b"unknown");
        let key = Element::with_text("Key", "FastVault.Later");
        let item = Element::with("Item", [key, Element::protected("Value", value)]);
        custom_data(db).push(item);
    });
    let (mut vault, _) = unlock(&bytes, "one", None);
    let rng = &mut SystemRandom;
    let root = vault.groups()[0].id;
    vault.rename_group(&root, "new name", NOW).unwrap();
    vault
        .change_password(&pw("two"), kdf(3), RAM, NOW, rng)
        .unwrap();
    let after = prepare(&vault).vault;
    assert_eq!(after.groups()[0].name, "new name");
    assert_eq!(after.vault_id().unwrap(), id);
    // Between databases as well.
    let mut other = create();
    other.import_vault(&after, "in", NOW, rng).unwrap();
    prepare(&other);
    let old = unlock(&bytes, "one", None).0;
    vault.restore(&old, NOW).unwrap();
    prepare(&vault);
}

#[test]
fn a_draft_protects_what_the_vault_does() {
    let mut vault = create();
    let a = add(&mut vault, "a", "x1");
    let bytes = elsewhere(&prepare(&vault).bytes, "one", "one", |db| {
        let meta = db.root.child_mut("Meta").unwrap();
        let protection = meta.child_mut("MemoryProtection").unwrap();
        protection.set_text("ProtectNotes", "True");
    });
    let (vault, _) = unlock(&bytes, "one", None);
    let mine = draft(&vault, a, &[("Title", "a"), ("Notes", "secret")]);
    let rng = &mut SystemRandom;
    let file = vault.draft_file(&mine, None, NOW, rng).unwrap();
    let open = vault.open_draft(&file, None, RAM, rng).unwrap().draft();
    let notes = open.fields.iter().find(|f| f.name == "Notes").unwrap();
    assert!(notes.protected && *notes.value == "secret");
}

#[test]
fn a_draft_ends_where_it_says() {
    let mut vault = create();
    let rng = &mut SystemRandom;
    let root = vault.groups()[0].id;
    let id = add(&mut vault, "a", "x1");
    let group = vault.add_group(&root, "g", NOW, rng).unwrap();
    let mut mine = draft(&vault, id, &[("Title", "b"), ("Password", "x2")]);
    mine.group = group;
    vault.apply_draft(&mine, NOW).unwrap();
    assert!(vault.has_draft(&mine));
    vault.recycle(&id, NOW, rng).unwrap();
    assert!(!vault.has_draft(&mine));
    vault.apply_draft(&mine, NOW).unwrap();
    assert!(vault.has_draft(&mine));
    let entries = vault.entries();
    assert!(entries.len() == 1 && entries[0].group == group && !entries[0].in_bin);
}

#[test]
fn a_recovery_file_is_only_made_for_a_whole_code() {
    let vault = create();
    let rng = &mut SystemRandom;
    let code = recovery_code::generate(rng).unwrap();
    for bad in ["", "abc", &code.to_lowercase(), &code.replace('-', "")] {
        let made = vault.recovery_file("one", bad, RAM, NOW, rng);
        assert_eq!(made.err(), Some(Error::SelfCheck), "{bad}");
    }
}

#[test]
fn a_csv_file_cannot_ask_for_endless_groups() {
    let rows = |groups: &[String]| {
        let lines = groups.iter().map(|g| format!("{g},t,u,x1,,\n"));
        let csv = format!("Group,Title,Username,Password,URL,Notes\n{}", {
            lines.collect::<String>()
        });
        import::parse(csv.as_bytes(), None, &Columns::Auto, &[]).unwrap()
    };
    let deep = rows(&["a/".repeat(20_000)]);
    let many: Vec<String> = (0..3_000).map(|n| format!("g{n}")).collect();
    let many = rows(&many);
    for import in [deep, many] {
        let rows: Vec<_> = import.rows.iter().collect();
        let mut vault = create();
        let made = vault.import_rows(&rows, "in", NOW, &mut SystemRandom);
        assert_eq!(made.err(), Some(Error::TooLarge));
        assert!(vault.entries().is_empty());
        assert_eq!(vault.groups().len(), 1);
    }
    let fits = rows(&["a/".repeat(32)]);
    let rows: Vec<_> = fits.rows.iter().collect();
    let mut vault = create();
    vault
        .import_rows(&rows, "in", NOW, &mut SystemRandom)
        .unwrap();
    prepare(&vault);
}

#[test]
fn recycling_nothing_makes_no_bin() {
    let mut vault = create();
    let gone = vault.recycle(&[5; 16], NOW, &mut SystemRandom);
    assert_eq!(gone.err(), Some(Error::NotFound));
    assert_eq!(vault.groups().len(), 1);
}

/// Attachments of a version are told from the next by what they hold, however
/// they are numbered.
#[test]
fn a_change_of_attachments_is_told_by_their_content() {
    let mut vault = create();
    let a = add(&mut vault, "a", "x1");
    let bytes = elsewhere(&prepare(&vault).bytes, "one", "one", |db| {
        attach(db, 0, "f", b"same");
    });
    let (mut vault, _) = unlock(&bytes, "one", None);
    // The version and the present entry point at one and the same.
    vault.edit_entry(&a, &[set("Password", "x2")], NOW).unwrap();
    assert!(!vault.version_changes(&a, 0).unwrap().attachments);

    // What the present entry holds under a name, as another program may set it.
    let told = |name: &str, data: Option<&[u8]>| {
        let bytes = elsewhere(&prepare(&vault).bytes, "one", "one", |db| {
            let number = match data {
                Some(data) => {
                    db.binaries.push(Binary::new(false, data, &db.sealer));
                    db.binaries.len() - 1
                }
                // Dangling.
                None => 99,
            };
            let entry = top(db).elements_mut().find(|e| e.name == "Entry").unwrap();
            let binary = entry.child_mut("Binary").unwrap();
            binary.set_text("Key", name);
            let value = binary.child_mut("Value").unwrap();
            value.attributes = vec![("Ref".into(), number.to_string())];
        });
        let (other, _) = unlock(&bytes, "one", None);
        other.version_changes(&a, 0).unwrap().attachments
    };
    assert!(!told("f", Some(b"same")));
    assert!(told("f", Some(b"else")));
    assert!(told("f", Some(b"longer")));
    assert!(told("g", Some(b"same")));
    // One that leads nowhere counts as not there.
    assert!(told("f", None));
}

#[test]
fn hidden_or_not_is_a_difference_only_of_the_users_own_fields() {
    let mut vault = create();
    let id = add(&mut vault, "a", "pw");
    let edit = |vault: &mut Vault, name, protected| {
        let edit = FieldEdit {
            name,
            value: Some("v"),
            protected,
        };
        vault.edit_entry(&id, &[edit], NOW).unwrap();
    };
    edit(&mut vault, "token", true);
    edit(&mut vault, "UserName", false);
    let backup = vault.clone();

    edit(&mut vault, "token", false);
    let changes = vault.changes_to(&backup);
    let kinds: Vec<_> = changes.iter().map(|c| (c.id, c.kind)).collect();
    assert_eq!(kinds, [(id, vault_core::vault::ChangeKind::Different)]);
    vault.restore(&backup, NOW).unwrap();
    assert!(vault.changes_to(&backup).is_empty());
    let names = vault.field_names(&id);
    assert!(names.contains(&("token".into(), true)), "{names:?}");

    // Of a standard one the file decides, however another program marked it.
    let p = prepare(&vault);
    let marked = elsewhere(&p.bytes, "one", "one", |db| {
        let sealed = db.sealer.seal(b"v");
        let entry = top(db).child_mut("Entry").unwrap();
        let mut strings = entry.children.iter_mut().filter_map(|n| match n {
            Node::Element(e) if e.name == "String" => Some(e),
            _ => None,
        });
        let user = |e: &&mut Element| e.text_of("Key").as_deref() == Some("UserName");
        let value = strings.find(user).unwrap().child_mut("Value").unwrap();
        *value = Element::protected("Value", sealed);
    });
    let (marked, _) = unlock(&marked, "one", None);
    assert!(vault.changes_to(&marked).is_empty());
}
