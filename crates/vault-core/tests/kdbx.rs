//! Reading and writing whole files.
mod common;

use common::*;
use vault_core::error::Error;
use vault_core::kdbx::{Binary, Cipher, Database, InnerField, Locked};
use vault_core::kdf::{KdfParams, TransformedKey};
use vault_core::random::SystemRandom;
use vault_core::seal::Sealer;
use vault_core::variant::{Value, VariantDict};
use vault_core::xml::{Element, Node};

fn open(file: &[u8]) -> Result<Database, Error> {
    Locked::parse(file)?.open(&key(), &mut SystemRandom)
}

fn write(db: &Database) -> Vec<u8> {
    db.write(&key(), &mut SystemRandom).unwrap().to_vec()
}

fn element(name: &str, children: Vec<Node>) -> Node {
    let mut e = Element::new(name);
    e.children = children;
    Node::Element(e)
}

fn text(name: &str, value: &str) -> Node {
    element(name, vec![Node::Text(value.into())])
}

fn kdf() -> KdfParams {
    KdfParams::new_argon2id(3, &mut SystemRandom).unwrap()
}

/// Every kind of content that has to survive.
fn sample() -> Database {
    let sealer = Sealer::new(&mut SystemRandom).unwrap();
    let secret =
        |name: &str, v: &str| Node::Element(Element::protected(name, sealer.seal(v.as_bytes())));
    let field = |k: &str, v: Node| element("String", vec![text("Key", k), v]);
    let history = element(
        "History",
        vec![element(
            "Entry",
            vec![field("Password", secret("Value", "test-Password-00"))],
        )],
    );
    let entry = element(
        "Entry",
        vec![
            field("Title", text("Value", "主機 host.example.test")),
            field("UserName", text("Value", " user01 \r\n")),
            field("Password", secret("Value", "test-Password-01\0\u{1}\r\n中")),
            field("Empty", secret("Value", "")),
            secret("Unknown", "test-Password-02"),
            history,
        ],
    );
    let mut unknown = Element::new("PluginThing");
    unknown.attributes.push(("b".into(), "2".into()));
    unknown.attributes.push(("a".into(), "<\"&\t\n>".into()));
    unknown.children.push(Node::Comment("kept".into()));
    unknown.children.push(Node::CData("<x>".into()));
    let mut root = Element::new("KeePassFile");
    root.children = vec![
        element("Meta", vec![Node::Element(unknown)]),
        element("Root", vec![element("Group", vec![entry])]),
    ];
    let binaries = vec![
        Binary::new(true, b"protected attachment", &sealer),
        Binary::new(false, b"plain attachment", &sealer),
        Binary::new(false, b"", &sealer),
    ];
    let mut db = Database::new(kdf(), root, sealer);
    db.binaries = binaries;
    let mut public = VariantDict::default();
    public.set("Plugin_Item", Value::Bytes(vec![1, 2, 3]));
    db.public_data = Some(public);
    db.inner_unknown = vec![
        InnerField::new(9, 0, b"before everything"),
        InnerField::new(10, 3, b"after the first attachment"),
        InnerField::new(11, 5, b""),
    ];
    db
}

#[test]
fn round_trips_everything() {
    for cipher in [Cipher::ChaCha20, Cipher::Aes256] {
        for minor in [0, 1] {
            let mut db = sample();
            db.cipher = cipher;
            db.minor_version = minor;
            let first = write(&db);
            let back = open(&first).unwrap();
            assert!(back.same_content(&db) && db.same_content(&back));
            assert!(back.cipher == cipher && back.minor_version == minor);
            let again = open(&write(&back)).unwrap();
            assert!(again.same_content(&db));
        }
    }
}

#[test]
fn any_difference_is_seen() {
    let db = sample();
    let back = || open(&write(&db)).unwrap();
    let changes: [fn(&mut Database); 10] = [
        |d| d.minor_version = 1,
        |d| d.cipher = Cipher::ChaCha20,
        |d| d.kdf = KdfParams::new_argon2id(4, &mut SystemRandom).unwrap(),
        |d| d.public_data = None,
        |d| d.binaries[0].protected = false,
        |d| d.binaries[1] = Binary::new(false, b"other", &d.sealer),
        |d| {
            d.binaries.pop();
        },
        |d| {
            d.inner_unknown.pop();
        },
        |d| d.root.children.reverse(),
        |d| {
            let sealed = d.sealer.seal(b"changed");
            fn first(e: &mut Element) -> Option<&mut Element> {
                if e.sealed.is_some() {
                    return Some(e);
                }
                e.children.iter_mut().find_map(|n| match n {
                    Node::Element(e) => first(e),
                    _ => None,
                })
            }
            first(&mut d.root).unwrap().sealed = Some(sealed);
        },
    ];
    for (i, change) in changes.iter().enumerate() {
        let mut other = back();
        change(&mut other);
        assert!(!db.same_content(&other), "change {i}");
    }
}

#[test]
fn written_layout_and_protected_stream_order() {
    let db = sample();
    let file = write(&db);
    let got = unpack(&file);
    let ids: Vec<u8> = got.header.iter().map(|f| f.0).collect();
    assert_eq!(ids, [2, 3, 4, 7, 11, 12]);
    assert_eq!(got.header[1].1, 0u32.to_le_bytes());
    let inner: Vec<u8> = got.inner.iter().map(|f| f.0).collect();
    assert_eq!(inner, [9, 1, 2, 3, 10, 3, 3, 11]);
    assert_eq!(got.inner[1].1, 3u32.to_le_bytes());
    assert_eq!(got.inner[2].1.len(), 64);
    assert_eq!(
        got.inner[3].1,
        [&[1u8][..], b"protected attachment"].concat()
    );
    assert_eq!(got.inner[5].1, [&[0u8][..], b"plain attachment"].concat());

    let values: Vec<&str> = got
        .xml
        .split(" Protected=\"True\"")
        .skip(1)
        .map(|rest| match rest.strip_prefix('>') {
            Some(value) => value.split('<').next().unwrap(),
            None => "",
        })
        .collect();
    let plain = unprotect(&got.inner[2].1, &values);
    let want: [&[u8]; 4] = [
        "test-Password-01\0\u{1}\r\n中".as_bytes(),
        b"",
        b"test-Password-02",
        b"test-Password-00",
    ];
    assert_eq!(plain, want);
    assert!(!got.xml.contains("test-Password"));
}

#[test]
fn reads_protected_values_in_document_order() {
    let secrets = protect(&[b"first", b"in an unknown element", b"", b"from history"]);
    let xml = format!(
        "<KeePassFile><Meta><X Protected=\"True\">{}</X></Meta><Root><Entry><Odd><Deeper Protected=\"True\">{}</Deeper></Odd><Value Protected=\"True\"/><History><Entry><Value Protected=\"True\">{}</Value></Entry></History></Entry></Root></KeePassFile>",
        secrets[0], secrets[1], secrets[3]
    );
    for gzip in [false, true] {
        let build = Build {
            xml: xml.clone().into_bytes(),
            gzip,
            header: {
                let mut h = Build::default().header;
                set(&mut h, 3, u32::from(gzip).to_le_bytes());
                h
            },
            block: 7,
            ..Build::default()
        };
        let db = open(&build.file()).unwrap();
        let get = |e: &Element| db.sealer.open(e.sealed.as_ref().unwrap()).to_vec();
        let meta = db.root.child("Meta").unwrap();
        let entry = db.root.child("Root").unwrap().child("Entry").unwrap();
        let history = entry.child("History").unwrap().child("Entry").unwrap();
        assert_eq!(get(meta.child("X").unwrap()), b"first");
        assert_eq!(
            get(entry.child("Odd").unwrap().child("Deeper").unwrap()),
            b"in an unknown element"
        );
        assert_eq!(get(entry.child("Value").unwrap()), b"");
        assert_eq!(get(history.child("Value").unwrap()), b"from history");
    }
}

#[test]
fn fresh_randomness_every_save_and_same_salt() {
    let db = sample();
    let (a, b) = (unpack(&write(&db)), unpack(&write(&db)));
    for i in [2, 3] {
        assert_ne!(a.header[i].1, b.header[i].1);
    }
    assert_eq!(a.header[4].1, b.header[4].1);
    assert_ne!(a.inner[2].1, b.inner[2].1);
}

#[test]
fn keeps_unknown_kdf_keys_and_identifiers() {
    let id = 0x7C02BB8279A74AC0927D114A00648238_u128.to_be_bytes();
    let kdf_dict = dict(&[
        (0x18, "Extra", b"kept"),
        (0x42, "$UUID", &id),
        (0x05, "R", &10u64.to_le_bytes()),
        (0x42, "S", &[8; 32]),
    ]);
    let mut build = Build::default();
    set(&mut build.header, 11, kdf_dict.clone());
    let db = open(&build.file()).unwrap();
    assert!(db.kdf.is_weak());
    assert_eq!(unpack(&write(&db)).header[4].1, kdf_dict);
}

#[test]
fn exposes_kdf_and_public_data_without_a_key() {
    let locked = Locked::parse(&write(&sample())).unwrap();
    assert!(!locked.kdf().is_weak());
    assert!(locked.public_data().unwrap().get("Plugin_Item").is_some());
}

#[test]
fn wrong_key() {
    let locked = Locked::parse(&write(&sample())).unwrap();
    let other = TransformedKey::from_bytes(&[0; 32]);
    assert_eq!(
        locked.open(&other, &mut SystemRandom).err(),
        Some(Error::WrongKeyOrDamaged)
    );
}

fn error_of(change: impl FnOnce(&mut Build)) -> Error {
    let mut build = Build::default();
    change(&mut build);
    open(&build.file()).err().expect("accepted")
}

#[test]
fn refuses_other_formats_and_algorithms() {
    assert!(open(&Build::default().file()).is_ok());
    assert_eq!(Locked::parse(b"").err(), Some(Error::NotKdbx));
    assert_eq!(Locked::parse(&[0; 100]).err(), Some(Error::NotKdbx));
    for (major, minor) in [(3, 1), (4, 2), (5, 0)] {
        let e = error_of(|b| b.version = (u32::from(major) << 16) | u32::from(minor));
        assert_eq!(e, Error::UnsupportedVersion { major, minor });
    }
    let twofish = 0xAD68F29F576F4BB9A36AD47AF965346C_u128.to_be_bytes();
    assert_eq!(
        error_of(|b| set(&mut b.header, 2, twofish)),
        Error::Unsupported("Twofish")
    );
    let unsupported = |e| assert!(matches!(e, Error::Unsupported(_)), "{e:?}");
    unsupported(error_of(|b| set(&mut b.header, 2, [0; 16])));
    unsupported(error_of(|b| set(&mut b.header, 3, 2u32.to_le_bytes())));
    unsupported(error_of(|b| b.header.push((1, vec![]))));
    for stream in [0u32, 2, 4] {
        unsupported(error_of(|b| set(&mut b.inner, 1, stream.to_le_bytes())));
    }
    unsupported(error_of(|b| {
        set(&mut b.inner, 1, 2u32.to_le_bytes());
        set(&mut b.inner, 2, [1; 32]);
    }));
}

#[test]
fn refuses_malformed_headers() {
    let damaged = |e| assert!(matches!(e, Error::Damaged(_)), "{e:?}");
    for i in 0..5 {
        damaged(error_of(|b| {
            b.header.remove(i);
        }));
        damaged(error_of(|b| {
            let again = b.header[i].clone();
            b.header.push(again);
        }));
    }
    for (id, len) in [(2, 15), (3, 3), (4, 31), (4, 33), (7, 16), (7, 0)] {
        damaged(error_of(|b| set(&mut b.header, id, vec![0; len])));
    }
    damaged(error_of(|b| set(&mut b.header, 2, AES_UUID.to_be_bytes())));
    for i in 0..2 {
        damaged(error_of(|b| {
            b.inner.remove(i);
        }));
        damaged(error_of(|b| {
            let again = b.inner[i].clone();
            b.inner.push(again);
        }));
    }
    damaged(error_of(|b| set(&mut b.inner, 1, [3, 0, 0])));
    for len in [0, 1025] {
        damaged(error_of(|b| set(&mut b.inner, 2, vec![1; len])));
    }
    damaged(error_of(|b| b.inner.push((3, vec![]))));
    damaged(error_of(|b| b.inner.push((3, vec![2, 0]))));
    assert_eq!(error_of(|b| b.xml = b"<Other/>".to_vec()), Error::BadXml);
    assert_eq!(error_of(|b| b.xml.clear()), Error::BadXml);
}

#[test]
fn any_reasonable_inner_key_is_read_and_64_bytes_written() {
    for len in [1, 32, 64, 1024] {
        let mut b = Build::default();
        set(&mut b.inner, 2, vec![9; len]);
        let db = open(&b.file()).unwrap_or_else(|e| panic!("{len}: {e}"));
        assert_eq!(unpack(&write(&db)).inner[1].1.len(), 64);
    }
}

#[test]
fn size_limits() {
    let public = |len: usize| {
        let mut b = Build::default();
        b.header.push((12, dict(&[(0x42, "x", &vec![0; len])])));
        b.file()
    };
    let base = header_len(&public(0));
    assert!(open(&public(65536 - base)).is_ok());
    assert_eq!(open(&public(65537 - base)).err(), Some(Error::TooLarge));
    assert_eq!(
        Locked::parse(&vec![0; (64 << 20) + 1]).err(),
        Some(Error::TooLarge)
    );

    // The inner header is bounded only by the decompression cap.
    let mut big = Build::default();
    big.inner.push((3, vec![0; 1 << 20]));
    big.inner.push((99, vec![7; 1 << 17]));
    assert!(open(&big.file()).is_ok());

    let mut bomb = Build::default();
    set(&mut bomb.header, 3, 1u32.to_le_bytes());
    bomb.gzip = true;
    bomb.inner.push((3, vec![0; 64 << 20]));
    let file = bomb.file();
    assert!(file.len() < 2 << 20);
    assert_eq!(open(&file).err(), Some(Error::TooLarge));

    let mut db = sample();
    db.binaries
        .push(Binary::new(false, &vec![0; 64 << 20], &db.sealer));
    assert_eq!(
        db.write(&key(), &mut SystemRandom).err(),
        Some(Error::TooLarge)
    );

    let mut db = sample();
    let mut public = VariantDict::default();
    public.set("x", Value::Bytes(vec![0; 65536]));
    db.public_data = Some(public);
    assert_eq!(
        db.write(&key(), &mut SystemRandom).err(),
        Some(Error::TooLarge)
    );
}

#[test]
fn kdf_limits_are_seen_before_deriving() {
    let mut b = Build::default();
    set(&mut b.header, 11, argon_dict((1 << 30) + 1, 1));
    let locked = Locked::parse(&b.file()).unwrap();
    assert_eq!(locked.kdf().check(RAM), Err(Error::KdfLimits));
}

#[test]
fn nothing_may_follow_the_compressed_data() {
    let e = error_of(|b| {
        set(&mut b.header, 3, 1u32.to_le_bytes());
        b.gzip = true;
        b.junk = vec![0];
    });
    assert!(matches!(e, Error::Damaged(_)));
}

#[test]
fn blocks_cannot_be_dropped_reordered_or_repeated() {
    let mut db = sample();
    db.binaries
        .push(Binary::new(false, &vec![3; 3 << 20], &db.sealer));
    let file = write(&db);
    let (prefix, b) = blocks(&file);
    assert_eq!(b.len(), 5);
    assert_eq!(b[0].len(), 36 + (1 << 20));
    let join = |order: &[usize]| {
        let mut out = prefix.to_vec();
        order.iter().for_each(|&i| out.extend(b[i]));
        out
    };
    assert!(open(&join(&[0, 1, 2, 3, 4])).is_ok());
    let bad: [&[usize]; 7] = [
        &[0, 1, 2, 3],
        &[0, 1, 2, 4],
        &[1, 0, 2, 3, 4],
        &[0, 0, 1, 2, 3, 4],
        &[0, 1, 2, 3, 3, 4],
        &[4],
        &[0, 1, 2, 3, 4, 4],
    ];
    for order in bad {
        assert!(
            matches!(open(&join(order)), Err(Error::Damaged(_))),
            "{order:?}"
        );
    }
}
