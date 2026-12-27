//! Cross-check with the independent `keepass` crate. KeePassXC and pykeepass are
//! exercised by the interoperability script.
mod common;

use common::RAM;
use keepass::config::{CompressionConfig, DatabaseConfig, KdfConfig, OuterCipherConfig};
use keepass::db::{History, Value};
use keepass::{Database, DatabaseKey};
use vault_core::kdbx::Locked;
use vault_core::kdf::CompositeKey;
use vault_core::random::SystemRandom;
use vault_core::xml::Element;

const PASSWORD: &str = "test-Password-01 主密碼";

fn kdfs() -> [KdfConfig; 3] {
    let (iterations, memory, parallelism) = (1, 1 << 20, 2);
    [
        KdfConfig::Argon2id {
            iterations,
            memory,
            parallelism,
            version: Default::default(),
        },
        KdfConfig::Argon2 {
            iterations,
            memory,
            parallelism,
            version: Default::default(),
        },
        KdfConfig::Aes { rounds: 100 },
    ]
}

fn theirs(cipher: OuterCipherConfig, compression: CompressionConfig, kdf: KdfConfig) -> Vec<u8> {
    let mut config = DatabaseConfig::default();
    config.outer_cipher_config = cipher;
    config.compression_config = compression;
    config.kdf_config = kdf;
    let mut db = Database::with_config(config);
    let mut root = db.root_mut();
    for n in 0..3 {
        let mut entry = root.add_entry();
        entry.set_unprotected("Title", format!("主機 {n}"));
        entry.set_protected("Password", format!("test-Password-0{n}\r\n\t中"));
        entry.set_protected("Custom", format!("custom {n}"));
        let mut old = (*entry).clone();
        old.set_protected("Password", format!("old {n}"));
        entry
            .history
            .get_or_insert_with(History::default)
            .add_entry(old);
        entry.add_attachment("file.bin", Value::protected(vec![n; 100]));
    }
    let mut out = Vec::new();
    db.save(&mut out, DatabaseKey::new().with_password(PASSWORD))
        .unwrap();
    out
}

fn open_theirs(file: &[u8]) -> Database {
    Database::open(&mut &file[..], DatabaseKey::new().with_password(PASSWORD)).unwrap()
}

/// (title, password, custom, old password, attachment) per entry.
fn summary(db: &Database) -> Vec<[String; 5]> {
    let mut out: Vec<[String; 5]> = db
        .iter_all_entries()
        .map(|e| {
            let get = |k| e.get(k).unwrap_or_default().to_owned();
            let old = &e.history.as_ref().unwrap().get_entries()[0];
            let attachment = e.attachment_by_name("file.bin").unwrap();
            [
                get("Title"),
                get("Password"),
                get("Custom"),
                old.get_password().unwrap().to_owned(),
                format!("{:?}", attachment.data.get()),
            ]
        })
        .collect();
    out.sort();
    out
}

fn entries(element: &Element) -> Vec<&Element> {
    let group = element.child("Root").unwrap().child("Group").unwrap();
    group.elements().filter(|e| e.name == "Entry").collect()
}

#[test]
fn both_directions() {
    let ciphers = [OuterCipherConfig::AES256, OuterCipherConfig::ChaCha20];
    let compressions = [CompressionConfig::None, CompressionConfig::GZip];
    for (i, kdf) in kdfs().into_iter().enumerate() {
        let cipher = ciphers[i % 2].clone();
        let compression = compressions[i % 2].clone();
        let file = theirs(cipher, compression, kdf);

        let locked = Locked::parse(&file).unwrap();
        let composite = CompositeKey::from_password(PASSWORD);
        let key = locked.kdf().derive(&composite, RAM).unwrap();
        let db = locked.open(&key, &mut SystemRandom).unwrap();
        for entry in entries(&db.root) {
            let password = entry
                .elements()
                .filter(|s| s.name == "String")
                .find(|s| s.child("Key").unwrap().text() == "Password")
                .unwrap();
            let sealed = password.child("Value").unwrap().sealed.as_ref().unwrap();
            let password = db.sealer.open(sealed);
            assert!(password.starts_with(b"test-Password-0"));
            assert!(password.ends_with("\r\n\t中".as_bytes()));
        }

        let ours = db.write(&key, &mut SystemRandom).unwrap();
        assert_eq!(
            summary(&open_theirs(&ours)),
            summary(&open_theirs(&file)),
            "case {i}"
        );
        let again = Locked::parse(&ours).unwrap();
        assert!(
            again
                .open(&key, &mut SystemRandom)
                .unwrap()
                .same_content(&db)
        );
    }
}
