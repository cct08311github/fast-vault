//! Any change to a file must get it refused.
mod common;

use common::*;
use vault_core::kdbx::{Binary, Cipher, Database, Locked};
use vault_core::kdf::KdfParams;
use vault_core::random::SystemRandom;
use vault_core::seal::Sealer;
use vault_core::xml::{Element, Node};

fn small(cipher: Cipher) -> Vec<u8> {
    let sealer = Sealer::new(&mut SystemRandom).unwrap();
    let mut root = Element::new("KeePassFile");
    let password = Element::protected("Value", sealer.seal(b"test-Password-01"));
    root.children.push(Node::Element(password));
    let binary = Binary::new(true, b"attachment", &sealer);
    let kdf = KdfParams::new_argon2id(3, &mut SystemRandom).unwrap();
    let mut db = Database::new(kdf, root, sealer);
    db.cipher = cipher;
    db.binaries.push(binary);
    db.write(&key(), &mut SystemRandom).unwrap().to_vec()
}

// The key is reused: a changed KDF block is already refused by the header hash.
fn accepted(file: &[u8]) -> bool {
    Locked::parse(file).is_ok_and(|l| l.open(&key(), &mut SystemRandom).is_ok())
}

#[test]
fn every_altered_byte_is_refused() {
    for cipher in [Cipher::ChaCha20, Cipher::Aes256] {
        let file = small(cipher);
        assert!(accepted(&file));
        for at in 0..file.len() {
            for bits in [0x01, 0x80, 0xff] {
                let mut bad = file.clone();
                bad[at] ^= bits;
                assert!(!accepted(&bad), "byte {at} xor {bits:#x}");
            }
        }
    }
}

#[test]
fn every_truncation_and_any_addition_is_refused() {
    for cipher in [Cipher::ChaCha20, Cipher::Aes256] {
        let mut file = small(cipher);
        for len in 0..file.len() {
            assert!(!accepted(&file[..len]), "cut at {len}");
        }
        for extra in [0u8, 1, 0xff] {
            file.push(extra);
            assert!(!accepted(&file));
            file.pop();
        }
    }
}

#[test]
fn a_recomputed_header_hash_does_not_help() {
    for cipher in [Cipher::ChaCha20, Cipher::Aes256] {
        let file = small(cipher);
        let len = header_len(&file);
        for at in 0..len {
            for bits in [0x01, 0x80, 0xff] {
                let mut bad = file.clone();
                bad[at] ^= bits;
                rehash(&mut bad, len);
                assert!(!accepted(&bad), "byte {at} xor {bits:#x}");
            }
        }
    }
}
