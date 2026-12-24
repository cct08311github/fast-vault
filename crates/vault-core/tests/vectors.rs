//! Published test vectors for every primitive the format layer relies on, and
//! a comparison of our key derivation with the Argon2 reference implementation.
use aes::Aes256;
use aes::cipher::{BlockCipherEncrypt, BlockModeDecrypt, BlockModeEncrypt, KeyInit, KeyIvInit};
use aes::cipher::{StreamCipher, StreamCipherSeek, block_padding::NoPadding};
use argon2::{Algorithm, Argon2, AssociatedData, ParamsBuilder, Version};
use chacha20::ChaCha20;
use hmac::{Hmac, Mac};
use sha2::Sha256;
use vault_core::kdf::{Argon2Variant, Argon2Version, CompositeKey, KdfParams, TransformedKey};

fn hex(s: &str) -> Vec<u8> {
    let s: Vec<u8> = s.bytes().filter(u8::is_ascii_hexdigit).collect();
    s.chunks(2)
        .map(|c| u8::from_str_radix(std::str::from_utf8(c).unwrap(), 16).unwrap())
        .collect()
}

fn rfc9106(algorithm: Algorithm) -> Vec<u8> {
    let params = ParamsBuilder::new()
        .m_cost(32)
        .t_cost(3)
        .p_cost(4)
        .data(AssociatedData::new(&[4; 12]).unwrap())
        .output_len(32)
        .build()
        .unwrap();
    let argon = Argon2::new_with_secret(&[3; 8], algorithm, Version::V0x13, params).unwrap();
    let mut out = vec![0; 32];
    argon
        .hash_password_into(&[1; 32], &[2; 16], &mut out)
        .unwrap();
    out
}

#[test]
fn argon2_rfc9106() {
    assert_eq!(
        rfc9106(Algorithm::Argon2d),
        hex("512b391b6f1162975371d30919734294f868e3be3984f3c1a13a4db9fabe4acb")
    );
    assert_eq!(
        rfc9106(Algorithm::Argon2id),
        hex("0d640df58d78766c08c037a34a8b53c9d01ef0452d75b65eb52520e96b01e659")
    );
}

#[test]
fn argon2_matches_the_reference_implementation() {
    let text = include_str!("data/argon2_vectors.txt");
    let mut count = 0;
    for line in text.lines().filter(|l| !l.starts_with('#')) {
        let f: Vec<&str> = line.split(' ').collect();
        let [kind, version, m, t, p, password, salt, tag] = f[..] else {
            panic!("bad line");
        };
        let params = KdfParams::Argon2 {
            variant: if kind == "d" {
                Argon2Variant::D
            } else {
                Argon2Variant::Id
            },
            version: if version == "16" {
                Argon2Version::V10
            } else {
                Argon2Version::V13
            },
            memory_bytes: m.parse::<u64>().unwrap() * 1024,
            iterations: t.parse().unwrap(),
            parallelism: p.parse().unwrap(),
            salt: hex(salt),
        };
        let key = CompositeKey::from_bytes(&hex(password).try_into().unwrap());
        let got = params.derive(&key, 1 << 30).unwrap();
        let want = TransformedKey::from_bytes(&hex(tag).try_into().unwrap());
        assert!(
            got.same(&want),
            "vector {count}: {kind} {version} {m} {t} {p}"
        );
        count += 1;
    }
    assert_eq!(count, 240);
}

#[test]
fn chacha20_rfc8439() {
    let key = hex("000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f");
    let nonce = hex("000000000000004a00000000");
    let mut data = b"Ladies and Gentlemen of the class of '99: If I could offer you only one tip for the future, sunscreen would be it.".to_vec();
    let mut cipher = ChaCha20::new_from_slices(&key, &nonce).unwrap();
    cipher.seek(64u32);
    cipher.apply_keystream(&mut data);
    assert_eq!(
        data,
        hex(
            "6e2e359a2568f98041ba0728dd0d6981e97e7aec1d4360c20a27afccfd9fae0b
             f91b65c5524733ab8f593dabcd62b3571639d624e65152ab8f530c359f0861d8
             07ca0dbf500d6a6156a38e088a22b65e52bc514d16ccf806818ce91ab7793736
             5af90bbf74a35be6b40b8eedf2785e42874d"
        )
    );
}

const AES_KEY: &str = "603deb1015ca71be2b73aef0857d77811f352c073b6108d72d9810a30914dff4";
const AES_PLAIN: &str = "6bc1bee22e409f96e93d7e117393172a ae2d8a571e03ac9c9eb76fac45af8e51
     30c81c46a35ce411e5fbc1191a0a52ef f69f2445df4f9b17ad2b417be66c3710";

#[test]
fn aes256_cbc_sp800_38a() {
    let iv = hex("000102030405060708090a0b0c0d0e0f");
    let want = hex(
        "f58c4c04d6e5f1ba779eabfb5f7bfbd6 9cfc4e967edb808d679f777bc6702c7d
         39f23369a9d9bacfa530e26304231461 b2eb05e2c39be9fcda6c19078c6a9d1b",
    );
    let plain = hex(AES_PLAIN);
    let encrypt = cbc::Encryptor::<Aes256>::new_from_slices(&hex(AES_KEY), &iv).unwrap();
    let mut buf = plain.clone();
    let out = encrypt
        .encrypt_padded::<NoPadding>(&mut buf, plain.len())
        .unwrap();
    assert_eq!(out, want);
    let decrypt = cbc::Decryptor::<Aes256>::new_from_slices(&hex(AES_KEY), &iv).unwrap();
    let mut buf = want.clone();
    assert_eq!(
        decrypt.decrypt_padded::<NoPadding>(&mut buf).unwrap(),
        plain
    );
}

#[test]
fn aes256_ecb_sp800_38a() {
    let cipher = Aes256::new_from_slice(&hex(AES_KEY)).unwrap();
    let want = hex(
        "f3eed1bdb5d2a03c064b5a7e3db181f8 591ccb10d410ed26dc5ba74a31362870
         b6ed21b99ca6f4f9f153e7b1beafed1d 23304b7a39f9f3ff067d8d8f9e24ecc7",
    );
    let mut got = hex(AES_PLAIN);
    for block in got.chunks_mut(16) {
        cipher.encrypt_block(block.try_into().unwrap());
    }
    assert_eq!(got, want);
}

#[test]
fn hmac_sha256_rfc4231() {
    let cases: [(Vec<u8>, Vec<u8>, &str); 6] = [
        (
            vec![0x0b; 20],
            b"Hi There".to_vec(),
            "b0344c61d8db38535ca8afceaf0bf12b881dc200c9833da726e9376c2e32cff7",
        ),
        (
            b"Jefe".to_vec(),
            b"what do ya want for nothing?".to_vec(),
            "5bdcc146bf60754e6a042426089575c75a003f089d2739839dec58b964ec3843",
        ),
        (
            vec![0xaa; 20],
            vec![0xdd; 50],
            "773ea91e36800e46854db8ebd09181a72959098b3ef8c122d9635514ced565fe",
        ),
        (
            (1..=25).collect(),
            vec![0xcd; 50],
            "82558a389a443c0ea4cc819899f2083a85f0faa3e578f8077a2e3ff46729665b",
        ),
        (
            vec![0xaa; 131],
            b"Test Using Larger Than Block-Size Key - Hash Key First".to_vec(),
            "60e431591ee0b67f0d8a26aacbf5b77f8e0bc6213728c5140546040f0ee37f54",
        ),
        (
            vec![0xaa; 131],
            b"This is a test using a larger than block-size key and a larger than block-size data. The key needs to be hashed before being used by the HMAC algorithm.".to_vec(),
            "9b09ffa71b942fcb27635fbcd5b0e944bfdc63644f0713938a7f51535c3a35e2",
        ),
    ];
    for (key, data, want) in cases {
        let mut mac = Hmac::<Sha256>::new_from_slice(&key).unwrap();
        mac.update(&data);
        assert_eq!(mac.finalize().into_bytes().as_slice(), hex(want));
    }
}
