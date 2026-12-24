//! A second, deliberately separate, implementation of the KDBX 4 container, so
//! tests can build files we would never write and look inside the ones we do.
#![allow(dead_code)]

use std::io::Read;

use aes::Aes256;
use aes::cipher::block_padding::Pkcs7;
use aes::cipher::{BlockModeDecrypt, BlockModeEncrypt, KeyIvInit, StreamCipher};
use base64ct::{Base64, Encoding};
use chacha20::ChaCha20;
use hmac::{Hmac, KeyInit, Mac};
use sha2::{Digest, Sha256, Sha512};
use vault_core::kdf::TransformedKey;

pub const T: [u8; 32] = [0x42; 32];
pub const RAM: u64 = 8 << 30;
pub const INNER_KEY: [u8; 64] = [0x17; 64];

pub const AES_UUID: u128 = 0x31C1F2E6BF714350BE5805216AFC5AFF;
pub const CHACHA_UUID: u128 = 0xD6038A2B8B6F4CB5A524339A31DBB59A;

pub fn key() -> TransformedKey {
    TransformedKey::from_bytes(&T)
}

pub type Fields = Vec<(u8, Vec<u8>)>;

pub fn dict(items: &[(u8, &str, &[u8])]) -> Vec<u8> {
    let mut out = vec![0, 1];
    for (kind, name, value) in items {
        out.push(*kind);
        out.extend((name.len() as u32).to_le_bytes());
        out.extend(name.as_bytes());
        out.extend((value.len() as u32).to_le_bytes());
        out.extend(*value);
    }
    out.push(0);
    out
}

pub fn argon_dict(memory: u64, iterations: u64) -> Vec<u8> {
    let id = 0x9E298B1956DB4773B23DFC3EC6F0A1E6_u128.to_be_bytes();
    dict(&[
        (0x42, "$UUID", &id),
        (0x04, "V", &0x13u32.to_le_bytes()),
        (0x42, "S", &[5; 32]),
        (0x05, "I", &iterations.to_le_bytes()),
        (0x05, "M", &memory.to_le_bytes()),
        (0x04, "P", &1u32.to_le_bytes()),
    ])
}

pub struct Build {
    pub version: u32,
    pub header: Fields,
    pub inner: Fields,
    pub xml: Vec<u8>,
    pub block: usize,
    pub gzip: bool,
    /// Appended to the payload after compression.
    pub junk: Vec<u8>,
}

impl Default for Build {
    fn default() -> Self {
        Build {
            version: 0x0004_0000,
            header: vec![
                (2, CHACHA_UUID.to_be_bytes().to_vec()),
                (3, 0u32.to_le_bytes().to_vec()),
                (4, vec![1; 32]),
                (7, vec![2; 12]),
                (11, argon_dict(1 << 20, 1)),
            ],
            inner: vec![(1, 3u32.to_le_bytes().to_vec()), (2, INNER_KEY.to_vec())],
            xml: b"<KeePassFile><Meta/><Root/></KeePassFile>".to_vec(),
            block: 1 << 20,
            gzip: false,
            junk: Vec::new(),
        }
    }
}

pub fn set(fields: &mut Fields, id: u8, value: impl Into<Vec<u8>>) {
    fields.iter_mut().find(|f| f.0 == id).unwrap().1 = value.into();
}

fn tlv(out: &mut Vec<u8>, id: u8, value: &[u8]) {
    out.push(id);
    out.extend((value.len() as u32).to_le_bytes());
    out.extend(value);
}

fn keys(seed: &[u8]) -> ([u8; 32], Vec<u8>) {
    let k = Sha256::new().chain_update(seed).chain_update(T).finalize();
    let base = Sha512::new()
        .chain_update(seed)
        .chain_update(T)
        .chain_update([1])
        .finalize();
    (k.into(), base.to_vec())
}

pub fn mac(base: &[u8], index: u64, parts: &[&[u8]]) -> Vec<u8> {
    let key = Sha512::new()
        .chain_update(index.to_le_bytes())
        .chain_update(base)
        .finalize();
    let mut mac = Hmac::<Sha256>::new_from_slice(&key).unwrap();
    for part in parts {
        mac.update(part);
    }
    mac.finalize().into_bytes().to_vec()
}

pub fn gzip(data: &[u8]) -> Vec<u8> {
    let mut out = Vec::new();
    flate2::read::GzEncoder::new(data, flate2::Compression::fast())
        .read_to_end(&mut out)
        .unwrap();
    out
}

fn inner_cipher(key: &[u8]) -> ChaCha20 {
    let h = Sha512::digest(key);
    ChaCha20::new_from_slices(&h[..32], &h[32..44]).unwrap()
}

/// Encrypts protected values with one running stream, as the XML order demands.
pub fn protect(values: &[&[u8]]) -> Vec<String> {
    let mut stream = inner_cipher(&INNER_KEY);
    values
        .iter()
        .map(|v| {
            let mut v = v.to_vec();
            stream.apply_keystream(&mut v);
            Base64::encode_string(&v)
        })
        .collect()
}

pub fn unprotect(inner_key: &[u8], values: &[&str]) -> Vec<Vec<u8>> {
    let mut stream = inner_cipher(inner_key);
    values
        .iter()
        .map(|v| {
            let mut v = Base64::decode_vec(v).unwrap();
            stream.apply_keystream(&mut v);
            v
        })
        .collect()
}

impl Build {
    pub fn payload(&self) -> Vec<u8> {
        let mut out = Vec::new();
        for (id, value) in &self.inner {
            tlv(&mut out, *id, value);
        }
        tlv(&mut out, 0, &[]);
        out.extend(&self.xml);
        out
    }

    pub fn file(&self) -> Vec<u8> {
        self.file_with(self.payload())
    }

    pub fn file_with(&self, mut payload: Vec<u8>) -> Vec<u8> {
        let (k, _) = keys(self.field(4));
        if self.gzip {
            payload = gzip(&payload);
        }
        payload.extend(&self.junk);
        let iv = self.field(7);
        if self.field(2) == AES_UUID.to_be_bytes() && iv.len() == 16 {
            payload = cbc::Encryptor::<Aes256>::new_from_slices(&k, iv)
                .unwrap()
                .encrypt_padded_vec::<Pkcs7>(&payload);
        } else if iv.len() == 12 {
            ChaCha20::new_from_slices(&k, iv)
                .unwrap()
                .apply_keystream(&mut payload);
        }
        self.assemble(&payload)
    }

    fn field(&self, id: u8) -> &[u8] {
        let found = self.header.iter().find(|f| f.0 == id);
        found.map_or(&[], |f| &f.1[..])
    }

    /// Header and authentication around an already encrypted payload.
    pub fn assemble(&self, data: &[u8]) -> Vec<u8> {
        let mut out = 0x9AA2D903u32.to_le_bytes().to_vec();
        out.extend(0xB54BFB67u32.to_le_bytes());
        out.extend(self.version.to_le_bytes());
        for (id, value) in &self.header {
            tlv(&mut out, *id, value);
        }
        tlv(&mut out, 0, b"\r\n\r\n");
        let (_, base) = keys(self.field(4));
        let hash = Sha256::digest(&out);
        let header_mac = mac(&base, u64::MAX, &[&out]);
        out.extend(hash);
        out.extend(header_mac);
        let blocks = data.chunks(self.block).chain([&[][..]]);
        for (i, data) in blocks.enumerate() {
            let size = (data.len() as u32).to_le_bytes();
            out.extend(mac(
                &base,
                i as u64,
                &[&(i as u64).to_le_bytes(), &size, data],
            ));
            out.extend(size);
            out.extend(data);
        }
        out
    }
}

/// Offset of the end of the header (where the SHA-256 starts).
pub fn header_len(file: &[u8]) -> usize {
    let mut at = 12;
    loop {
        let id = file[at];
        let len = u32::from_le_bytes(file[at + 1..at + 5].try_into().unwrap()) as usize;
        at += 5 + len;
        if id == 0 {
            return at;
        }
    }
}

/// The file prefix (header, hash, MAC) and each block with its MAC and size.
pub fn blocks(file: &[u8]) -> (&[u8], Vec<&[u8]>) {
    let (prefix, mut rest) = file.split_at(header_len(file) + 64);
    let mut out = Vec::new();
    while !rest.is_empty() {
        let len = u32::from_le_bytes(rest[32..36].try_into().unwrap()) as usize;
        let (block, tail) = rest.split_at(36 + len);
        out.push(block);
        rest = tail;
    }
    (prefix, out)
}

pub struct Unpacked {
    pub header: Fields,
    pub inner: Fields,
    pub xml: String,
}

fn fields(data: &[u8]) -> (Fields, &[u8]) {
    let mut at = 0;
    let mut out = Vec::new();
    loop {
        let id = data[at];
        let len = u32::from_le_bytes(data[at + 1..at + 5].try_into().unwrap()) as usize;
        let value = data[at + 5..at + 5 + len].to_vec();
        at += 5 + len;
        if id == 0 {
            return (out, &data[at..]);
        }
        out.push((id, value));
    }
}

/// Decrypts an uncompressed file made with [`T`].
pub fn unpack(file: &[u8]) -> Unpacked {
    let (header, _) = fields(&file[12..]);
    let find = |id| &header.iter().find(|f| f.0 == id).unwrap().1[..];
    let (k, _) = keys(find(4));
    let mut data: Vec<u8> = blocks(file)
        .1
        .iter()
        .flat_map(|b| b[36..].to_vec())
        .collect();
    if find(2) == AES_UUID.to_be_bytes() {
        data = cbc::Decryptor::<Aes256>::new_from_slices(&k, find(7))
            .unwrap()
            .decrypt_padded_vec::<Pkcs7>(&data)
            .unwrap();
    } else {
        ChaCha20::new_from_slices(&k, find(7))
            .unwrap()
            .apply_keystream(&mut data);
    }
    let (inner, xml) = fields(&data);
    Unpacked {
        inner,
        xml: String::from_utf8(xml.to_vec()).unwrap(),
        header,
    }
}

/// Recomputes the header SHA-256, as someone without the key could.
pub fn rehash(file: &mut [u8], header_len: usize) {
    let hash = Sha256::digest(&file[..header_len]);
    file[header_len..header_len + 32].copy_from_slice(&hash);
}

pub struct Xorshift(pub u64);

impl Xorshift {
    pub fn next(&mut self) -> u64 {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        self.0
    }

    pub fn below(&mut self, n: usize) -> usize {
        (self.next() % n.max(1) as u64) as usize
    }
}
