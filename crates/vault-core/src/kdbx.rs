//! The KDBX 4 container. Nothing is decrypted until the header and every block
//! have been authenticated.
use std::collections::BTreeSet;
use std::io::Read;

use aes::Aes256;
use aes::cipher::block_padding::Pkcs7;
use aes::cipher::{BlockModeDecrypt, BlockModeEncrypt, KeyIvInit, StreamCipher};
use chacha20::ChaCha20;
use flate2::bufread::GzDecoder;
use hmac::{Hmac, KeyInit, Mac};
use sha2::{Digest, Sha256, Sha512};
use subtle::ConstantTimeEq;
use zeroize::Zeroizing;

use crate::error::{Error, Result};
use crate::guard::wiped;
use crate::kdf::{KdfParams, Secret, TransformedKey, hash_into};
use crate::random::Random;
use crate::seal::{Sealed, Sealer};
use crate::variant::{Cursor, VariantDict, put_sized};
use crate::xml::{self, Element};

const MAX_FILE: usize = 64 << 20;
const MAX_HEADER: usize = 64 << 10;
const MAX_PLAIN: usize = 64 << 20;
const BLOCK: usize = 1 << 20;

const SIGNATURE: [u8; 8] = [0x03, 0xD9, 0xA2, 0x9A, 0x67, 0xFB, 0x4B, 0xB5];
const HEADER_END: &[u8] = b"\r\n\r\n";
const AES_UUID: [u8; 16] = 0x31C1F2E6BF714350BE5805216AFC5AFF_u128.to_be_bytes();
const CHACHA_UUID: [u8; 16] = 0xD6038A2B8B6F4CB5A524339A31DBB59A_u128.to_be_bytes();
const TWOFISH_UUID: [u8; 16] = 0xAD68F29F576F4BB9A36AD47AF965346C_u128.to_be_bytes();

const END: u8 = 0;
const CIPHER: u8 = 2;
const COMPRESSION: u8 = 3;
const SEED: u8 = 4;
const IV: u8 = 7;
const KDF: u8 = 11;
const PUBLIC: u8 = 12;

const STREAM_ID: u8 = 1;
const STREAM_KEY: u8 = 2;
const BINARY: u8 = 3;
const CHACHA_STREAM: u32 = 3;

#[derive(Clone, Copy, PartialEq, Eq)]
pub enum Cipher {
    Aes256,
    ChaCha20,
}

impl Cipher {
    fn iv_len(self) -> usize {
        match self {
            Cipher::Aes256 => 16,
            Cipher::ChaCha20 => 12,
        }
    }
}

#[derive(Clone)]
enum Stored {
    Plain(Zeroizing<Vec<u8>>),
    Sealed(Sealed),
}

/// An attachment. A protected one is sealed in memory like a password.
#[derive(Clone)]
pub struct Binary {
    /// The flag written to the file.
    pub protected: bool,
    data: Stored,
}

impl Binary {
    pub fn new(protected: bool, data: &[u8], sealer: &Sealer) -> Self {
        let data = if protected {
            Stored::Sealed(sealer.seal(data))
        } else {
            Stored::Plain(Zeroizing::new(data.to_vec()))
        };
        Self { protected, data }
    }

    /// Of the data, which does not have to be opened for it.
    pub(crate) fn len(&self) -> usize {
        match &self.data {
            Stored::Plain(data) => data.len(),
            Stored::Sealed(sealed) => sealed.len(),
        }
    }

    pub fn data(&self, sealer: &Sealer) -> Zeroizing<Vec<u8>> {
        match &self.data {
            Stored::Plain(data) => data.clone(),
            Stored::Sealed(sealed) => sealer.open(sealed),
        }
    }
}

/// An inner header field we do not know, kept where it was.
#[derive(Clone)]
pub struct InnerField {
    id: u8,
    /// How many of stream id, stream key and attachments came before it.
    after: usize,
    data: Zeroizing<Vec<u8>>,
}

impl InnerField {
    pub fn new(id: u8, after: usize, data: &[u8]) -> Self {
        Self {
            id,
            after,
            data: Zeroizing::new(data.to_vec()),
        }
    }
}

/// An opened database. Everything here is written back.
#[derive(Clone)]
pub struct Database {
    /// 0 or 1, of KDBX 4.
    pub minor_version: u16,
    pub cipher: Cipher,
    pub kdf: KdfParams,
    /// The KDF dictionary as read, for the keys `kdf` does not describe.
    kdf_dict: VariantDict,
    pub public_data: Option<VariantDict>,
    pub binaries: Vec<Binary>,
    pub inner_unknown: Vec<InnerField>,
    pub root: Element,
    /// Opens the protected values in `root` and `binaries`.
    pub sealer: Sealer,
}

impl Database {
    pub fn new(kdf: KdfParams, root: Element, sealer: Sealer) -> Self {
        Self {
            minor_version: 0,
            // KeePassXC cannot save some content lengths with ChaCha20.
            cipher: Cipher::Aes256,
            kdf,
            kdf_dict: VariantDict::default(),
            public_data: None,
            binaries: Vec::new(),
            inner_unknown: Vec::new(),
            root,
            sealer,
        }
    }

    fn effective_kdf_dict(&self) -> VariantDict {
        let mut dict = self.kdf_dict.clone();
        self.kdf.write_into(&mut dict);
        dict
    }

    /// Everything outside the contents: keys, encryption and the date the
    /// password was last changed.
    pub(crate) fn take_settings(&mut self, other: &Self) -> Result<()> {
        self.cipher = other.cipher;
        self.kdf = other.kdf.clone();
        self.kdf_dict = other.kdf_dict.clone();
        self.public_data = other.public_data.clone();
        const CHANGED: &str = "MasterKeyChanged";
        let changed = other.root.child("Meta").and_then(|m| m.child(CHANGED));
        self.meta_mut()?.remove_elements(|e| e.name == CHANGED);
        if let Some(mut changed) = changed.cloned() {
            crate::tree::reseal(&mut changed, &other.sealer, &self.sealer);
            self.meta_mut()?.push(changed);
        }
        Ok(())
    }

    /// Keeps unknown inner fields in place after attachments were removed.
    pub(crate) fn shift_inner_fields(&mut self, gone: &BTreeSet<usize>) {
        for field in &mut self.inner_unknown {
            field.after -= gone.iter().filter(|n| *n + 2 < field.after).count();
        }
    }

    fn known_inner_fields(&self) -> usize {
        self.binaries.len() + 2
    }

    /// Equal in everything a save stores, with protected values opened.
    pub fn same_content(&self, other: &Self) -> bool {
        self.minor_version == other.minor_version
            && self.cipher == other.cipher
            && self.kdf == other.kdf
            && self.effective_kdf_dict() == other.effective_kdf_dict()
            && self.public_data == other.public_data
            && self.binaries.len() == other.binaries.len()
            && self.binaries.iter().zip(&other.binaries).all(|(a, b)| {
                a.protected == b.protected
                    && bool::from(a.data(&self.sealer).ct_eq(&b.data(&other.sealer)))
            })
            && self.inner_unknown.len() == other.inner_unknown.len()
            && self
                .inner_unknown
                .iter()
                .zip(&other.inner_unknown)
                .all(|(a, b)| {
                    a.id == b.id
                        && a.after.min(self.known_inner_fields())
                            == b.after.min(other.known_inner_fields())
                        && a.data == b.data
                })
            && xml::same(&self.root, &self.sealer, &other.root, &other.sealer)
    }

    /// A complete new file, with a fresh seed, IV and inner key.
    pub fn write(&self, key: &TransformedKey, rng: &mut dyn Random) -> Result<Zeroizing<Vec<u8>>> {
        let mut seed = [0; 32];
        let mut iv = [0; 16];
        let mut inner_key = Zeroizing::new([0; 64]);
        rng.fill(&mut seed)?;
        rng.fill(&mut iv)?;
        rng.fill(inner_key.as_mut())?;
        let iv = &iv[..self.cipher.iv_len()];

        let header = self.header(&seed, iv)?;
        let mut payload = self.inner_header(inner_key.as_ref())?;
        let mut stream = inner_stream(inner_key.as_ref())?;
        let xml = xml::write(&self.root, &mut |sealed| {
            let mut value = self.sealer.open(sealed);
            stream.apply_keystream(&mut value);
            value
        })?;
        if payload.len() + xml.len() > MAX_PLAIN {
            return Err(Error::TooLarge);
        }
        payload.extend_from_slice(&xml);

        let keys = Keys::new(&seed, key);
        let data = encrypt(self.cipher, keys.cipher.as_slice(), iv, payload)?;
        let blocks = data.len().div_ceil(BLOCK) + 1;
        let size = header.len() + 64 + data.len() + blocks * 36;
        if size > MAX_FILE {
            return Err(Error::TooLarge);
        }
        let mut out = Zeroizing::new(Vec::with_capacity(size));
        out.extend_from_slice(&header);
        out.extend_from_slice(&Sha256::digest(&header));
        out.extend_from_slice(&keys.mac(u64::MAX, &[&header])?);
        for (i, block) in data.chunks(BLOCK).chain([&[][..]]).enumerate() {
            let index = i as u64;
            // At most BLOCK, so it fits.
            let len = (block.len() as u32).to_le_bytes();
            out.extend_from_slice(&keys.mac(index, &[&index.to_le_bytes(), &len, block])?);
            out.extend_from_slice(&len);
            out.extend_from_slice(block);
        }
        Ok(out)
    }

    fn header(&self, seed: &[u8], iv: &[u8]) -> Result<Vec<u8>> {
        if self.minor_version > 1 {
            return Err(Error::UnsupportedVersion {
                major: 4,
                minor: self.minor_version,
            });
        }
        let mut out = SIGNATURE.to_vec();
        out.extend(self.minor_version.to_le_bytes());
        out.extend(4u16.to_le_bytes());
        let uuid = match self.cipher {
            Cipher::Aes256 => AES_UUID,
            Cipher::ChaCha20 => CHACHA_UUID,
        };
        let kdf = self.effective_kdf_dict().serialize()?;
        let public = self.public_data.as_ref().map(VariantDict::serialize);
        let public = public.transpose()?;
        let mut field = |id: u8, value: &[u8]| {
            out.push(id);
            put_sized(&mut out, &[value])
        };
        field(CIPHER, &uuid)?;
        field(COMPRESSION, &0u32.to_le_bytes())?;
        field(SEED, seed)?;
        field(IV, iv)?;
        field(KDF, &kdf)?;
        if let Some(public) = &public {
            field(PUBLIC, public)?;
        }
        field(END, HEADER_END)?;
        if out.len() > MAX_HEADER {
            return Err(Error::TooLarge);
        }
        Ok(out)
    }

    fn inner_header(&self, inner_key: &[u8]) -> Result<Zeroizing<Vec<u8>>> {
        let mut out = Zeroizing::new(Vec::new());
        let field = |out: &mut Vec<u8>, id: u8, parts: &[&[u8]]| {
            out.push(id);
            put_sized(out, parts)?;
            if out.len() > MAX_PLAIN {
                return Err(Error::TooLarge);
            }
            Ok(())
        };
        let mut unknown = self.inner_unknown.iter().peekable();
        for known in 0..self.known_inner_fields() {
            while let Some(f) = unknown.next_if(|f| f.after <= known) {
                field(&mut out, f.id, &[&f.data])?;
            }
            match known {
                0 => field(&mut out, STREAM_ID, &[&CHACHA_STREAM.to_le_bytes()])?,
                1 => field(&mut out, STREAM_KEY, &[inner_key])?,
                _ => {
                    if let Some(binary) = self.binaries.get(known - 2) {
                        let flags = [u8::from(binary.protected)];
                        let data = binary.data(&self.sealer);
                        field(&mut out, BINARY, &[&flags, &data])?;
                    }
                }
            }
        }
        for f in unknown {
            field(&mut out, f.id, &[&f.data])?;
        }
        field(&mut out, END, &[])?;
        Ok(out)
    }
}

/// A file whose header has been read but not yet authenticated.
pub struct Locked {
    data: Vec<u8>,
    header_len: usize,
    minor_version: u16,
    cipher: Cipher,
    compressed: bool,
    seed: [u8; 32],
    iv: Vec<u8>,
    kdf: KdfParams,
    kdf_dict: VariantDict,
    public_data: Option<VariantDict>,
}

impl Locked {
    pub fn parse(data: &[u8]) -> Result<Self> {
        if data.len() > MAX_FILE {
            return Err(Error::TooLarge);
        }
        let mut c = Cursor { data };
        if c.array::<8>().map_err(|_| Error::NotKdbx)? != SIGNATURE {
            return Err(Error::NotKdbx);
        }
        let minor = u16::from_le_bytes(c.array()?);
        let major = u16::from_le_bytes(c.array()?);
        if major != 4 || minor > 1 {
            return Err(Error::UnsupportedVersion { major, minor });
        }
        let mut fields: Vec<(u8, &[u8])> = Vec::new();
        let header_len = loop {
            let id = c.u8()?;
            let value = c.sized()?;
            let end = data.len() - c.data.len();
            if end > MAX_HEADER {
                return Err(Error::TooLarge);
            }
            if fields.iter().any(|f| f.0 == id) {
                return Err(Error::Damaged("repeated header field"));
            }
            fields.push((id, value));
            if id == END {
                break end;
            }
        };
        let header = data.get(..header_len).unwrap_or_default();
        if c.array::<32>()? != <[u8; 32]>::from(Sha256::digest(header)) {
            return Err(Error::HeaderDamaged);
        }

        let known = [END, CIPHER, COMPRESSION, SEED, IV, KDF, PUBLIC];
        if fields.iter().any(|f| !known.contains(&f.0)) {
            return Err(Error::Unsupported("unknown header field"));
        }
        let find = |id| fields.iter().find(|f| f.0 == id).map(|f| f.1);
        let need = |id| find(id).ok_or(Error::Damaged("missing header field"));
        const LENGTH: Error = Error::Damaged("header field length");
        // Some writers leave the end marker empty.
        let end = need(END)?;
        if !end.is_empty() && end != HEADER_END {
            return Err(LENGTH);
        }
        let cipher = match <[u8; 16]>::try_from(need(CIPHER)?).map_err(|_| LENGTH)? {
            AES_UUID => Cipher::Aes256,
            CHACHA_UUID => Cipher::ChaCha20,
            TWOFISH_UUID => return Err(Error::Unsupported("Twofish")),
            _ => return Err(Error::Unsupported("unknown cipher")),
        };
        let compression = need(COMPRESSION)?.try_into().map_err(|_| LENGTH)?;
        let compressed = match u32::from_le_bytes(compression) {
            0 => false,
            1 => true,
            _ => return Err(Error::Unsupported("unknown compression")),
        };
        let seed = need(SEED)?.try_into().map_err(|_| LENGTH)?;
        let iv = need(IV)?;
        if iv.len() != cipher.iv_len() {
            return Err(LENGTH);
        }
        let kdf_dict = VariantDict::parse(need(KDF)?)?;
        Ok(Self {
            header_len,
            minor_version: minor,
            cipher,
            compressed,
            seed,
            iv: iv.to_vec(),
            kdf: KdfParams::from_dict(&kdf_dict)?,
            kdf_dict,
            public_data: find(PUBLIC).map(VariantDict::parse).transpose()?,
            data: data.to_vec(),
        })
    }

    /// Not yet authenticated: check its limits before deriving.
    pub fn kdf(&self) -> &KdfParams {
        &self.kdf
    }

    pub fn public_data(&self) -> Option<&VariantDict> {
        self.public_data.as_ref()
    }

    pub fn open(&self, key: &TransformedKey, rng: &mut dyn Random) -> Result<Database> {
        let (header, rest) = self
            .data
            .split_at_checked(self.header_len)
            .ok_or(Error::Damaged("unexpected end"))?;
        let keys = Keys::new(&self.seed, key);
        // The SHA-256 was checked by `parse`.
        let mut c = Cursor { data: rest };
        c.take(32)?;
        let header_mac: [u8; 32] = c.array()?;
        if !bool::from(keys.mac(u64::MAX, &[header])?.ct_eq(&header_mac)) {
            return Err(Error::WrongKeyOrDamaged);
        }

        let mut blocks = Vec::new();
        let mut total = 0;
        for index in 0u64.. {
            let mac: [u8; 32] = c.array()?;
            let len: [u8; 4] = c.array()?;
            let size = usize::try_from(i32::from_le_bytes(len))
                .map_err(|_| Error::Damaged("negative block size"))?;
            let block = c.take(size)?;
            let want = keys.mac(index, &[&index.to_le_bytes(), &len, block])?;
            if !bool::from(want.ct_eq(&mac)) {
                return Err(Error::Damaged("block authentication"));
            }
            if size == 0 {
                break;
            }
            total += size;
            blocks.push(block);
        }
        if !c.data.is_empty() {
            return Err(Error::Damaged("trailing data"));
        }

        let mut data = Zeroizing::new(Vec::with_capacity(total));
        blocks.iter().for_each(|b| data.extend_from_slice(b));
        decrypt(self.cipher, keys.cipher.as_slice(), &self.iv, &mut data)?;
        if self.compressed {
            data = gunzip(&data)?;
        }
        if data.len() > MAX_PLAIN {
            return Err(Error::TooLarge);
        }

        let sealer = Sealer::new(rng)?;
        let inner = InnerHeader::parse(&data, &sealer)?;
        let mut stream = inner_stream(inner.key)?;
        let root = xml::parse(inner.xml, &mut |mut value| {
            stream.apply_keystream(&mut value);
            Ok(sealer.seal(&value))
        })?;
        if root.name != "KeePassFile" {
            return Err(Error::BadXml);
        }
        Ok(Database {
            minor_version: self.minor_version,
            cipher: self.cipher,
            kdf: self.kdf.clone(),
            kdf_dict: self.kdf_dict.clone(),
            public_data: self.public_data.clone(),
            binaries: inner.binaries,
            inner_unknown: inner.unknown,
            root,
            sealer,
        })
    }
}

struct InnerHeader<'a> {
    key: &'a [u8],
    binaries: Vec<Binary>,
    unknown: Vec<InnerField>,
    xml: &'a [u8],
}

impl<'a> InnerHeader<'a> {
    fn parse(data: &'a [u8], sealer: &Sealer) -> Result<Self> {
        const REPEATED: Error = Error::Damaged("repeated inner header field");
        const MISSING: Error = Error::Damaged("missing inner header field");
        let mut c = Cursor { data };
        let (mut stream, mut key) = (None, None);
        let mut binaries = Vec::new();
        let mut unknown = Vec::new();
        loop {
            let id = c.u8()?;
            let value = c.sized()?;
            match id {
                END if value.is_empty() => break,
                END => return Err(Error::Damaged("inner header end")),
                STREAM_ID if stream.replace(value).is_some() => return Err(REPEATED),
                STREAM_KEY if key.replace(value).is_some() => return Err(REPEATED),
                STREAM_ID | STREAM_KEY => {}
                BINARY => match value.split_first() {
                    // Other flag bits could not be written back.
                    Some((&flags @ (0 | 1), content)) => {
                        binaries.push(Binary::new(flags == 1, content, sealer));
                    }
                    _ => return Err(Error::Damaged("attachment flags")),
                },
                _ => {
                    let after =
                        binaries.len() + usize::from(stream.is_some()) + usize::from(key.is_some());
                    unknown.push(InnerField::new(id, after, value));
                }
            }
        }
        let stream = stream.ok_or(MISSING)?.try_into();
        match u32::from_le_bytes(stream.map_err(|_| Error::Damaged("inner stream id"))?) {
            CHACHA_STREAM => {}
            0 => return Err(Error::Unsupported("no inner stream")),
            2 => return Err(Error::Unsupported("inner Salsa20")),
            _ => return Err(Error::Unsupported("unknown inner stream")),
        }
        let key = key.ok_or(MISSING)?;
        // We write 64; other programs differ (the keepass crate writes 32).
        if !(1..=1024).contains(&key.len()) {
            return Err(Error::Damaged("inner key length"));
        }
        Ok(Self {
            key,
            binaries,
            unknown,
            xml: c.data,
        })
    }
}

/// The per-save keys of KDBX 4. Filled in place, so there is one copy of each.
struct Keys {
    cipher: Secret,
    base: Box<Zeroizing<[u8; 64]>>,
}

impl Keys {
    fn new(seed: &[u8], key: &TransformedKey) -> Self {
        let mut keys = Self {
            cipher: Secret::default(),
            base: Box::new(Zeroizing::new([0; 64])),
        };
        key.with(|t| {
            hash_into::<Sha256>(&[seed, t], (&mut **keys.cipher).into());
            hash_into::<Sha512>(&[seed, t, &[1]], (&mut **keys.base).into());
        });
        keys
    }

    fn mac(&self, index: u64, parts: &[&[u8]]) -> Result<[u8; 32]> {
        let mut key = Zeroizing::new([0; 64]);
        let index = index.to_le_bytes();
        hash_into::<Sha512>(&[&index, self.base.as_slice()], (&mut *key).into());
        let mac = Hmac::<Sha256>::new_from_slice(key.as_slice());
        // Made of parts of the same Sha256 that `hash_into` asks to be wiped.
        let mut mac = mac.map_err(|_| Error::Damaged("key length"))?;
        parts.iter().for_each(|p| mac.update(p));
        Ok(mac.finalize().into_bytes().into())
    }
}

fn inner_stream(key: &[u8]) -> Result<ChaCha20> {
    let mut hash = Zeroizing::new([0; 64]);
    hash_into::<Sha512>(&[key], (&mut *hash).into());
    let (key, rest) = hash.split_at(32);
    let nonce = rest.get(..12).unwrap_or_default();
    let stream = ChaCha20::new_from_slices(key, nonce);
    stream.map(wiped).map_err(|_| Error::Damaged("key length"))
}

fn encrypt(
    cipher: Cipher,
    key: &[u8],
    iv: &[u8],
    mut data: Zeroizing<Vec<u8>>,
) -> Result<Zeroizing<Vec<u8>>> {
    const BAD: Error = Error::Damaged("key length");
    match cipher {
        Cipher::ChaCha20 => {
            let mut c = wiped(ChaCha20::new_from_slices(key, iv).map_err(|_| BAD)?);
            c.apply_keystream(&mut data);
            Ok(data)
        }
        Cipher::Aes256 => {
            let c = wiped(cbc::Encryptor::<Aes256>::new_from_slices(key, iv).map_err(|_| BAD)?);
            Ok(Zeroizing::new(c.encrypt_padded_vec::<Pkcs7>(&data)))
        }
    }
}

fn decrypt(cipher: Cipher, key: &[u8], iv: &[u8], data: &mut Vec<u8>) -> Result<()> {
    const BAD: Error = Error::Damaged("key length");
    match cipher {
        Cipher::ChaCha20 => {
            let mut c = wiped(ChaCha20::new_from_slices(key, iv).map_err(|_| BAD)?);
            c.apply_keystream(data);
        }
        Cipher::Aes256 => {
            let c = wiped(cbc::Decryptor::<Aes256>::new_from_slices(key, iv).map_err(|_| BAD)?);
            let len = c
                .decrypt_padded::<Pkcs7>(data)
                .map_err(|_| Error::Damaged("padding"))?
                .len();
            data.truncate(len);
        }
    }
    Ok(())
}

fn gunzip(data: &[u8]) -> Result<Zeroizing<Vec<u8>>> {
    let mut decoder = GzDecoder::new(data);
    let mut out = Zeroizing::new(Vec::new());
    (&mut decoder)
        .take(MAX_PLAIN as u64 + 1)
        .read_to_end(&mut out)
        .map_err(|_| Error::Damaged("compressed data"))?;
    if out.len() > MAX_PLAIN {
        return Err(Error::TooLarge);
    }
    if !decoder.into_inner().is_empty() {
        return Err(Error::Damaged("trailing data"));
    }
    Ok(out)
}
