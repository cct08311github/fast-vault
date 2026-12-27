//! Key derivation exactly as KDBX 4 defines it, with every limit checked
//! before memory is allocated.
use std::time::{Duration, Instant};

use aes::Aes256;
use aes::cipher::{Array, BlockCipherEncrypt, KeyInit};
use argon2::{Algorithm, Argon2, Block, Params, Version};
use sha2::digest::{FixedOutputReset, Output};
use sha2::{Digest, Sha256};
use subtle::ConstantTimeEq;
use zeroize::{ZeroizeOnDrop, Zeroizing};

use crate::error::{Error, Result};
use crate::guard::Key;
use crate::random::Random;
use crate::variant::{Value, VariantDict};

const MIB: u64 = 1 << 20;
const MAX_MEMORY: u64 = 1 << 30;
const MAX_ITERATIONS: u64 = 100;
const MAX_MEMORY_PASSES: u64 = 16 << 30;
const MAX_LANES: u32 = 64;
const MAX_AES_ROUNDS: u64 = 100_000_000;

const ARGON2D: [u8; 16] = 0xEF636DDF8C29444B91F7A9A403E30A0C_u128.to_be_bytes();
const ARGON2ID: [u8; 16] = 0x9E298B1956DB4773B23DFC3EC6F0A1E6_u128.to_be_bytes();
const AES_KDF: [u8; 16] = 0xC9D9F39A628A4460BF740D08C18A4FEA_u128.to_be_bytes();
// KeePassXC's identifier for the same function in KDBX 4 files.
const AES_KDF_KDBX4: [u8; 16] = 0x7C02BB8279A74AC0927D114A00648238_u128.to_be_bytes();

/// A 32-byte secret on the heap, so moving its owner leaves no copy behind.
pub(crate) type Secret = Box<Zeroizing<[u8; 32]>>;

/// Hashes straight into `out`; the hasher wipes its own state when dropped.
pub(crate) fn hash_into<D>(parts: &[&[u8]], out: &mut Output<D>)
where
    D: Digest + FixedOutputReset + ZeroizeOnDrop,
{
    let mut hasher = D::new();
    parts.iter().for_each(|p| Digest::update(&mut hasher, p));
    Digest::finalize_into_reset(&mut hasher, out);
}

/// How often to go over the memory for 0.8 seconds, if three times took this
/// long.
fn iterations_for(three: Duration) -> u64 {
    let wanted = Duration::from_millis(800).as_micros() * 3 / three.as_micros().max(1);
    u64::try_from(wanted).map_or(12, |t| t.clamp(3, 12))
}

/// SHA256(SHA256(password)). As good as the password itself.
pub struct CompositeKey(Secret);

impl CompositeKey {
    pub fn from_password(password: &str) -> Self {
        let mut inner = Zeroizing::new([0; 32]);
        hash_into::<Sha256>(&[password.as_bytes()], (&mut *inner).into());
        let mut key = Secret::default();
        hash_into::<Sha256>(&[inner.as_slice()], (&mut **key).into());
        Self(key)
    }

    pub fn from_bytes(bytes: &[u8; 32]) -> Self {
        let mut key = Secret::default();
        key.copy_from_slice(bytes);
        Self(key)
    }
}

/// The KDF output, the only key kept while unlocked.
#[derive(Clone)]
pub struct TransformedKey(Key);

impl TransformedKey {
    pub fn from_bytes(bytes: &[u8; 32]) -> Self {
        let mut key = Zeroizing::new(*bytes);
        Self(Key::new(&mut key))
    }

    pub(crate) fn with(&self, f: impl FnOnce(&[u8; 32])) {
        self.0.with(f);
    }

    /// Constant time.
    pub fn same(&self, other: &Self) -> bool {
        // One after the other: both may be the same guarded copy.
        let (mut copy, mut same) = (Secret::default(), false);
        other.with(|b| copy.copy_from_slice(b));
        self.with(|a| same = a.ct_eq(&**copy).into());
        same
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub enum Argon2Variant {
    D,
    Id,
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub enum Argon2Version {
    V10,
    V13,
}

#[derive(Clone, PartialEq, Eq)]
pub enum KdfParams {
    Argon2 {
        variant: Argon2Variant,
        version: Argon2Version,
        memory_bytes: u64,
        iterations: u64,
        parallelism: u32,
        salt: Vec<u8>,
    },
    AesKdf {
        rounds: u64,
        salt: [u8; 32],
    },
}

impl KdfParams {
    /// Parameters for a new file; `iterations` comes from calibration.
    pub fn new_argon2id(iterations: u64, rng: &mut dyn Random) -> Result<Self> {
        let mut salt = vec![0; 32];
        rng.fill(&mut salt)?;
        Ok(Self::Argon2 {
            variant: Argon2Variant::Id,
            version: Argon2Version::V13,
            memory_bytes: 256 * MIB,
            iterations: iterations.clamp(3, 12),
            parallelism: 4,
            salt,
        })
    }

    /// Parameters that take this computer about 0.8 seconds, found by trying.
    /// Never less work than `old`, the ones the vault has now.
    pub fn calibrated(
        old: Option<&Self>,
        physical_memory: u64,
        rng: &mut dyn Random,
    ) -> Result<Self> {
        let mut new = Self::new_argon2id(3, rng)?;
        let mut trial = Zeroizing::new([0; 32]);
        rng.fill(trial.as_mut())?;
        let start = Instant::now();
        new.derive(&CompositeKey::from_bytes(&trial), physical_memory)?;
        let mut wanted = iterations_for(start.elapsed());
        if let Self::Argon2 {
            memory_bytes,
            iterations,
            ..
        } = &mut new
        {
            let mut least = 0;
            if let Some(Self::Argon2 {
                memory_bytes: m,
                iterations: t,
                ..
            }) = old
            {
                let tried = *memory_bytes;
                *memory_bytes = tried.max(*m);
                // More memory takes longer to go over.
                wanted = (wanted * tried).div_ceil(*memory_bytes);
                least = m.saturating_mul(*t).div_ceil(*memory_bytes);
            }
            // Fewer than two count as weak.
            *iterations = wanted.max(least).max(2);
        }
        new.check(physical_memory)?;
        Ok(new)
    }

    /// The same work with a salt of its own.
    pub(crate) fn with_new_salt(&self, rng: &mut dyn Random) -> Result<Self> {
        let mut new = self.clone();
        match &mut new {
            Self::Argon2 { salt, .. } => {
                *salt = vec![0; 32];
                rng.fill(salt)?;
            }
            Self::AesKdf { salt, .. } => rng.fill(salt)?,
        }
        Ok(new)
    }

    pub fn check(&self, physical_memory: u64) -> Result<()> {
        let ok = match self {
            Self::Argon2 {
                memory_bytes: m,
                iterations: t,
                parallelism: p,
                salt,
                ..
            } => {
                (1..=MAX_LANES).contains(p)
                    && (1..=MAX_ITERATIONS).contains(t)
                    // Argon2 needs 8 KiB per lane.
                    && *m >= u64::from(*p) * 8 * 1024
                    && *m <= MAX_MEMORY.min(physical_memory / 2)
                    && m.checked_mul(*t).is_some_and(|n| n <= MAX_MEMORY_PASSES)
                    && salt.len() >= argon2::MIN_SALT_LEN
            }
            Self::AesKdf { rounds, .. } => (1..=MAX_AES_ROUNDS).contains(rounds),
        };
        if ok { Ok(()) } else { Err(Error::KdfLimits) }
    }

    /// Argon2 runs on the shared rayon pool, so never on more threads than cores.
    pub fn derive(&self, key: &CompositeKey, physical_memory: u64) -> Result<TransformedKey> {
        self.check(physical_memory)?;
        let mut out = Secret::default();
        match self {
            Self::Argon2 {
                variant,
                version,
                memory_bytes,
                iterations,
                parallelism,
                salt,
            } => {
                let number = |v: u64| u32::try_from(v).map_err(|_| Error::KdfLimits);
                let params = Params::new(
                    number(memory_bytes / 1024)?,
                    number(*iterations)?,
                    *parallelism,
                    Some(32),
                )
                .map_err(|_| Error::KdfLimits)?;
                // Our own work area: running out of memory is an error rather
                // than an abort, and it is wiped however this returns.
                let mut blocks = Zeroizing::new(Vec::new());
                blocks
                    .try_reserve_exact(params.block_count())
                    .map_err(|_| Error::KdfLimits)?;
                blocks.resize(params.block_count(), Block::default());
                let algorithm = match variant {
                    Argon2Variant::D => Algorithm::Argon2d,
                    Argon2Variant::Id => Algorithm::Argon2id,
                };
                let version = match version {
                    Argon2Version::V10 => Version::V0x10,
                    Argon2Version::V13 => Version::V0x13,
                };
                Argon2::new(algorithm, version, params)
                    .hash_password_into_with_memory(
                        key.0.as_slice(),
                        salt,
                        out.as_mut_slice(),
                        blocks.as_mut_slice(),
                    )
                    .map_err(|_| Error::KdfLimits)?;
            }
            Self::AesKdf { rounds, salt } => {
                let cipher = Aes256::new(salt.into());
                let mut work = Zeroizing::new(**key.0);
                // Two 16-byte blocks in place.
                let (halves, _) = Array::slice_as_chunks_mut(work.as_mut_slice());
                for _ in 0..*rounds {
                    cipher.encrypt_blocks(halves);
                }
                hash_into::<Sha256>(&[work.as_slice()], (&mut **out).into());
            }
        }
        Ok(TransformedKey(Key::new(&mut out)))
    }

    /// Argon2 with more memory or work than a new file gets, or as much on
    /// fewer threads.
    pub fn is_costly(&self) -> bool {
        const MOST: u64 = 256 * MIB;
        matches!(self, Self::Argon2 { memory_bytes: m, iterations: t, parallelism: p, .. }
            if *m > MOST
                || m.saturating_mul(*t) / u64::from(*p).clamp(1, 4) > MOST * 12 / 4)
    }

    /// Argon2 that takes no more memory, work and time than `other`.
    pub(crate) fn is_within(&self, other: &Self) -> bool {
        let cost = |k: &Self| match k {
            Self::Argon2 {
                memory_bytes: m,
                iterations: t,
                parallelism: p,
                ..
            } => Some((*m, m.saturating_mul(*t), *p)),
            Self::AesKdf { .. } => None,
        };
        matches!((cost(self), cost(other)), (Some(a), Some(b)) if a.0 <= b.0 && a.1 <= b.1 && a.2 >= b.2)
    }

    /// AES-KDF, or Argon2 below the floor the UI warns about.
    pub fn is_weak(&self) -> bool {
        match self {
            Self::Argon2 {
                memory_bytes,
                iterations,
                ..
            } => *memory_bytes < 64 * MIB || *iterations < 2,
            Self::AesKdf { .. } => true,
        }
    }

    pub(crate) fn from_dict(dict: &VariantDict) -> Result<Self> {
        const BAD: Error = Error::Damaged("key derivation parameters");
        let bytes = |name| match dict.get(name) {
            Some(Value::Bytes(v)) => Ok(v.as_slice()),
            _ => Err(BAD),
        };
        let long = |name| match dict.get(name) {
            Some(Value::U64(v)) => Ok(*v),
            _ => Err(BAD),
        };
        let short = |name| match dict.get(name) {
            Some(Value::U32(v)) => Ok(*v),
            _ => Err(BAD),
        };
        let id: [u8; 16] = bytes("$UUID")?.try_into().map_err(|_| BAD)?;
        let variant = match id {
            ARGON2D => Argon2Variant::D,
            ARGON2ID => Argon2Variant::Id,
            AES_KDF | AES_KDF_KDBX4 => {
                return Ok(Self::AesKdf {
                    rounds: long("R")?,
                    salt: bytes("S")?.try_into().map_err(|_| BAD)?,
                });
            }
            _ => return Err(Error::Unsupported("unknown key derivation function")),
        };
        // A secret key or associated data would change the result.
        if ["K", "A"].iter().any(|n| dict.get(n).is_some()) {
            return Err(Error::Unsupported("Argon2 secret key or associated data"));
        }
        let version = match short("V")? {
            0x10 => Argon2Version::V10,
            0x13 => Argon2Version::V13,
            _ => return Err(Error::Unsupported("Argon2 version")),
        };
        Ok(Self::Argon2 {
            variant,
            version,
            memory_bytes: long("M")?,
            iterations: long("I")?,
            parallelism: short("P")?,
            salt: bytes("S")?.to_vec(),
        })
    }

    pub(crate) fn to_dict(&self) -> VariantDict {
        let mut dict = VariantDict::default();
        self.write_into(&mut dict);
        dict
    }

    /// Updates the entries in place; keys we do not know stay as they are.
    pub(crate) fn write_into(&self, dict: &mut VariantDict) {
        // Keep KeePassXC's AES-KDF identifier if the file used it.
        let same = Self::from_dict(dict).is_ok_and(|old| old == *self);
        if same {
            return;
        }
        match self {
            Self::Argon2 {
                variant,
                version,
                memory_bytes,
                iterations,
                parallelism,
                salt,
            } => {
                let id = match variant {
                    Argon2Variant::D => ARGON2D,
                    Argon2Variant::Id => ARGON2ID,
                };
                let version = match version {
                    Argon2Version::V10 => 0x10,
                    Argon2Version::V13 => 0x13,
                };
                dict.remove("R");
                dict.set("$UUID", Value::Bytes(id.to_vec()));
                dict.set("V", Value::U32(version));
                dict.set("S", Value::Bytes(salt.clone()));
                dict.set("I", Value::U64(*iterations));
                dict.set("M", Value::U64(*memory_bytes));
                dict.set("P", Value::U32(*parallelism));
            }
            Self::AesKdf { rounds, salt } => {
                for name in ["V", "I", "M", "P"] {
                    dict.remove(name);
                }
                dict.set("$UUID", Value::Bytes(AES_KDF.to_vec()));
                dict.set("R", Value::U64(*rounds));
                dict.set("S", Value::Bytes(salt.to_vec()));
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::random::SystemRandom;
    use crate::variant::{Value, VariantDict};

    const RAM: u64 = 8 << 30;
    const MIB: u64 = 1 << 20;
    const GIB: u64 = 1 << 30;

    #[test]
    fn calibration_only_goes_up() {
        for (ms, want) in [(0, 12), (100, 12), (300, 8), (799, 3), (5000, 3)] {
            assert_eq!(iterations_for(Duration::from_millis(ms)), want, "{ms}");
        }
        let passes = |old: Option<&KdfParams>| match KdfParams::calibrated(
            old,
            4 << 30,
            &mut crate::random::SystemRandom,
        )
        .unwrap()
        {
            KdfParams::Argon2 {
                memory_bytes: m,
                iterations: t,
                variant: Argon2Variant::Id,
                ..
            } => (m, t),
            _ => panic!("not Argon2id"),
        };
        let (m, t) = passes(None);
        assert_eq!(m, 256 * MIB);
        assert!((3..=12).contains(&t));
        assert_eq!(passes(Some(&argon(64 * MIB, 100, 1))), (256 * MIB, 25));
        assert_eq!(passes(Some(&argon(512 * MIB, 20, 4))), (512 * MIB, 20));
        // Four times the memory, so a quarter of the 3 to 12 passes.
        let (m, t) = passes(Some(&argon(GIB, 1, 4)));
        assert!(m == GIB && (2..=3).contains(&t), "{t}");
        assert!(!argon(m, t, 4).is_weak());
        assert!(!argon(256 * MIB, 12, 4).is_costly());
        assert!(argon(256 * MIB, 12, 1).is_costly());
    }

    fn argon(memory_bytes: u64, iterations: u64, parallelism: u32) -> KdfParams {
        KdfParams::Argon2 {
            variant: Argon2Variant::Id,
            version: Argon2Version::V13,
            memory_bytes,
            iterations,
            parallelism,
            salt: vec![7; 32],
        }
    }

    fn aes(rounds: u64) -> KdfParams {
        KdfParams::AesKdf {
            rounds,
            salt: [9; 32],
        }
    }

    #[test]
    fn every_limit_just_under_and_over() {
        let ok = [
            argon(GIB, 16, 4),
            argon(GIB / 4, 64, 4),
            argon(MIB, 100, 1),
            argon(MIB, 1, 64),
            argon(8 * 1024, 1, 1),
            argon(8 * 64 * 1024, 1, 64),
            aes(1),
            aes(100_000_000),
        ];
        for p in ok {
            assert_eq!(p.check(RAM), Ok(()));
        }
        let bad = [
            argon(GIB + 1, 1, 4),
            argon(GIB, 17, 4),
            argon(MIB, 101, 1),
            argon(MIB, 0, 1),
            argon(MIB, 1, 65),
            argon(MIB, 1, 0),
            argon(8 * 1024 - 1, 1, 1),
            argon(8 * 64 * 1024 - 1, 1, 64),
            argon(u64::MAX, u64::MAX, u32::MAX),
            aes(0),
            aes(100_000_001),
        ];
        for (i, p) in bad.iter().enumerate() {
            assert_eq!(p.check(RAM), Err(Error::KdfLimits), "case {i}");
        }
        assert_eq!(argon(256 * MIB, 3, 4).check(512 * MIB), Ok(()));
        assert_eq!(
            argon(256 * MIB + 1, 3, 4).check(512 * MIB),
            Err(Error::KdfLimits)
        );
        let mut short = argon(MIB, 1, 1);
        if let KdfParams::Argon2 { salt, .. } = &mut short {
            salt.truncate(7);
        }
        assert_eq!(short.check(RAM), Err(Error::KdfLimits));
    }

    #[test]
    fn derive_checks_before_working() {
        let key = CompositeKey::from_password("test-Password-01");
        assert_eq!(
            argon(GIB * 4, 1, 1).derive(&key, RAM).err(),
            Some(Error::KdfLimits)
        );
        assert_eq!(
            aes(u64::MAX).derive(&key, RAM).err(),
            Some(Error::KdfLimits)
        );
    }

    #[test]
    fn composite_key_is_double_sha256() {
        let want = Sha256::digest(Sha256::digest("密碼".as_bytes()));
        assert_eq!(
            CompositeKey::from_password("密碼").0.as_slice(),
            want.as_slice()
        );
    }

    #[test]
    fn aes_kdf_is_repeated_ecb_then_sha256() {
        let key = CompositeKey::from_bytes(&[1; 32]);
        let cipher = Aes256::new((&[9; 32]).into());
        let mut want = [1u8; 32];
        for _ in 0..3 {
            for half in want.chunks_mut(16) {
                cipher.encrypt_block(half.try_into().unwrap());
            }
        }
        let got = aes(3).derive(&key, RAM).unwrap();
        assert!(got.same(&TransformedKey::from_bytes(&Sha256::digest(want).into())));
        assert!(!got.same(&TransformedKey::from_bytes(&[0; 32])));
    }

    #[test]
    fn weak_settings_are_flagged() {
        assert!(!argon(64 * MIB, 2, 4).is_weak());
        assert!(argon(64 * MIB - 1, 2, 4).is_weak());
        assert!(argon(64 * MIB, 1, 4).is_weak());
        assert!(aes(100_000_000).is_weak());
    }

    #[test]
    fn new_parameters() {
        for (asked, got) in [(0, 3), (3, 3), (7, 7), (12, 12), (99, 12)] {
            let p = KdfParams::new_argon2id(asked, &mut SystemRandom).unwrap();
            let KdfParams::Argon2 {
                variant,
                version,
                memory_bytes,
                iterations,
                parallelism,
                salt,
            } = &p
            else {
                panic!()
            };
            assert!(*variant == Argon2Variant::Id && *version == Argon2Version::V13);
            assert_eq!(
                (*memory_bytes, *iterations, *parallelism),
                (256 * MIB, got, 4)
            );
            assert_eq!(salt.len(), 32);
            assert_ne!(salt, &vec![0; 32]);
        }
    }

    #[test]
    fn dictionary_round_trip_keeps_unknown_keys() {
        for params in [argon(MIB, 2, 3), aes(5)] {
            let mut dict = VariantDict::default();
            dict.set("Extra", Value::String("kept".into()));
            params.write_into(&mut dict);
            assert!(KdfParams::from_dict(&dict).unwrap() == params);
            assert!(dict.get("Extra").is_some());
            let before = dict.serialize().unwrap();
            params.write_into(&mut dict);
            assert_eq!(dict.serialize().unwrap(), before);
        }
        let mut dict = VariantDict::default();
        argon(MIB, 2, 3).write_into(&mut dict);
        aes(5).write_into(&mut dict);
        assert!(dict.get("M").is_none() && dict.get("I").is_none());
        assert!(KdfParams::from_dict(&dict).unwrap() == aes(5));
    }

    #[test]
    fn refuses_settings_it_cannot_honour() {
        let mut good = VariantDict::default();
        argon(MIB, 2, 3).write_into(&mut good);
        let with = |name: &str, value: Value| {
            let mut d = good.clone();
            d.set(name, value);
            KdfParams::from_dict(&d).err()
        };
        assert!(matches!(
            with("$UUID", Value::Bytes(vec![0; 16])),
            Some(Error::Unsupported(_))
        ));
        assert!(matches!(
            with("$UUID", Value::Bytes(vec![0; 3])),
            Some(Error::Damaged(_))
        ));
        assert!(matches!(
            with("K", Value::Bytes(vec![1])),
            Some(Error::Unsupported(_))
        ));
        assert!(matches!(
            with("A", Value::Bytes(vec![1])),
            Some(Error::Unsupported(_))
        ));
        assert!(matches!(
            with("V", Value::U32(0x14)),
            Some(Error::Unsupported(_))
        ));
        assert!(matches!(with("M", Value::U32(1)), Some(Error::Damaged(_))));
        for name in ["$UUID", "V", "S", "I", "M", "P"] {
            let mut d = good.clone();
            d.remove(name);
            assert!(KdfParams::from_dict(&d).is_err(), "{name}");
        }
    }
}
