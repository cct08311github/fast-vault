//! Protected values stay encrypted in memory and are opened one at a time.
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};

use chacha20::ChaCha20;
use chacha20::cipher::{KeyIvInit, StreamCipher};
use zeroize::Zeroizing;

use crate::error::Result;
use crate::guard::{Key, wiped};
use crate::random::Random;

/// Clones share the key and the nonce counter, so a copied tree can be edited
/// without ever reusing a nonce.
#[derive(Clone)]
pub struct Sealer {
    id: u64,
    key: Key,
    next: Arc<AtomicU64>,
}

/// Only meaningful to the [`Sealer`] (or a clone of it) that made it, so values
/// moved between databases must be resealed.
#[derive(Clone)]
pub struct Sealed {
    sealer: u64,
    nonce: u64,
    data: Vec<u8>,
}

impl Sealed {
    /// The stream cipher keeps the length.
    pub(crate) fn len(&self) -> usize {
        self.data.len()
    }
}

static SEALERS: AtomicU64 = AtomicU64::new(0);

impl Sealer {
    pub fn new(rng: &mut dyn Random) -> Result<Self> {
        let mut key = Zeroizing::new([0u8; 32]);
        rng.fill(key.as_mut())?;
        Ok(Self {
            id: SEALERS.fetch_add(1, Ordering::Relaxed),
            key: Key::new(&mut key),
            next: Arc::default(),
        })
    }

    pub fn seal(&self, plain: &[u8]) -> Sealed {
        let nonce = self.next.fetch_add(1, Ordering::Relaxed);
        let mut data = plain.to_vec();
        self.apply(nonce, &mut data);
        Sealed {
            sealer: self.id,
            nonce,
            data,
        }
    }

    pub fn open(&self, sealed: &Sealed) -> Zeroizing<Vec<u8>> {
        // Noise would be saved in place of a password.
        assert_eq!(sealed.sealer, self.id, "a value of another database");
        let mut plain = Zeroizing::new(sealed.data.clone());
        self.apply(sealed.nonce, &mut plain);
        plain
    }

    fn apply(&self, nonce: u64, data: &mut [u8]) {
        let mut iv = [0u8; 12];
        iv[..8].copy_from_slice(&nonce.to_le_bytes());
        self.key.with(|key| {
            wiped(ChaCha20::new(key.into(), (&iv).into())).apply_keystream(data);
        });
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::random::SystemRandom;

    #[test]
    fn seals_and_opens() {
        let sealer = Sealer::new(&mut SystemRandom).unwrap();
        let a = sealer.seal(b"test-Password-01");
        let b = sealer.seal(b"test-Password-01");
        assert_ne!(a.data, b"test-Password-01");
        assert_ne!(a.data, b.data);
        assert_eq!(*sealer.open(&a), b"test-Password-01");
        assert_eq!(*sealer.open(&b), b"test-Password-01");
        assert!(sealer.open(&sealer.seal(b"")).is_empty());
    }

    #[test]
    #[should_panic(expected = "another database")]
    fn never_opens_what_another_one_sealed() {
        let [a, b] = [(); 2].map(|()| Sealer::new(&mut SystemRandom).unwrap());
        b.open(&a.seal(b"test-Password-01"));
    }

    #[test]
    fn clones_never_reuse_a_nonce() {
        let sealer = Sealer::new(&mut SystemRandom).unwrap();
        let copy = sealer.clone();
        let a = sealer.seal(b"one");
        let b = copy.seal(b"two");
        let c = sealer.seal(b"three");
        assert!(a.nonce != b.nonce && b.nonce != c.nonce && a.nonce != c.nonce);
        assert_eq!(*sealer.open(&b), b"two");
    }
}
