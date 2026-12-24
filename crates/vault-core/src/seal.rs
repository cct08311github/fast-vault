//! Protected values stay encrypted in memory and are opened one at a time.
//! Keeping the work key out of the page file and behind page protection is
//! vault-win's job, not this module's.
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};

use chacha20::ChaCha20;
use chacha20::cipher::{KeyIvInit, StreamCipher};
use zeroize::Zeroizing;

use crate::error::Result;
use crate::random::Random;

/// Clones share the key and the nonce counter, so a copied tree can be edited
/// without ever reusing a nonce.
#[derive(Clone)]
pub struct Sealer {
    key: Arc<Zeroizing<[u8; 32]>>,
    next: Arc<AtomicU64>,
}

/// Only meaningful to the [`Sealer`] (or a clone of it) that made it. Any other
/// one opens it to noise, so values moved between databases must be resealed.
#[derive(Clone)]
pub struct Sealed {
    nonce: u64,
    data: Vec<u8>,
}

impl Sealer {
    pub fn new(rng: &mut dyn Random) -> Result<Self> {
        // Filled where it will live, so no copy stays on the stack.
        let mut key = Arc::new(Zeroizing::new([0u8; 32]));
        rng.fill(Arc::make_mut(&mut key).as_mut())?;
        Ok(Self {
            key,
            next: Arc::default(),
        })
    }

    pub fn seal(&self, plain: &[u8]) -> Sealed {
        let nonce = self.next.fetch_add(1, Ordering::Relaxed);
        let mut data = plain.to_vec();
        self.apply(nonce, &mut data);
        Sealed { nonce, data }
    }

    pub fn open(&self, sealed: &Sealed) -> Zeroizing<Vec<u8>> {
        let mut plain = Zeroizing::new(sealed.data.clone());
        self.apply(sealed.nonce, &mut plain);
        plain
    }

    fn apply(&self, nonce: u64, data: &mut [u8]) {
        let mut iv = [0u8; 12];
        iv[..8].copy_from_slice(&nonce.to_le_bytes());
        ChaCha20::new((&**self.key).into(), (&iv).into()).apply_keystream(data);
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
