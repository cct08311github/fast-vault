//! Where the keys of an unlocked vault rest between uses. This crate has no
//! way to protect memory, so the program says how, once, when it starts.

use std::sync::{Arc, OnceLock};

use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

pub type Secret = [u8; 32];

/// Keeps one secret, wipes it when dropped, and shows it only while in use.
pub trait Guard: Send + Sync {
    /// Must call `f` exactly once with the unchanged secret, or not return.
    fn with(&self, f: &mut dyn FnMut(&Secret));
}

/// Takes in a secret; the caller wipes what it passed.
pub type Keep = fn(&Secret) -> Arc<dyn Guard>;

static KEEP: OnceLock<Keep> = OnceLock::new();

/// False if it comes too late: a key is already kept in some other way.
pub fn keep_keys_with(keep: Keep) -> bool {
    KEEP.set(keep).is_ok()
}

/// The way without help from the system: an ordinary block, wiped at the end.
struct Plain(Box<Zeroizing<Secret>>);

impl Guard for Plain {
    fn with(&self, f: &mut dyn FnMut(&Secret)) {
        f(&self.0);
    }
}

fn plain(secret: &Secret) -> Arc<dyn Guard> {
    let mut own = Box::new(Zeroizing::new([0; 32]));
    own.copy_from_slice(secret);
    Arc::new(Plain(own))
}

/// Clones share the one kept copy.
#[derive(Clone)]
pub(crate) struct Key(Arc<dyn Guard>);

impl Key {
    /// Wipes `secret`.
    pub fn new(secret: &mut Secret) -> Self {
        let kept = (KEEP.get_or_init(|| plain))(secret);
        secret.zeroize();
        Self(kept)
    }

    /// Returns nothing, since what is moved out leaves a copy on the stack.
    pub fn with(&self, f: impl FnOnce(&Secret)) {
        let mut f = Some(f);
        self.0.with(&mut |secret| {
            if let Some(f) = f.take() {
                f(secret);
            }
        });
        if f.is_some() {
            // Going on without the key could write a file nobody can open.
            std::process::abort();
        }
    }
}

/// Compiles only for a cipher or hash that wipes its keys when dropped, which
/// each of those packages does only if asked to.
pub(crate) fn wiped<T: ZeroizeOnDrop>(state: T) -> T {
    state
}
