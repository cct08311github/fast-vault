//! Keys at rest: each in a page of its own that is kept out of the page file
//! and encrypted by Windows while nobody uses it (design 6.2).

use std::ptr::{NonNull, null};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};

use vault_core::guard::{Guard, Secret};
use windows_sys::Win32::Security::Cryptography::{
    CRYPTPROTECTMEMORY_BLOCK_SIZE, CRYPTPROTECTMEMORY_SAME_PROCESS, CryptProtectMemory,
    CryptUnprotectMemory,
};
use windows_sys::Win32::System::Memory::{
    MEM_COMMIT, MEM_RELEASE, MEM_RESERVE, PAGE_READWRITE, VirtualAlloc, VirtualFree, VirtualLock,
};
use zeroize::Zeroize;

/// Windows encrypts memory in steps of 16 bytes, which this is a multiple of.
const SIZE: usize = size_of::<Secret>();
const _: () = assert!(SIZE > 0 && SIZE.is_multiple_of(CRYPTPROTECTMEMORY_BLOCK_SIZE as usize));

/// Windows would not encrypt a key, or not keep it out of the page file.
static EXPOSED: AtomicBool = AtomicBool::new(false);

/// Whether a key has been less protected than it should be.
pub fn exposed() -> bool {
    EXPOSED.load(Ordering::Relaxed)
}

struct Page {
    secret: NonNull<Secret>,
    encrypted: bool,
}

// SAFETY: the page belongs to this value alone and to no thread in particular.
unsafe impl Send for Page {}

impl Page {
    fn new(secret: &Secret) -> Option<Self> {
        // SAFETY: asks for new, zeroed memory; checked below.
        let page = unsafe { VirtualAlloc(null(), SIZE, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE) };
        let mut page = Self {
            secret: NonNull::new(page.cast())?,
            encrypted: false,
        };
        // Out of the page file if Windows allows it; encrypted it is safe
        // there as well, except while in use.
        // SAFETY: the page just made.
        if unsafe { VirtualLock(page.secret.as_ptr().cast(), SIZE) } == 0 {
            EXPOSED.store(true, Ordering::Relaxed);
            fast_log::error("Keys", "Lock");
        }
        page.plain().copy_from_slice(secret);
        if !page.encrypt() {
            fast_log::error("Keys", "Exposed");
            // It stays readable, but it has to be the right one.
            page.plain().copy_from_slice(secret);
        }
        Some(page)
    }

    fn plain(&mut self) -> &mut Secret {
        // SAFETY: a page of ours, aligned, initialised and borrowed with it.
        unsafe { self.secret.as_mut() }
    }

    fn encrypt(&mut self) -> bool {
        // SAFETY: the page is at least this long.
        self.encrypted = unsafe {
            let page = self.secret.as_ptr().cast();
            CryptProtectMemory(page, SIZE as u32, CRYPTPROTECTMEMORY_SAME_PROCESS) != 0
        };
        if !self.encrypted {
            EXPOSED.store(true, Ordering::Relaxed);
        }
        self.encrypted
    }

    fn decrypt(&mut self) {
        // SAFETY: as above, and encrypted the same way.
        let done = !self.encrypted
            || unsafe {
                let page = self.secret.as_ptr().cast();
                CryptUnprotectMemory(page, SIZE as u32, CRYPTPROTECTMEMORY_SAME_PROCESS) != 0
            };
        if !done {
            // What is there now is no key. Saving with it would destroy the vault.
            crate::process::end_with(|| fast_log::error("Keys", "Decrypt"));
        }
        self.encrypted = false;
    }
}

impl Drop for Page {
    fn drop(&mut self) {
        self.plain().zeroize();
        // SAFETY: ours, and not used after this. Freeing unlocks it.
        unsafe { VirtualFree(self.secret.as_ptr().cast(), 0, MEM_RELEASE) };
    }
}

struct Guarded(Mutex<Page>);

/// Encrypts again even if the work in between panics.
struct InUse<'a>(MutexGuard<'a, Page>, bool);

impl Drop for InUse<'_> {
    fn drop(&mut self) {
        // Nobody says what is there after a failure, so the key is not used
        // again. If it never worked, it was not tried either.
        if self.1 && !self.0.encrypt() {
            // The page still holds the key as it is.
            self.0.plain().zeroize();
            crate::process::end_with(|| fast_log::error("Keys", "Encrypt"));
        }
    }
}

impl Guard for Guarded {
    fn with(&self, f: &mut dyn FnMut(&Secret)) {
        let page = self.0.lock().unwrap_or_else(PoisonError::into_inner);
        let encrypted = page.encrypted;
        let mut page = InUse(page, encrypted);
        page.0.decrypt();
        f(page.0.plain());
    }
}

/// For [`vault_core::guard::keep_keys_with`].
pub fn keep(secret: &Secret) -> Arc<dyn Guard> {
    match Page::new(secret) {
        Some(page) => Arc::new(Guarded(Mutex::new(page))),
        // Not even one page is left; nothing would work any more.
        None => crate::process::end_with(|| fast_log::error("Keys", "NoMemory")),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_key_is_encrypted_between_uses() {
        let secret: Secret = std::array::from_fn(|i| i as u8);
        let guarded = Guarded(Mutex::new(Page::new(&secret).unwrap()));
        for _ in 0..3 {
            let mut page = guarded.0.lock().unwrap();
            assert!(page.encrypted);
            assert_ne!(*page.plain(), secret);
            drop(page);
            let mut seen = [0; SIZE];
            guarded.with(&mut |s| seen = *s);
            assert_eq!(seen, secret);
        }
    }

    #[test]
    fn many_threads_see_the_same_key() {
        let guarded = keep(&[7; SIZE]);
        std::thread::scope(|s| {
            for _ in 0..8 {
                s.spawn(|| {
                    for _ in 0..1000 {
                        guarded.with(&mut |s| assert_eq!(*s, [7; SIZE]));
                    }
                });
            }
        });
    }
}
