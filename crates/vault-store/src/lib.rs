//! Byte-level storage of the vault: saving, pending swap, backups, drafts and
//! the local state file. It only sees ciphertext and never needs a key.

#![forbid(unsafe_code)]

pub mod disk;
#[cfg(any(test, feature = "test-util"))]
pub mod fake;
