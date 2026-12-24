//! FastVault core: the KDBX 4 format. No files, clocks or threads of its own.
#![forbid(unsafe_code)]

pub mod error;
pub mod kdbx;
pub mod kdf;
pub mod random;
pub mod seal;
pub mod variant;
pub mod xml;
