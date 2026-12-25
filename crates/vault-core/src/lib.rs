//! FastVault core: the KDBX 4 format. No files, and no clock except to
//! measure how fast this computer derives a key.
#![forbid(unsafe_code)]

pub mod clock;
pub mod error;
pub mod grant;
pub mod guard;
pub mod import;
pub mod kdbx;
pub mod kdf;
pub mod master_password;
pub mod meta;
pub mod placeholder;
pub mod random;
pub mod recovery_code;
pub mod seal;
pub mod sidefile;
pub mod tree;
pub mod variant;
pub mod vault;
pub mod xml;
