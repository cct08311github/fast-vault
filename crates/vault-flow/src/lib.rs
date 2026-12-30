//! What happens between the locked file and the unlocked vault: opening,
//! saving, changing the password, recovery codes and drafts (design 5 to 7).
//!
//! [`Desk`] works on files and never sees a key. [`Session`] holds the keys
//! and never touches a file. What passes between them is ciphertext and
//! plain facts, so a vault can be locked at once while a slow disk is still
//! being written to.
#![forbid(unsafe_code)]

pub mod desk;
pub mod drafts;
pub mod recovery;
pub mod session;
pub mod watch;

pub use desk::{Copy, Desk, Entered, Facts, Look, Opened, Place};
pub use drafts::{DraftBox, Replaces};
pub use session::{After, Cipher, Session, Standing};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Error {
    Vault(vault_core::error::Error),
    Files(vault_store::Error),
    /// One save at a time.
    SaveInProgress,
    /// Opened with a recovery code: nothing else before a new password.
    NewPasswordFirst,
    /// The password is not the one of any copy that was tried.
    WrongPassword,
    /// At least one copy could not be read and another rejected the key.
    MixedOpenFailure,
    WeakPassword(vault_core::master_password::WeakPassword),
    /// Save once and wait until that is in place, then try again.
    NotInPlace,
    /// Newer content is there but cannot be read just now. Try again, or have
    /// the user decide to go on without it.
    Unread,
    /// Do not open a session until a fresh look confirms the applied choice.
    ChoiceUnconfirmed {
        reason: vault_store::disk::DiskError,
        state_not_written: bool,
    },
    /// The typed recovery code is not what was printed.
    RecoveryCode,
}

pub type Result<T> = std::result::Result<T, Error>;

impl From<vault_core::error::Error> for Error {
    fn from(e: vault_core::error::Error) -> Self {
        Self::Vault(e)
    }
}

impl From<vault_store::Error> for Error {
    fn from(e: vault_store::Error) -> Self {
        Self::Files(e)
    }
}

/// What deriving a key and writing a file need from outside.
pub struct World<'r> {
    pub physical_memory: u64,
    /// Seconds since 1970.
    pub now: i64,
    pub rng: &'r mut dyn vault_core::random::Random,
}
