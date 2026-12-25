//! Making and using the printed recovery code (design 5).

use sha2::{Digest, Sha256};
use vault_core::error::Error as VaultError;
use vault_core::meta::Recovery;
use vault_core::vault::Vault;
use vault_core::{recovery_code, sidefile};
use vault_store::Hash;
use zeroize::Zeroizing;

use crate::desk::Copy;
use crate::{Desk, Error, Result, Session, World};

/// The last two groups with the hyphen between them.
const TYPED: usize = 9;

/// A code that is on screen or paper but not yet confirmed. Its file is
/// already on disk, so the paper works from here on.
pub struct NewCode {
    pub code: Zeroizing<String>,
    pub file_name: String,
    recovery: Recovery,
}

impl NewCode {
    /// The user typed the last two groups from the paper: the vault with the
    /// code recorded, to be saved.
    pub fn confirm(&self, session: &Session, typed: &str, now: i64) -> Result<Vault> {
        let plain = |s: &str| {
            let kept = s.chars().filter(|c| !matches!(c, '-' | ' '));
            Zeroizing::new(kept.collect::<String>().to_ascii_uppercase())
        };
        let end = self.code.len().saturating_sub(TYPED);
        let wanted = self.code.get(end..).unwrap_or_default();
        if plain(typed) != plain(wanted) {
            return Err(Error::RecoveryCode);
        }
        let mut vault = session.vault().clone();
        vault.set_recovery(&self.recovery, now)?;
        Ok(vault)
    }
}

impl Desk<'_> {
    /// Only while the main file is in place and in the present period;
    /// otherwise the code might not fit what is on disk. Save first if
    /// [`Error::NotInPlace`] comes back.
    pub fn new_code(
        &self,
        session: &Session,
        password: &str,
        world: &mut World,
    ) -> Result<NewCode> {
        if !self.in_place(session) {
            return Err(Error::NotInPlace);
        }
        let code = recovery_code::generate(world.rng)?;
        let vault = session.vault();
        let made =
            vault.recovery_file(password, &code, world.physical_memory, world.now, world.rng);
        let bytes = made.map_err(|e| match e {
            VaultError::WrongPassword => Error::WrongPassword,
            e => Error::Vault(e),
        })?;
        let key_id = vault.key_id()?;
        let path = self.files().write_recovery(&key_id, world.now, &bytes)?;
        let name = path.file_name().unwrap_or_default();
        Ok(NewCode {
            code,
            file_name: name.to_string_lossy().into_owned(),
            recovery: Recovery {
                key_id,
                sha256: Sha256::digest(&*bytes).into(),
                created: world.now,
            },
        })
    }

    /// Whether the confirmed code still has its file, which is fetched from
    /// the second location if need be.
    pub fn has_valid_code(&self, session: &Session, now: i64) -> bool {
        let Some(r) = session.vault().recovery() else {
            return false;
        };
        self.in_place(session) && self.files().has_recovery(&r.key_id, &r.sha256, now)
    }

    /// Removes the files of earlier codes for the same password, once the
    /// confirmed one is recorded in the main file. To be called again when
    /// the second location has been brought up to date.
    pub fn drop_earlier_codes(&self, session: &Session, now: i64) {
        if let Some(r) = session.vault().recovery()
            && self.has_valid_code(session, now)
        {
            self.files().keep_one_recovery(&r.key_id, &r.sha256);
        }
    }

    /// The master password behind a code, from the recovery files of the
    /// periods of `copies`. Never to be shown.
    pub fn password_by_code(
        &self,
        copies: &[Copy],
        typed: &str,
        world: &mut World,
    ) -> Result<Zeroizing<String>> {
        let code = recovery_code::parse(typed).map_err(|_| Error::RecoveryCode)?;
        let mut tried: Vec<Hash> = Vec::new();
        for copy in copies {
            let Some(key_id) = copy.key_id() else {
                continue;
            };
            for (_, bytes) in self.files().recoveries(&key_id) {
                let hash = vault_store::hash(&bytes);
                if tried.contains(&hash) {
                    continue;
                }
                tried.push(hash);
                if let Ok(password) = password_from(&bytes, &code, world) {
                    return Ok(password);
                }
            }
        }
        Err(Error::WrongPassword)
    }
}

/// The same for one recovery file, such as one the user picked.
pub fn password_from(bytes: &[u8], code: &str, world: &mut World) -> Result<Zeroizing<String>> {
    let code = recovery_code::parse(code).map_err(|_| Error::RecoveryCode)?;
    let password = sidefile::open_recovery(bytes, &code, world.physical_memory, world.rng)?;
    Ok(password)
}
