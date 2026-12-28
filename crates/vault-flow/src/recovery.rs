//! Making and using the printed recovery code (design 5).

use vault_core::error::Error as VaultError;
use vault_core::meta::Recovery;
use vault_core::random::Random;
use vault_core::vault::Vault;
use vault_core::{recovery_code, sidefile};
use vault_store::Hash;
use zeroize::Zeroizing;

use crate::desk::Copy;
use crate::session::Standing;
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
        if vault.key_id()? != self.recovery.key_id {
            return Err(Error::NotInPlace);
        }
        vault.set_recovery(&self.recovery, now)?;
        Ok(vault)
    }
}

/// A recovery file on its way to the disk, encrypted with the code.
pub struct CodeFile {
    bytes: Zeroizing<Vec<u8>>,
    recovery: Recovery,
}

/// One that is there.
pub struct Stored {
    file_name: String,
    recovery: Recovery,
}

impl Stored {
    pub fn with(self, code: Zeroizing<String>) -> NewCode {
        NewCode {
            code,
            file_name: self.file_name,
            recovery: self.recovery,
        }
    }
}

/// A code for [`Session::code_file`].
pub fn generate(rng: &mut dyn Random) -> Result<Zeroizing<String>> {
    Ok(recovery_code::generate(rng)?)
}

impl Session {
    pub fn code_file(&self, password: &str, code: &str, world: &mut World) -> Result<CodeFile> {
        let vault = self.vault();
        let made = vault.recovery_file(password, code, world.physical_memory, world.now, world.rng);
        let bytes = made.map_err(|e| match e {
            VaultError::WrongPassword => Error::WrongPassword,
            e => Error::Vault(e),
        })?;
        // Later than the present one even if the clock was put back, because
        // the files of earlier ones are removed.
        let present = vault.recovery().map_or(0, |r| r.created);
        let recovery = Recovery {
            key_id: vault.key_id()?,
            sha256: vault_store::hash(&bytes),
            created: world.now.max(present.saturating_add(1)),
        };
        Ok(CodeFile { bytes, recovery })
    }
}

impl Desk<'_> {
    /// Only while the main file is in place and in the present period;
    /// otherwise the code might not fit what is on disk. Save first if
    /// [`Error::NotInPlace`] comes back.
    pub fn store_code(&self, session: &Standing, file: CodeFile) -> Result<Stored> {
        if !self.in_place(session) {
            return Err(Error::NotInPlace);
        }
        let key_id = &file.recovery.key_id;
        let path = self
            .files()
            .write_recovery(key_id, file.recovery.created, &file.bytes)?;
        let name = path.file_name().unwrap_or_default();
        Ok(Stored {
            file_name: name.to_string_lossy().into_owned(),
            recovery: file.recovery,
        })
    }

    /// Whether the confirmed code still has its file, which is fetched from
    /// the second location if need be.
    pub fn has_valid_code(&self, session: &Standing, now: i64) -> bool {
        let Some(r) = &session.recovery else {
            return false;
        };
        self.in_place(session) && self.files().has_recovery(&r.key_id, &r.sha256, now)
    }

    /// Removes the files of earlier codes for the same password, once the
    /// confirmed one is recorded in the main file. To be called again when
    /// the second location has been brought up to date.
    pub fn drop_earlier_codes(&self, session: &Standing, now: i64) {
        if let Some(r) = &session.recovery
            && self.has_valid_code(session, now)
        {
            self.files()
                .keep_one_recovery(&r.key_id, &r.sha256, r.created);
        }
    }

    /// The recovery files of the periods of `copies`, each once.
    pub fn recovery_files(&self, copies: &[Copy]) -> Vec<Vec<u8>> {
        let mut seen: Vec<Hash> = Vec::new();
        let ids = copies.iter().filter_map(Copy::key_id);
        let mut all: Vec<_> = ids.flat_map(|id| self.files().recoveries(&id)).collect();
        all.retain(|(_, bytes)| {
            let hash = vault_store::hash(bytes);
            let new = !seen.contains(&hash);
            seen.push(hash);
            new
        });
        all.into_iter().map(|(_, bytes)| bytes).collect()
    }
}

/// The master password behind a code, from the first of these files it opens.
/// Never to be shown.
pub fn password_by_code<'f>(
    files: impl IntoIterator<Item = &'f Vec<u8>>,
    typed: &str,
    world: &mut World,
) -> Result<Zeroizing<String>> {
    recovery_code::parse(typed).map_err(|_| Error::RecoveryCode)?;
    let found = files
        .into_iter()
        .find_map(|f| password_from(f, typed, world).ok());
    found.ok_or(Error::WrongPassword)
}

/// The same for one recovery file, such as one the user picked.
pub fn password_from(bytes: &[u8], code: &str, world: &mut World) -> Result<Zeroizing<String>> {
    let code = recovery_code::parse(code).map_err(|_| Error::RecoveryCode)?;
    let password = sidefile::open_recovery(bytes, &code, world.physical_memory, world.rng)?;
    Ok(password)
}
