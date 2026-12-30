//! The unlocked vault. Dropping it is locking it.

use vault_core::error::Error as VaultError;
use vault_core::kdf::{CompositeKey, KdfParams};
use vault_core::master_password;
use vault_core::meta::{Id, Recovery};
use vault_core::sidefile::{Draft, OpenDraft};
use vault_core::vault::Vault;
use vault_store::files::{Outcome, Report};
use vault_store::state::Version;
use vault_store::{Hash, KeyId};
use zeroize::Zeroizing;

use crate::{Error, Result, World};

pub struct Session {
    vault: Vault,
    /// The content on disk this one continues; `None` until the first save.
    pub(crate) base: Option<Version>,
    main_key_id: KeyId,
    /// Save without waiting for the user: a grant was cleaned away or the
    /// main file is still to be made.
    save_now: bool,
    /// Opened with a recovery code.
    by_code: bool,
    saving: Option<Hash>,
    view_only: bool,
    /// The header of the newest file names the present period.
    pub(crate) period_on_disk: bool,
    pub(crate) drafts: Vec<(String, OpenDraft)>,
}

/// A save on its way to the disk. Holds no key.
pub struct Cipher {
    pub(crate) bytes: Zeroizing<Vec<u8>>,
    pub(crate) revision: u64,
    pub(crate) key_id: KeyId,
    pub(crate) vault_id: Id,
    pub(crate) grants: Hash,
    pub(crate) base: Option<Version>,
    pub(crate) main_key_id: KeyId,
}

/// What the desk has to know about a session. Holds no key, so it may wait
/// for a slow disk.
#[derive(Clone)]
pub struct Standing {
    pub(crate) base: Option<Version>,
    pub(crate) period_on_disk: bool,
    pub(crate) recovery: Option<Recovery>,
}

/// Leave to remove what earlier passwords open. Only the present password
/// gets it.
pub struct Forget {
    pub(crate) standing: Standing,
    pub(crate) past: Vec<KeyId>,
    pub(crate) keep: KeyId,
}

/// The vault as it will be once its [`Cipher`] is on disk.
pub struct Next {
    vault: Vault,
    version: Version,
}

pub enum After {
    /// The vault now has the new content. After a change of password or key
    /// parameters, the drafts to write again: with each new file, the name
    /// of the one it replaces.
    Done(Vec<(String, Zeroizing<Vec<u8>>)>),
    /// Nothing was saved; the vault is as before.
    NotSaved(vault_store::Error),
    /// The file was changed by another program. Lock, which keeps an edit as
    /// a draft, look again and ask for the password.
    Reload,
}

impl Session {
    pub(crate) fn new(
        vault: Vault,
        base: Option<Version>,
        main_key_id: KeyId,
        save_now: bool,
        by_code: bool,
    ) -> Self {
        Self {
            by_code,
            vault,
            base,
            main_key_id,
            save_now,
            saving: None,
            view_only: false,
            period_on_disk: false,
            drafts: Vec::new(),
        }
    }

    /// A new vault. It exists on disk only after the first save.
    pub fn create(password: &str, kdf: KdfParams, world: &mut World) -> Result<Self> {
        master_password::check_new(password).map_err(Error::WeakPassword)?;
        let password = CompositeKey::from_password(password);
        let memory = world.physical_memory;
        let vault = Vault::create(&password, kdf, memory, world.now, world.rng)?;
        let key_id = vault.key_id()?;
        Ok(Self::new(vault, None, key_id, true, false))
    }

    pub fn vault(&self) -> &Vault {
        &self.vault
    }

    /// The caller must save right away, and must not supply a password to
    /// another program before that has worked.
    pub fn must_save(&self) -> bool {
        self.save_now
    }

    /// The caller must ask for a new password and allow nothing else, except
    /// looking while the vault is read-only.
    pub fn must_change_password(&self) -> bool {
        self.by_code
    }

    /// A copy with another password. The present one has to be given too,
    /// unless the vault was opened with a recovery code.
    pub fn with_new_password(
        &self,
        present: Option<&str>,
        new: &str,
        kdf: KdfParams,
        world: &mut World,
    ) -> Result<Vault> {
        match present {
            Some(present) => self.check_password(present, world)?,
            None if self.by_code => {}
            None => return Err(Error::WrongPassword),
        }
        master_password::check_new(new).map_err(Error::WeakPassword)?;
        let mut vault = self.vault.clone();
        if vault.is_read_only() {
            vault.repair(world.rng)?;
        }
        let new = CompositeKey::from_password(new);
        vault.change_password(&new, kdf, world.physical_memory, world.now, world.rng)?;
        Ok(vault)
    }

    pub fn standing(&self) -> Standing {
        Standing {
            base: self.base,
            period_on_disk: self.period_on_disk,
            recovery: self.vault.recovery(),
        }
    }

    pub fn forget(&self, password: &str, world: &World) -> Result<Forget> {
        self.check_password(password, world)?;
        Ok(Forget {
            standing: self.standing(),
            past: self.vault.past_periods(),
            keep: self.vault.key_id()?,
        })
    }

    pub fn check_password(&self, password: &str, world: &World) -> Result<()> {
        let password = CompositeKey::from_password(password);
        if !self.vault.is_password(&password, world.physical_memory)? {
            return Err(Error::WrongPassword);
        }
        Ok(())
    }

    /// Everything about a save that needs the key. `changed` is a changed
    /// clone of [`Session::vault`].
    pub fn begin_save(&mut self, changed: &Vault, world: &mut World) -> Result<(Cipher, Next)> {
        if self.saving.is_some() {
            return Err(Error::SaveInProgress);
        }
        if self.view_only {
            return Err(Error::Vault(VaultError::ReadOnly));
        }
        if changed.revision() != self.vault.revision()
            || changed.vault_id()? != self.vault.vault_id()?
        {
            return Err(Error::NotInPlace);
        }
        if self.by_code && changed.key_id()? == self.vault.key_id()? {
            return Err(Error::NewPasswordFirst);
        }
        let prepared = changed.prepare(world.now, world.rng)?;
        let version = Version::of(&prepared.bytes, prepared.revision);
        self.saving = Some(version.hash);
        let cipher = Cipher {
            bytes: prepared.bytes,
            revision: prepared.revision,
            key_id: prepared.key_id,
            vault_id: prepared.vault_id,
            grants: prepared.grants,
            base: self.base,
            main_key_id: self.main_key_id,
        };
        let vault = prepared.vault;
        Ok((cipher, Next { vault, version }))
    }

    /// Takes over the new content if [`crate::Desk::save`] says it is safe.
    pub fn end_save(&mut self, next: Next, report: &Report, world: &mut World) -> Result<After> {
        if self.saving != Some(next.version.hash) {
            return Err(Error::Vault(VaultError::SelfCheck));
        }
        self.saving = None;
        match report.outcome {
            Outcome::Saved | Outcome::SavedPendingSwap => {}
            Outcome::ChangedElsewhere | Outcome::RecordsMismatch => return Ok(After::Reload),
            Outcome::Failed(e) => return Ok(After::NotSaved(e)),
        }
        if report.outcome == Outcome::Saved {
            self.main_key_id = next.vault.key_id()?;
        }
        let same_key = next.vault.has_key_of(&self.vault);
        self.vault = next.vault;
        self.base = Some(next.version);
        self.save_now = false;
        self.by_code = false;
        self.period_on_disk = true;
        // One that fails stays as it is on disk, under the old password.
        let rewrite = |(name, open): &(String, OpenDraft)| {
            let vault = &self.vault;
            let bytes = vault.draft_file(&open.draft(), Some(name), world.now, world.rng);
            Some((name.clone(), bytes.ok()?))
        };
        let again = match same_key {
            true => Vec::new(),
            false => self.drafts.iter().filter_map(rewrite).collect(),
        };
        Ok(After::Done(again))
    }

    /// Locks. An edit that was not reported as saved comes back encrypted,
    /// for [`crate::DraftBox::put`].
    pub fn lock(
        self,
        edit: Option<&Draft>,
        world: &mut World,
    ) -> Result<Option<Zeroizing<Vec<u8>>>> {
        let bytes = edit.map(|e| self.vault.draft_file(e, None, world.now, world.rng));
        Ok(bytes.transpose()?)
    }

    /// The same vault for slow work beside this one, which can be locked
    /// meanwhile. Drafts stay here, and nothing can be saved from it.
    pub fn view(&self) -> Self {
        Self {
            vault: self.vault.clone(),
            view_only: true,
            drafts: Vec::new(),
            ..*self
        }
    }
}

/// The draft as an entry of its own, keeping what is there.
pub fn as_new_entry(mut draft: Draft, suffix: &str, world: &mut World) -> Result<Draft> {
    draft.entry = Vault::new_id(world.rng)?;
    if let Some(title) = draft.fields.iter_mut().find(|f| f.name == "Title") {
        title.value.push_str(suffix);
    }
    Ok(draft)
}
