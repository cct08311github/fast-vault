//! An unlocked vault: opening, changing and preparing it for a save (design
//! 3 to 5, 7.1 step 2 and 9.2). Bytes in, bytes out; files are the caller's.
//!
//! A change is made on a clone, sealed, written, and only then takes the
//! place of the vault it came from.

use std::collections::{BTreeMap, BTreeSet};

use zeroize::Zeroizing;

use crate::error::{Error, Result};
use crate::grant;
use crate::import::Row;
use crate::kdbx::{Database, Locked};
use crate::kdf::{CompositeKey, KdfParams, TransformedKey};
use crate::meta::{Id, MAX_REVISION, Recovery};
use crate::random::Random;
use crate::seal::Sealer;
use crate::tree::{self, Changes, EntryInfo, FieldEdit, GroupInfo};
use crate::variant::VariantDict;
use crate::xml::Element;

/// What this computer remembers of the vault, from its `state` file.
#[derive(Clone, Copy)]
pub struct Known {
    pub vault_id: Id,
    pub max_revision: u64,
    pub grants: Option<[u8; 32]>,
}

/// What the user must be told, or the caller must do, after unlocking.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Notices {
    /// Another program changed the password, or made the file: the recovery
    /// code no longer counts, and a save must come before making a new one.
    pub new_period: bool,
    /// Not the vault last opened on this computer.
    pub another_vault: bool,
    /// Older than the newest version seen here.
    pub older_than: Option<u64>,
    /// Grants were there but are not the ones last seen here; all removed.
    pub grants_reset: bool,
    /// Grants of deleted entries were removed: save at once, and supply
    /// nothing until that has worked.
    pub grants_cleaned: bool,
    /// Entries or groups share ids. Nothing can be changed before `repair`.
    pub read_only: bool,
    pub weak_kdf: bool,
}

#[derive(Clone)]
pub struct Vault {
    db: Database,
    key: TransformedKey,
    /// Highest revision seen on this computer.
    seen: u64,
    read_only: bool,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ChangeKind {
    Gone,
    Added,
    Different,
}

pub struct Change {
    pub id: Id,
    pub title: Zeroizing<String>,
    pub kind: ChangeKind,
}

/// A finished save, read back and compared.
pub struct Prepared {
    pub bytes: Zeroizing<Vec<u8>>,
    pub revision: u64,
    pub key_id: Id,
    pub vault_id: Id,
    /// For the `state` file.
    pub grants: [u8; 32],
    /// Takes the place of the present vault once the bytes are safe on disk.
    pub vault: Vault,
}

/// Group levels and groups that a CSV file may ask for.
const MAX_LEVELS: usize = 32;
const MAX_NEW_GROUPS: usize = 2_000;

/// An empty database with one group.
pub(crate) fn skeleton(top: &Id, now: i64) -> Element {
    let time = crate::clock::encode(now);
    let mut meta = Element::with_text("Generator", "FastVault");
    meta = Element::with("Meta", [meta]);
    meta.set_text("DatabaseName", "FastVault");
    meta.set_text("DatabaseNameChanged", &time);
    meta.set_text("MasterKeyChanged", &time);
    let mut protection = Element::new("MemoryProtection");
    for name in ["Title", "UserName", "Password", "URL", "Notes"] {
        let value = if name == "Password" { "True" } else { "False" };
        protection.set_text(&format!("Protect{name}"), value);
    }
    meta.push(protection);
    meta.set_text("RecycleBinEnabled", "True");
    meta.set_text("HistoryMaxItems", "10");
    meta.set_text("HistoryMaxSize", "6291456");
    let top = tree::new_group(top, "FastVault", "48", now);
    let deleted = Element::new("DeletedObjects");
    let root = Element::with("Root", [top, deleted]);
    Element::with("KeePassFile", [meta, root])
}

/// Imported passwords and those already there are kept as they are.
fn no_new_placeholder(edits: &[FieldEdit], present: Option<&str>) -> Result<()> {
    let new = edits.iter().filter(|e| e.name == "Password");
    let mut new = new.filter_map(|e| e.value).filter(|v| Some(*v) != present);
    if new.any(crate::placeholder::contains) {
        return Err(Error::Placeholder);
    }
    Ok(())
}

fn random_key(rng: &mut dyn Random) -> Result<Zeroizing<[u8; 32]>> {
    let mut key = Zeroizing::new([0; 32]);
    rng.fill(key.as_mut())?;
    Ok(key)
}

impl Vault {
    pub fn create(
        password: &CompositeKey,
        kdf: KdfParams,
        physical_memory: u64,
        now: i64,
        rng: &mut dyn Random,
    ) -> Result<Self> {
        let key = kdf.derive(password, physical_memory)?;
        let sealer = Sealer::new(rng)?;
        let mut db = Database::new(kdf, skeleton(&tree::new_id(rng)?, now), sealer);
        db.set_key_id(&tree::new_id(rng)?);
        db.set_vault_id(&tree::new_id(rng)?, now)?;
        db.set_version_key(&*random_key(rng)?, now)?;
        db.set_key_check(&key, now)?;
        db.set_revision(0, now)?;
        Ok(Self {
            db,
            key,
            seen: 0,
            read_only: false,
        })
    }

    /// Opens a file and settles what it says about itself: anything of ours
    /// that is missing is made anew on the safe side (design 4.3, 9.2). The
    /// changes are in memory only, until the next save.
    pub fn unlock(
        file: &Locked,
        password: &CompositeKey,
        known: Option<&Known>,
        physical_memory: u64,
        now: i64,
        rng: &mut dyn Random,
    ) -> Result<(Self, Notices)> {
        let key = file.kdf().derive(password, physical_memory)?;
        let mut db = file.open(&key, rng)?;
        db.check_shape()?;
        let mut notices = Notices {
            weak_kdf: db.kdf.is_weak(),
            read_only: db.has_id_problem(),
            ..Notices::default()
        };

        let id = db.vault_id();
        notices.another_vault = id.is_some() && known.is_some_and(|k| id != Some(k.vault_id));
        // Values of another vault, or none, make the record worthless.
        let known = known.filter(|k| id == Some(k.vault_id) && k.max_revision <= MAX_REVISION);
        let seen = known.map_or(0, |k| k.max_revision);
        let grants_known = known.is_some_and(|k| {
            let grants = db.grants();
            let digest = db
                .version_key()
                .zip(grants)
                .map(|(v, g)| grant::digest(&v, &g));
            digest.is_some() && digest == k.grants
        });

        notices.new_period = !db.key_check_holds(&key, password, known.is_some(), physical_memory);
        if db.vault_id().is_none() {
            db.set_vault_id(&tree::new_id(rng)?, now)?;
        }
        if db.version_key().is_none() {
            db.set_version_key(&*random_key(rng)?, now)?;
        }
        if notices.new_period {
            db.next_period(&tree::new_id(rng)?, now)?;
            db.set_recovery(None, now)?;
        }
        db.set_key_check(&key, now)?;
        match db.revision() {
            Some(revision) if revision < seen => notices.older_than = Some(seen),
            Some(_) => {}
            None => db.set_revision(seen, now)?,
        }

        if !grants_known {
            notices.grants_reset = db.retain_grants(|_| false)?;
        } else if !notices.read_only {
            let live = db.live_entries();
            notices.grants_cleaned = db.retain_grants(|id| live.contains(id))?;
        }
        let vault = Self {
            db,
            key,
            seen,
            read_only: notices.read_only,
        };
        Ok((vault, notices))
    }

    /// The complete new file, already read back through the normal path and
    /// compared (design 7.1 step 2). Needs the key, so it is done before the
    /// save joins the queue.
    pub fn prepare(&self, now: i64, rng: &mut dyn Random) -> Result<Prepared> {
        self.writable()?;
        if self.db.has_id_problem() {
            return Err(Error::SelfCheck);
        }
        let mut vault = self.clone();
        let revision = self.revision().max(self.seen);
        let next = revision.checked_add(1).filter(|r| *r <= MAX_REVISION);
        let revision = next.ok_or(Error::SelfCheck)?;
        vault.db.set_revision(revision, now)?;
        vault.db.touch_items(now)?;
        vault.seen = revision;
        let bytes = vault.db.write(&vault.key, rng)?;
        let again = Locked::parse(&bytes)?.open(&vault.key, rng)?;
        if !again.same_content(&vault.db) {
            return Err(Error::SelfCheck);
        }
        Ok(Prepared {
            bytes,
            revision,
            key_id: vault.key_id()?,
            vault_id: vault.db.vault_id().ok_or(Error::SelfCheck)?,
            grants: vault.grants_digest()?,
            vault,
        })
    }

    /// The check value of the grants, for the `state` file.
    pub fn grants_digest(&self) -> Result<[u8; 32]> {
        let version_key = self.db.version_key().ok_or(Error::SelfCheck)?;
        let grants = self.db.grants().ok_or(Error::SelfCheck)?;
        Ok(grant::digest(&version_key, &grants))
    }

    fn writable(&self) -> Result<()> {
        if self.read_only {
            return Err(Error::ReadOnly);
        }
        Ok(())
    }

    pub fn kdf(&self) -> &KdfParams {
        &self.db.kdf
    }

    pub(crate) fn key(&self) -> &TransformedKey {
        &self.key
    }

    /// Same key, salt and parameters as `other`.
    pub fn has_key_of(&self, other: &Self) -> bool {
        self.db.kdf == other.db.kdf && self.key.same(&other.key)
    }

    pub fn vault_id(&self) -> Result<Id> {
        self.db.vault_id().ok_or(Error::SelfCheck)
    }

    pub fn is_read_only(&self) -> bool {
        self.read_only
    }

    pub fn key_id(&self) -> Result<Id> {
        self.db.key_id().ok_or(Error::SelfCheck)
    }

    /// Earlier password periods, whose backups are this vault's own.
    pub fn past_periods(&self) -> Vec<Id> {
        let mut past = self.db.past_periods();
        past.retain(|id| Some(*id) != self.db.key_id());
        past
    }

    pub fn revision(&self) -> u64 {
        self.db.revision().unwrap_or(0)
    }

    /// Compares by deriving, so it takes as long as unlocking.
    pub fn is_password(&self, password: &CompositeKey, physical_memory: u64) -> Result<bool> {
        Ok(self
            .db
            .kdf
            .derive(password, physical_memory)?
            .same(&self.key))
    }

    /// New password, period, salt and key. The recovery code of the old
    /// password no longer counts.
    pub fn change_password(
        &mut self,
        password: &CompositeKey,
        kdf: KdfParams,
        physical_memory: u64,
        now: i64,
        rng: &mut dyn Random,
    ) -> Result<()> {
        self.writable()?;
        let key = kdf.derive(password, physical_memory)?;
        let mut db = self.db.clone();
        db.kdf = kdf;
        db.next_period(&tree::new_id(rng)?, now)?;
        db.set_key_check(&key, now)?;
        db.set_recovery(None, now)?;
        db.password_changed(now)?;
        (self.db, self.key) = (db, key);
        Ok(())
    }

    /// The same password with other parameters; the period stays.
    pub fn change_kdf(
        &mut self,
        password: &CompositeKey,
        kdf: KdfParams,
        physical_memory: u64,
        now: i64,
    ) -> Result<()> {
        self.writable()?;
        if !self.is_password(password, physical_memory)? {
            return Err(Error::WrongPassword);
        }
        let key = kdf.derive(password, physical_memory)?;
        let mut db = self.db.clone();
        db.kdf = kdf;
        db.set_key_check(&key, now)?;
        (self.db, self.key) = (db, key);
        Ok(())
    }

    /// Gives duplicates new ids so that the vault can be saved again.
    pub fn repair(&mut self, rng: &mut dyn Random) -> Result<()> {
        let mut db = self.db.clone();
        db.repair_ids(rng)?;
        let live = db.live_entries();
        db.retain_grants(|id| live.contains(id))?;
        self.db = db;
        self.read_only = false;
        Ok(())
    }

    /// The confirmed recovery file, if it belongs to the present password.
    pub fn recovery(&self) -> Option<Recovery> {
        self.db
            .recovery()
            .filter(|r| Some(r.key_id) == self.db.key_id())
    }

    pub fn set_recovery(&mut self, recovery: &Recovery, now: i64) -> Result<()> {
        self.writable()?;
        if recovery.key_id != self.key_id()? {
            return Err(Error::SelfCheck);
        }
        self.db.set_recovery(Some(recovery), now)
    }

    /// Stored grants; empty while the vault is read-only.
    pub fn grants(&self) -> BTreeMap<String, String> {
        let grants = self.db.grants().filter(|_| !self.read_only);
        grants.unwrap_or_default()
    }

    pub fn public_data(&self) -> Option<&VariantDict> {
        self.db.public_data.as_ref()
    }

    /// Opens another file to look at or to take from, such as a backup. One
    /// that was written with the present key needs no password.
    pub fn open_other(
        &self,
        file: &Locked,
        password: Option<&CompositeKey>,
        physical_memory: u64,
        rng: &mut dyn Random,
    ) -> Result<Self> {
        let (mut db, key) = self.open_file(file, password, physical_memory, rng)?;
        db.check_shape()?;
        // Only those of the vault itself count.
        db.retain_grants(|_| false)?;
        let read_only = db.has_id_problem();
        Ok(Self {
            db,
            key,
            seen: 0,
            read_only,
        })
    }

    /// Opens with the present key if that fits, or else with the password.
    pub(crate) fn open_file(
        &self,
        file: &Locked,
        password: Option<&CompositeKey>,
        physical_memory: u64,
        rng: &mut dyn Random,
    ) -> Result<(Database, TransformedKey)> {
        let present = (*file.kdf() == self.db.kdf).then(|| self.key.clone());
        let opened = present.map(|key| (file.open(&key, rng), key));
        match (opened, password) {
            (Some((Err(Error::WrongKeyOrDamaged), _)) | None, Some(password)) => {
                let key = file.kdf().derive(password, physical_memory)?;
                Ok((file.open(&key, rng)?, key))
            }
            (Some((db, key)), _) => Ok((db?, key)),
            (None, None) => Err(Error::WrongPassword),
        }
    }

    /// How the contents differ, for the user to decide by (design 7.2).
    pub fn changes_to(&self, other: &Self) -> Vec<Change> {
        let (mine, theirs) = (self.entries(), other.entries());
        let (my_ids, their_ids) = (self.db.index(), other.db.index());
        let change = |e: &EntryInfo, kind| Change {
            id: e.id,
            title: e.title.clone(),
            kind,
        };
        let current: BTreeMap<_, _> = mine.iter().map(|e| (e.id, e)).collect();
        let gone = mine.iter().filter(|e| !their_ids.contains_key(&e.id));
        let gone = gone.map(|e| change(e, ChangeKind::Gone));
        let other_ones = theirs.iter().filter_map(|e| {
            let (mine, theirs) = (my_ids.get(&e.id), their_ids.get(&e.id)?);
            match mine {
                None => Some(change(e, ChangeKind::Added)),
                Some(mine) if self.db.same_entry(mine, &other.db, theirs) => None,
                Some(_) => Some(change(current.get(&e.id)?, ChangeKind::Different)),
            }
        });
        gone.chain(other_ones).collect()
    }

    /// Takes over the contents of `other`, such as a backup, and nothing of
    /// its password, revision or grants (design 7.2). A present grant stays
    /// only where user name and password are the same in both.
    pub fn restore(&mut self, other: &Vault, now: i64) -> Result<()> {
        self.writable()?;
        other.writable()?;
        let mut db = other.db.clone();
        db.minor_version = db.minor_version.max(self.db.minor_version);
        db.take_settings(&self.db)?;
        db.take_own_items(&self.db)?;
        let live = db.live_entries();
        let (mine, theirs) = (self.db.index(), db.index());
        let same = |id: &Id| {
            let both = mine.get(id).zip(theirs.get(id));
            both.is_some_and(|(mine, theirs)| self.db.same_credentials(mine, &db, theirs))
        };
        let keep: BTreeSet<Id> = live.into_iter().filter(same).collect();
        db.retain_grants(|id| keep.contains(id))?;
        db.touch_items(now)?;
        self.db = db;
        Ok(())
    }

    /// Copies everything outside the recycle bin of `other` into a new group,
    /// with history and attachments (design 10). Ids already in use here are
    /// replaced. Returns the group.
    pub fn import_vault(
        &mut self,
        other: &Vault,
        name: &str,
        now: i64,
        rng: &mut dyn Random,
    ) -> Result<Id> {
        self.writable()?;
        other.writable()?;
        let mut db = self.db.clone();
        let group = db.copy_from(&other.db, name, now, rng)?;
        if !db.root.fits() {
            return Err(Error::TooLarge);
        }
        self.db = db;
        Ok(group)
    }

    /// Adds the rows of a CSV file in a new group, with the groups they name
    /// inside it. Either all are added or none.
    pub fn import_rows(
        &mut self,
        rows: &[&Row],
        name: &str,
        now: i64,
        rng: &mut dyn Random,
    ) -> Result<Id> {
        self.writable()?;
        if rows.iter().any(|r| r.flags.unstorable) {
            return Err(Error::BadXml);
        }
        let mut db = self.db.clone();
        let top = db.groups().first().ok_or(Error::NotFound)?.id;
        let mut reserved = db.reserved_ids();
        let mut next_id = || tree::reserve_id(&mut reserved, rng);
        let into = db.add_group(&top, name, now, next_id()?)?;
        let mut groups: BTreeMap<(Id, &str), Id> = BTreeMap::new();
        for row in rows {
            let mut group = into;
            let parts = row.group.split('/').map(str::trim);
            for (level, part) in parts.filter(|p| !p.is_empty()).enumerate() {
                let below = (group, part);
                group = match groups.get(&below) {
                    Some(group) => *group,
                    None if level == MAX_LEVELS || groups.len() == MAX_NEW_GROUPS => {
                        return Err(Error::TooLarge);
                    }
                    None => db.add_group(&group, part, now, next_id()?)?,
                };
                groups.insert(below, group);
            }
            let edit = |name, value, protected| FieldEdit {
                name,
                value: Some(value),
                protected,
            };
            let mut edits = vec![
                edit("Title", &row.title, false),
                edit("UserName", &row.username, false),
                edit("Password", &row.password, true),
                edit("URL", &row.url, false),
                edit("Notes", &row.notes, false),
            ];
            // Under the names KeePassXC looks for.
            match row.totp.as_deref() {
                Some(uri)
                    if uri
                        .get(.."otpauth://".len())
                        .is_some_and(|scheme| scheme.eq_ignore_ascii_case("otpauth://")) =>
                {
                    edits.push(edit("otp", uri, true))
                }
                Some(secret) => {
                    edits.push(edit("TOTP Seed", secret, true));
                    edits.push(edit("TOTP Settings", "30;6", false));
                }
                None => {}
            }
            db.add_entry(&group, &next_id()?, &edits, now)?;
        }
        if !db.root.fits() {
            return Err(Error::TooLarge);
        }
        self.db = db;
        Ok(into)
    }

    // ---- Entries and groups ----

    pub fn entries(&self) -> Vec<EntryInfo> {
        self.db.entries()
    }

    pub fn groups(&self) -> Vec<GroupInfo> {
        self.db.groups()
    }

    pub fn field(&self, entry: &Id, name: &str) -> Option<Zeroizing<String>> {
        self.db.field(entry, name)
    }

    /// The group of an entry, and whether it is in the recycle bin.
    pub(crate) fn place(&self, entry: &Id) -> Option<(Option<Id>, bool)> {
        self.db.place(entry)
    }

    pub(crate) fn has_edits(&self, entry: &Id, edits: &[FieldEdit]) -> bool {
        self.db.has_edits(entry, edits)
    }

    pub(crate) fn protect_like_me(
        &self,
        db: &mut Database,
        protected: impl Fn(&str) -> bool,
    ) -> Result<()> {
        db.protect_like(&self.db, protected)
    }

    pub fn field_names(&self, entry: &Id) -> Vec<(String, bool)> {
        self.db.field_names(entry)
    }

    pub fn add_entry(
        &mut self,
        group: &Id,
        edits: &[FieldEdit],
        now: i64,
        rng: &mut dyn Random,
    ) -> Result<Id> {
        self.writable()?;
        no_new_placeholder(edits, None)?;
        let id = tree::reserve_id(&mut self.db.reserved_ids(), rng)?;
        self.db.add_entry(group, &id, edits, now)?;
        Ok(id)
    }

    /// An id for an entry that is still being written.
    pub fn new_id(rng: &mut dyn Random) -> Result<Id> {
        tree::new_id(rng)
    }

    pub(crate) fn add_entry_as(
        &mut self,
        group: &Id,
        id: &Id,
        edits: &[FieldEdit],
        now: i64,
    ) -> Result<()> {
        self.writable()?;
        no_new_placeholder(edits, None)?;
        self.db.revive(group, id, edits, now)
    }

    pub fn version_times(&self, id: &Id) -> Vec<Option<i64>> {
        self.db.version_times(id)
    }

    pub fn version_field(&self, id: &Id, n: usize, name: &str) -> Option<Zeroizing<String>> {
        self.db.version_field(id, n, name)
    }

    /// As [`Vault::field_names`], of an earlier version.
    pub fn version_names(&self, id: &Id, n: usize) -> Vec<(String, bool)> {
        self.db.version_names(id, n)
    }

    /// How many earlier versions of an entry are kept; `None` for all.
    pub fn history_limit(&self) -> Option<usize> {
        self.db.history_limit()
    }

    /// What was changed after version `n`, by the names of the fields.
    pub fn version_changes(&self, id: &Id, n: usize) -> Option<Changes> {
        self.db.version_changes(id, n)
    }

    pub fn restore_version(&mut self, id: &Id, n: usize, now: i64) -> Result<()> {
        self.writable()?;
        self.db.restore_version(id, n, now)
    }

    pub fn edit_entry(&mut self, id: &Id, edits: &[FieldEdit], now: i64) -> Result<()> {
        self.writable()?;
        let present = self.field(id, "Password");
        no_new_placeholder(edits, present.as_deref().map(String::as_str))?;
        self.db.edit_entry(id, edits, now)
    }

    pub fn attachment_names(&self, entry: &Id) -> Vec<String> {
        self.db.attachment_names(entry)
    }

    pub fn attachment(&self, entry: &Id, name: &str) -> Option<Zeroizing<Vec<u8>>> {
        self.db.attachment(entry, name)
    }

    /// Adds an attachment, replacing one of the same name.
    pub fn attach(&mut self, entry: &Id, name: &str, data: &[u8], now: i64) -> Result<()> {
        self.writable()?;
        self.db.attach(entry, name, Some(data), now)
    }

    pub fn remove_attachment(&mut self, entry: &Id, name: &str, now: i64) -> Result<()> {
        self.writable()?;
        if !self.attachment_names(entry).iter().any(|n| n == name) {
            return Err(Error::NotFound);
        }
        self.db.attach(entry, name, None, now)
    }

    pub fn add_group(
        &mut self,
        parent: &Id,
        name: &str,
        now: i64,
        rng: &mut dyn Random,
    ) -> Result<Id> {
        self.writable()?;
        let id = tree::reserve_id(&mut self.db.reserved_ids(), rng)?;
        self.db.add_group(parent, name, now, id)
    }

    pub fn rename_group(&mut self, id: &Id, name: &str, now: i64) -> Result<()> {
        self.writable()?;
        self.db.rename_group(id, name, now)
    }

    pub fn move_to(&mut self, id: &Id, group: &Id, now: i64) -> Result<()> {
        self.writable()?;
        self.db.move_to(id, group, now)
    }

    pub fn recycle(&mut self, id: &Id, now: i64, rng: &mut dyn Random) -> Result<()> {
        self.writable()?;
        self.db.recycle(id, now, rng)
    }

    pub fn delete(&mut self, id: &Id, now: i64) -> Result<()> {
        self.writable()?;
        self.db.delete(id, now)
    }
}
