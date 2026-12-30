//! The small databases kept beside the vault: the recovery file (design 5)
//! and the draft of an unfinished edit (design 6.1.1).

use std::collections::BTreeSet;

use zeroize::Zeroizing;

use crate::error::{Error, Result};
use crate::kdbx::{Database, Locked};
use crate::kdf::CompositeKey;
use crate::meta::Id;
use crate::random::Random;
use crate::seal::Sealer;
use crate::tree::{FieldEdit, new_id};
use crate::vault::{Vault, skeleton};
use crate::xml::is_xml_char;

const REPLACES: &str = "FastVault.Replaces";

impl Vault {
    /// A file that gives back the master password for `code`, which is the
    /// printed text as [`crate::recovery_code::parse`] returns it. Read back before it is returned.
    pub fn recovery_file(
        &self,
        password: &str,
        code: &str,
        physical_memory: u64,
        now: i64,
        rng: &mut dyn Random,
    ) -> Result<Zeroizing<Vec<u8>>> {
        // What is on the paper must open it, in any other program as well.
        if crate::recovery_code::parse(code)
            .ok()
            .as_deref()
            .map(String::as_str)
            != Some(code)
        {
            return Err(Error::SelfCheck);
        }
        if !self.is_password(&CompositeKey::from_password(password), physical_memory)? {
            return Err(Error::WrongPassword);
        }
        let top = new_id(rng)?;
        let mut db = Database::new(
            self.kdf().with_new_salt(rng)?,
            skeleton(&top, now),
            Sealer::new(rng)?,
        );
        db.set_key_id(&self.key_id()?);
        let edits = [field("Title", "FastVault"), field("Password", password)];
        db.add_entry(&top, &new_id(rng)?, &edits, now)?;
        let key = CompositeKey::from_password(code);
        let key = db.kdf.derive(&key, physical_memory)?;
        let bytes = db.write(&key, rng)?;
        if *open_recovery(&bytes, code, physical_memory, rng)? != password {
            return Err(Error::SelfCheck);
        }
        Ok(bytes)
    }

    /// Encrypts a draft with the present key, so it takes no time to derive
    /// one. `replaces` names the draft file it takes over from after a change
    /// of password.
    pub fn draft_file(
        &self,
        draft: &Draft,
        replaces: Option<&str>,
        now: i64,
        rng: &mut dyn Random,
    ) -> Result<Zeroizing<Vec<u8>>> {
        let root = skeleton(&draft.group, now);
        let mut db = Database::new(self.kdf().clone(), root, Sealer::new(rng)?);
        db.set_key_id(&self.key_id()?);
        self.protect_like_me(&mut db, |name| {
            draft.fields.iter().any(|f| f.name == name && f.protected)
        })?;
        if let Some(name) = replaces {
            db.put(REPLACES, name, now)?;
        }
        // A cleaned name must not displace a real one, even if the real one
        // comes later. Only XML text has to lose non-XML characters.
        let original: BTreeSet<_> = draft.fields.iter().map(|f| f.name.as_str()).collect();
        let mut used = BTreeSet::new();
        let mut fields = Vec::with_capacity(draft.fields.len());
        for field in &draft.fields {
            let mut name: String = field.name.chars().filter(|&c| is_xml_char(c)).collect();
            while used.contains(&name)
                || (name != field.name
                    && (original.contains(name.as_str()) || db.protects(&name).is_some()))
            {
                name.push('_');
            }
            used.insert(name.clone());
            let protected = field.protected || db.protects(&name) == Some(true);
            let value = if protected {
                field.value.clone()
            } else {
                Zeroizing::new(field.value.chars().filter(|&c| is_xml_char(c)).collect())
            };
            fields.push(DraftField {
                name,
                value,
                protected,
            });
        }
        let edits: Vec<FieldEdit> = fields.iter().map(DraftField::edit).collect();
        db.add_entry(&draft.group, &draft.entry, &edits, now)?;
        if db.has_id_problem() {
            return Err(Error::SelfCheck);
        }
        let bytes = db.write(self.key(), rng)?;
        let again = Locked::parse(&bytes)?.open(self.key(), rng)?;
        if !again.same_content(&db) {
            return Err(Error::SelfCheck);
        }
        Ok(bytes)
    }

    /// Opens a draft with the present key, or if it was made with another
    /// salt, with the password while that is still at hand.
    pub fn open_draft(
        &self,
        bytes: &[u8],
        password: Option<&CompositeKey>,
        physical_memory: u64,
        rng: &mut dyn Random,
    ) -> Result<OpenDraft> {
        let file = Locked::parse(bytes)?;
        let (db, _) = self.open_file(&file, password, physical_memory, rng)?;
        db.check_shape()?;
        if db.has_id_problem() {
            return Err(Error::Damaged("draft"));
        }
        let [entry] = &db.entries()[..] else {
            return Err(Error::Damaged("draft"));
        };
        Ok(OpenDraft {
            entry: entry.id,
            group: entry.group,
            key_id: db.key_id(),
            replaces: db.get(REPLACES).map(|s| s.to_string()),
            db,
        })
    }

    /// Whether the entry already is as the draft would make it.
    pub fn has_draft(&self, draft: &Draft) -> bool {
        let present = self.field_names(&draft.entry);
        self.place(&draft.entry) == Some((Some(draft.group), false))
            && self.has_edits(&draft.entry, &draft.edits(&present))
    }

    /// Carries out a draft: changes its entry, or adds one if that is gone.
    /// Without its group, or with that in the recycle bin, it goes to the top.
    pub fn apply_draft(&mut self, draft: &Draft, now: i64) -> Result<()> {
        let groups = self.groups();
        let known = groups.iter().find(|g| g.id == draft.group && !g.in_bin);
        let group = known.or(groups.first()).ok_or(Error::NotFound)?.id;
        let present = self.field_names(&draft.entry);
        let edits = draft.edits(&present);
        let Some(place) = self.place(&draft.entry) else {
            return self.add_entry_as(&group, &draft.entry, &edits, now);
        };
        self.edit_entry(&draft.entry, &edits, now)?;
        if place != (Some(group), false) {
            self.move_to(&draft.entry, &group, now)?;
        }
        Ok(())
    }
}

/// An unfinished edit. Attachments are not part of it.
pub struct Draft {
    /// The entry being edited, or a new id (see [`Vault::new_id`]).
    pub entry: Id,
    pub group: Id,
    pub fields: Vec<DraftField>,
}

impl Draft {
    /// With the fields of `present` that the draft no longer has.
    fn edits<'a>(&'a self, present: &'a [(String, bool)]) -> Vec<FieldEdit<'a>> {
        let dropped = present.iter();
        let dropped = dropped.filter(|(name, _)| !self.fields.iter().any(|f| f.name == *name));
        let dropped = dropped.map(|(name, protected)| FieldEdit {
            name,
            value: None,
            protected: *protected,
        });
        let fields = self.fields.iter().map(DraftField::edit);
        fields.chain(dropped).collect()
    }
}

pub struct DraftField {
    pub name: String,
    pub value: Zeroizing<String>,
    pub protected: bool,
}

impl DraftField {
    fn edit(&self) -> FieldEdit<'_> {
        FieldEdit {
            name: &self.name,
            value: Some(&self.value),
            protected: self.protected,
        }
    }
}

/// A decrypted draft, sealed in memory like the vault itself.
pub struct OpenDraft {
    db: Database,
    pub entry: Id,
    pub group: Id,
    /// The period it was written in.
    pub key_id: Option<Id>,
    /// The older draft file this one makes unnecessary.
    pub replaces: Option<String>,
}

impl OpenDraft {
    pub fn draft(&self) -> Draft {
        let names = self.db.field_names(&self.entry).into_iter();
        let field = |(name, protected): (String, bool)| {
            let value = self.db.field(&self.entry, &name)?;
            Some(DraftField {
                name,
                value,
                protected,
            })
        };
        Draft {
            entry: self.entry,
            group: self.group,
            fields: names.filter_map(field).collect(),
        }
    }
}

fn field<'a>(name: &'a str, value: &'a str) -> FieldEdit<'a> {
    FieldEdit {
        name,
        value: Some(value),
        protected: false,
    }
}

/// The master password in a recovery file.
pub fn open_recovery(
    bytes: &[u8],
    code: &str,
    physical_memory: u64,
    rng: &mut dyn Random,
) -> Result<Zeroizing<String>> {
    let file = Locked::parse(bytes)?;
    let key = CompositeKey::from_password(code);
    let db = file.open(&file.kdf().derive(&key, physical_memory)?, rng)?;
    let [entry] = &db.entries()[..] else {
        return Err(Error::Damaged("recovery file"));
    };
    db.field(&entry.id, "Password")
        .ok_or(Error::Damaged("recovery file"))
}
