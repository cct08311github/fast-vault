//! Unfinished edits: written when the vault locks, offered when it opens.

use vault_core::kdbx::Locked;
use vault_core::kdf::CompositeKey;
use vault_core::meta;
use vault_store::{Files, KeyId};
use zeroize::Zeroizing;

use crate::{Result, Session, World};

/// Draft files on their way in and out. Works beside the [`crate::Desk`], so
/// that a draft never waits for a slow save.
pub struct DraftBox<'a> {
    files: Files<'a>,
    unwritten: Vec<Unwritten>,
    /// To be removed once the main file holds what they led to.
    done: Vec<String>,
    /// Drafts written again under another password: old and new name. The
    /// session goes on using the old one.
    moved: Vec<(String, String)>,
}

/// What a draft on its way to the disk takes the place of.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Replaces {
    Nothing,
    /// An older state of the same edit.
    Older(String),
    /// The same content under an earlier password. Goes when that one goes.
    Same(String),
}

struct Unwritten {
    bytes: Zeroizing<Vec<u8>>,
    replaces: Replaces,
}

/// A draft the password did not open.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct OtherDraft {
    pub name: String,
    /// The password period it needs, if the header is readable.
    pub key_id: Option<KeyId>,
}

impl<'a> DraftBox<'a> {
    pub fn new(files: Files<'a>) -> Self {
        Self {
            files,
            unwritten: Vec::new(),
            done: Vec::new(),
            moved: Vec::new(),
        }
    }

    /// Writes a draft and returns its name, or keeps the bytes for
    /// [`DraftBox::retry`]. The file it replaces goes only after that.
    pub fn put(&mut self, bytes: Zeroizing<Vec<u8>>, replaces: Replaces) -> Option<String> {
        match self.files.store_draft(bytes.to_vec()) {
            Ok(name) => {
                match replaces {
                    Replaces::Nothing => {}
                    Replaces::Older(old) => self.done.push(self.newest(&old)),
                    Replaces::Same(old) => {
                        self.done.push(self.newest(&old));
                        self.moved.push((old, name.clone()));
                    }
                }
                Some(name)
            }
            Err(_) => {
                self.unwritten.push(Unwritten { bytes, replaces });
                None
            }
        }
    }

    /// Tries again what could not be written: every ten seconds, and before
    /// sleep, sign-out and exit. True if nothing is left.
    pub fn retry(&mut self) -> bool {
        for draft in std::mem::take(&mut self.unwritten) {
            self.put(draft.bytes, draft.replaces);
        }
        self.unwritten.is_empty()
    }

    pub fn all_written(&self) -> bool {
        self.unwritten.is_empty()
    }

    fn newest(&self, name: &str) -> String {
        let moved = self.moved.iter().rfind(|(old, _)| old == name);
        moved.map_or(name, |(_, new)| new).to_owned()
    }

    /// The draft was applied and saved, or the user discarded it. A newer
    /// state of it that the user has not seen yet stays.
    pub fn finish(&mut self, name: String) {
        self.unwritten
            .retain(|d| !matches!(&d.replaces, Replaces::Same(old) if *old == name));
        self.done.push(self.newest(&name));
        self.done.push(name);
    }

    /// Forgets which drafts are finished but still there: an older main file
    /// may be chosen next, which needs them. [`DraftBox::open`] finds out
    /// again which are not needed.
    pub fn lock(&mut self) {
        self.done.clear();
    }

    /// Removes finished drafts. Only while nothing waits to be put in place
    /// ([`crate::Desk::settled`]), because until then the old content may
    /// still be chosen.
    pub fn tidy(&mut self) {
        self.done.retain(|name| {
            use vault_store::{Error, disk::DiskError};
            let gone = self.files.remove_draft(name);
            !matches!(gone, Ok(()) | Err(Error::Disk(DiskError::NotFound)))
        });
    }

    /// The drafts on disk, by name. One that cannot be read is empty.
    pub fn read(&self) -> Result<Vec<(String, Vec<u8>)>> {
        let names = self.files.drafts()?.into_iter();
        let open = names.filter(|n| !self.done.contains(n));
        let read = |n: String| {
            let bytes = self.files.read_draft(&n).unwrap_or_default();
            (n, bytes)
        };
        Ok(open.map(read).collect())
    }

    /// Opens what [`DraftBox::read`] found while the password is still at
    /// hand. The drafts stay with the session, encrypted in memory; those it
    /// cannot open are returned.
    pub fn open(
        &mut self,
        read: Vec<(String, Vec<u8>)>,
        session: &mut Session,
        password: &str,
        world: &mut World,
    ) -> Result<Vec<OtherDraft>> {
        self.moved.clear();
        let password = CompositeKey::from_password(password);
        let key_id = session.vault().key_id()?;
        let (mut open, mut other) = (Vec::new(), Vec::new());
        for (name, bytes) in read {
            let vault = session.vault();
            match vault.open_draft(&bytes, Some(&password), world.physical_memory, world.rng) {
                Ok(draft) => open.push((name, draft)),
                Err(_) => {
                    let file = Locked::parse(&bytes).ok();
                    let key_id = file.and_then(|f| meta::key_id(f.public_data()));
                    other.push(OtherDraft { name, key_id });
                }
            }
        }
        // Written again after a change of password that has gone through.
        let current = open.iter().filter(|(_, d)| d.key_id == Some(key_id));
        let replaced: Vec<String> = current.filter_map(|(_, d)| d.replaces.clone()).collect();
        open.retain(|(name, _)| !replaced.contains(name));
        other.retain(|d| !replaced.contains(&d.name));
        self.done.extend(replaced);
        // Locked while a save was under way that then went through.
        open.retain(|(name, open)| {
            let saved = session.vault().has_draft(&open.draft());
            if saved {
                self.done.push(name.clone());
            }
            !saved
        });
        session.drafts = open;
        Ok(other)
    }
}

impl Session {
    /// Names of the drafts it has opened, with the entry each one changes.
    pub fn drafts(&self) -> impl Iterator<Item = (&str, vault_core::sidefile::Draft)> {
        self.drafts.iter().map(|(n, d)| (n.as_str(), d.draft()))
    }

    /// Forgets a draft that was applied or discarded.
    pub fn drop_draft(&mut self, name: &str) {
        self.drafts.retain(|(n, _)| n != name);
    }
}
