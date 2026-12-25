//! What FastVault keeps inside the database (design 4.3). All of it sits in
//! standard CustomData, because KeePassXC drops elements it does not know.
//!
//! Every reader returns `None` for a value that is missing, malformed or
//! present twice; the caller then falls back to the safe side.

use std::collections::BTreeMap;

use base64ct::{Base64, Encoding};
use hmac::{Hmac, KeyInit, Mac};
use serde::{Deserialize, Serialize};
use sha2::Sha256;
use zeroize::Zeroizing;

use crate::clock;
use crate::error::{Error, Result};
use crate::kdbx::Database;
use crate::kdf::{CompositeKey, KdfParams, Secret, TransformedKey};
use crate::tree::reseal;
use crate::variant::{Value, VariantDict};
use crate::xml::Element;

pub type Id = [u8; 16];

const KEY_ID: &str = "FastVault.KeyId";
const VAULT_ID: &str = "FastVault.VaultId";
const REVISION: &str = "FastVault.Revision";
const VERSION_KEY: &str = "FastVault.VersionKey";
const KEY_CHECK: &str = "FastVault.KeyCheck";
const PAST_PERIODS: &str = "FastVault.PastPeriods";
const RECOVERY: &str = "FastVault.Recovery";
const GRANT: &str = "FastVault.Grant.";
pub(crate) const PREFIX: &str = "FastVault.";
/// KeePassXC compares this when it merges databases.
const LAST_MODIFIED: &str = "_LAST_MODIFIED";
/// No vault is saved this often. It leaves room to count on from there.
pub(crate) const MAX_REVISION: u64 = 1 << 62;

fn base64(text: &str) -> Option<Id> {
    let mut out = [0; 16];
    (Base64::decode(text, &mut out).ok()?.len() == 16).then_some(out)
}

/// The period of the master password, readable without it.
pub fn key_id(public: Option<&VariantDict>) -> Option<Id> {
    match public?.get(KEY_ID)? {
        Value::Bytes(v) => v.as_slice().try_into().ok(),
        _ => None,
    }
}

/// The recovery file the user has confirmed.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Recovery {
    pub key_id: Id,
    pub sha256: [u8; 32],
    pub created: i64,
}

/// Tells whether the master password was changed by another program, without
/// making a guess at it any cheaper than one key derivation.
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct KeyCheck {
    key_id: Id,
    /// The KDF dictionary as in the file header, base64.
    kdf: String,
    mac: [u8; 32],
}

fn key_mac(version_key: &[u8; 32], key: &TransformedKey) -> Result<Hmac<Sha256>> {
    // Not reachable: HMAC takes keys of any length.
    let mut mac = Hmac::<Sha256>::new_from_slice(version_key).map_err(|_| Error::SelfCheck)?;
    mac.update(b"fastvault/v1/key-check");
    key.with(|t| mac.update(t));
    Ok(mac)
}

impl Database {
    fn meta(&self) -> Option<&Element> {
        self.root.child("Meta")
    }

    pub(crate) fn meta_mut(&mut self) -> Result<&mut Element> {
        self.root.child_mut("Meta").ok_or(Error::BadXml)
    }

    fn items(&self) -> impl Iterator<Item = &Element> {
        let data = self.meta().and_then(|m| m.child("CustomData"));
        let items = data.into_iter().flat_map(Element::elements);
        items.filter(|e| e.name == "Item")
    }

    pub(crate) fn get(&self, key: &str) -> Option<Zeroizing<String>> {
        let is = |e: &&Element| e.text_of("Key").as_deref() == Some(key);
        let mut found = self.items().filter(is);
        let value = found.next()?.text_of("Value")?;
        found.next().is_none().then_some(Zeroizing::new(value))
    }

    pub(crate) fn put(&mut self, key: &str, value: &str, now: i64) -> Result<()> {
        if self.get(key).is_some_and(|old| *old == value) {
            return Ok(());
        }
        self.remove(|k| k == key)?;
        let (key_text, value) = (
            Element::with_text("Key", key),
            Element::with_text("Value", value),
        );
        let mut item = Element::with("Item", [key_text, value]);
        if self.minor_version >= 1 && key != LAST_MODIFIED {
            let time = clock::encode(now);
            item.push(Element::with_text("LastModificationTime", &time));
        }
        let meta = self.meta_mut()?;
        if meta.child("CustomData").is_none() {
            meta.push(Element::new("CustomData"));
        }
        meta.child_mut("CustomData")
            .ok_or(Error::BadXml)?
            .push(item);
        Ok(())
    }

    pub(crate) fn remove(&mut self, gone: impl Fn(&str) -> bool) -> Result<()> {
        if let Some(data) = self.meta_mut()?.child_mut("CustomData") {
            data.remove_elements(|e| {
                e.name == "Item" && e.text_of("Key").is_some_and(|k| gone(&k))
            });
        }
        Ok(())
    }

    /// Replaces our own values, and nothing else, with those of `other`.
    pub(crate) fn take_own_items(&mut self, other: &Database) -> Result<()> {
        self.remove(|k| k.starts_with(PREFIX))?;
        let own = |e: &&Element| e.text_of("Key").is_some_and(|k| k.starts_with(PREFIX));
        let own: Vec<Element> = other.items().filter(own).cloned().collect();
        let own = own.into_iter().map(|mut e| {
            reseal(&mut e, &other.sealer, &self.sealer);
            e
        });
        let own: Vec<Element> = own.collect();
        let meta = self.meta_mut()?;
        if meta.child("CustomData").is_none() {
            meta.push(Element::new("CustomData"));
        }
        let data = meta.child_mut("CustomData").ok_or(Error::BadXml)?;
        own.into_iter().for_each(|e| data.push(e));
        Ok(())
    }

    pub(crate) fn touch_items(&mut self, now: i64) -> Result<()> {
        self.put(LAST_MODIFIED, &clock::words(now), now)
    }

    pub fn key_id(&self) -> Option<Id> {
        key_id(self.public_data.as_ref())
    }

    pub(crate) fn set_key_id(&mut self, id: &Id) {
        self.public_data
            .get_or_insert_default()
            .set(KEY_ID, Value::Bytes(id.to_vec()));
    }

    /// The periods this vault had before the present one, oldest first.
    pub(crate) fn past_periods(&self) -> Vec<Id> {
        let text = self.get(PAST_PERIODS);
        let ids = text.iter().flat_map(|t| t.split(' '));
        ids.filter_map(base64).collect()
    }

    /// Starts a new period and remembers the one that ends, if there was one.
    pub(crate) fn next_period(&mut self, id: &Id, now: i64) -> Result<()> {
        let mut past = self.past_periods();
        past.extend(self.key_id().filter(|old| !past.contains(old)));
        self.set_key_id(id);
        if past.is_empty() {
            return Ok(());
        }
        let past: Vec<String> = past.iter().map(|id| Base64::encode_string(id)).collect();
        self.put(PAST_PERIODS, &past.join(" "), now)
    }

    pub(crate) fn vault_id(&self) -> Option<Id> {
        base64(&self.get(VAULT_ID)?)
    }

    pub(crate) fn set_vault_id(&mut self, id: &Id, now: i64) -> Result<()> {
        self.put(VAULT_ID, &Base64::encode_string(id), now)
    }

    pub(crate) fn revision(&self) -> Option<u64> {
        let revision = self.get(REVISION)?.parse().ok();
        revision.filter(|r| *r <= MAX_REVISION)
    }

    pub(crate) fn set_revision(&mut self, revision: u64, now: i64) -> Result<()> {
        self.put(REVISION, &revision.to_string(), now)
    }

    pub(crate) fn version_key(&self) -> Option<Secret> {
        let mut out = Secret::default();
        let text = self.get(VERSION_KEY)?;
        (Base64::decode(&*text, out.as_mut_slice()).ok()?.len() == 32).then_some(out)
    }

    pub(crate) fn set_version_key(&mut self, key: &[u8; 32], now: i64) -> Result<()> {
        let text = Zeroizing::new(Base64::encode_string(key));
        self.put(VERSION_KEY, &text, now)
    }

    /// Records the present password period, salt and parameters.
    pub(crate) fn set_key_check(&mut self, key: &TransformedKey, now: i64) -> Result<()> {
        let version_key = self.version_key().ok_or(Error::SelfCheck)?;
        let check = KeyCheck {
            key_id: self.key_id().ok_or(Error::SelfCheck)?,
            kdf: Base64::encode_string(&self.kdf.to_dict().serialize()?),
            mac: key_mac(&version_key, key)?.finalize().into_bytes().into(),
        };
        let text = serde_json::to_string(&check).map_err(|_| Error::SelfCheck)?;
        self.put(KEY_CHECK, &text, now)
    }

    /// Whether the password is still the one of the recorded period. `key` is
    /// what the present header derives from `composite`. A costly derivation
    /// is only done again for a vault this computer knows, or if the file asked
    /// for as much just now.
    pub(crate) fn key_check_holds(
        &self,
        key: &TransformedKey,
        composite: &CompositeKey,
        known: bool,
        physical_memory: u64,
    ) -> bool {
        let holds = || {
            let check: KeyCheck = serde_json::from_str(&self.get(KEY_CHECK)?).ok()?;
            let version_key = self.version_key()?;
            if self.key_id()? != check.key_id {
                return None;
            }
            let dict = VariantDict::parse(&Base64::decode_vec(&check.kdf).ok()?).ok()?;
            let kdf = KdfParams::from_dict(&dict).ok()?;
            // Another salt: the file was saved by a program that renews it.
            let again = if kdf == self.kdf {
                None
            } else if kdf.is_costly() && !known && !kdf.is_within(&self.kdf) {
                return None;
            } else {
                Some(kdf.derive(composite, physical_memory).ok()?)
            };
            let mac = key_mac(&version_key, again.as_ref().unwrap_or(key)).ok()?;
            mac.verify_slice(&check.mac).ok()
        };
        holds().is_some()
    }

    pub(crate) fn recovery(&self) -> Option<Recovery> {
        serde_json::from_str(&self.get(RECOVERY)?).ok()
    }

    pub(crate) fn set_recovery(&mut self, recovery: Option<&Recovery>, now: i64) -> Result<()> {
        let Some(recovery) = recovery else {
            return self.remove(|k| k == RECOVERY);
        };
        let text = serde_json::to_string(recovery).map_err(|_| Error::SelfCheck)?;
        self.put(RECOVERY, &text, now)
    }

    /// All stored grants by their full key. `None` if one is there twice.
    pub(crate) fn grants(&self) -> Option<BTreeMap<String, String>> {
        let mut all = BTreeMap::new();
        for item in self.items() {
            let key = item.text_of("Key").unwrap_or_default();
            if key.starts_with(GRANT) {
                let value = item.text_of("Value").unwrap_or_default();
                if all.insert(key, value).is_some() {
                    return None;
                }
            }
        }
        Some(all)
    }

    /// Removes the grants whose entry `keep` refuses, and those that name no
    /// entry. True if any went.
    pub(crate) fn retain_grants(&mut self, keep: impl Fn(&Id) -> bool) -> Result<bool> {
        let count = |db: &Self| db.items().count();
        let before = count(self);
        self.remove(|k| {
            k.strip_prefix(GRANT)
                .is_some_and(|id| !base64(id).is_some_and(|id| keep(&id)))
        })?;
        Ok(count(self) != before)
    }

    pub(crate) fn password_changed(&mut self, now: i64) -> Result<()> {
        self.meta_mut()?
            .set_text("MasterKeyChanged", &clock::encode(now));
        Ok(())
    }
}
