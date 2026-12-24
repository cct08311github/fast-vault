//! Which hosts may be supplied with an entry's password (design 9.2 and 9.5).

use std::collections::{BTreeMap, BTreeSet};

use hmac::{Hmac, KeyInit, Mac};
use serde::{Deserialize, Deserializer};
use serde_json::Value;
use sha2::Sha256;
use zeroize::Zeroizing;

// Far above 200 hosts, the most one offer can carry.
const MAX_GRANT_BYTES: usize = 256 * 1024;
const VERSION: u32 = 1;

#[derive(Deserialize, Clone, Copy, PartialEq, Eq)]
#[serde(rename_all = "lowercase")]
pub enum Protocol {
    Rdp,
    Ssh,
}

#[derive(Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct Fingerprint {
    pub key_type: String,
    pub sha256: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Host {
    pub id: String,
    pub protocol: Protocol,
    pub address: String,
    pub port: u16,
    // `deserialize_with` makes the key mandatory: "none" has to be written as null.
    #[serde(deserialize_with = "written")]
    pub fingerprint: Option<Fingerprint>,
}

fn written<'de, D: Deserializer<'de>>(d: D) -> Result<Option<Fingerprint>, D::Error> {
    Option::deserialize(d)
}

impl Host {
    fn is_valid(&self) -> bool {
        let fingerprint = match &self.fingerprint {
            Some(f) => !f.key_type.is_empty() && !f.sha256.is_empty(),
            None => self.protocol != Protocol::Ssh,
        };
        !self.id.is_empty() && !self.address.is_empty() && self.port != 0 && fingerprint
    }

    fn same(&self, other: &Host) -> bool {
        self.id == other.id
            && self.protocol == other.protocol
            && self.address.eq_ignore_ascii_case(&other.address)
            && self.port == other.port
            && self.fingerprint == other.fingerprint
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Grant {
    version: u32,
    /// The FastRemote account id.
    pub account: String,
    pub hosts: Vec<Host>,
}

impl Grant {
    /// `None` for anything not fully understood; a grant is never partly used.
    pub fn parse(raw: &str) -> Option<Grant> {
        if raw.len() > MAX_GRANT_BYTES || !has_object_shape(raw) {
            return None;
        }
        // Parsed from the text, not the `Value`, so that duplicate keys are seen.
        let grant: Grant = serde_json::from_str(raw).ok()?;
        (grant.version == VERSION
            && !grant.account.is_empty()
            && grant.hosts.iter().all(Host::is_valid))
        .then_some(grant)
    }

    pub fn matches(&self, account: &str, host: &Host) -> bool {
        self.account == account && self.hosts.iter().any(|h| h.same(host))
    }
}

// serde also accepts arrays for structs and `{"ssh":null}` for unit variants.
fn has_object_shape(raw: &str) -> bool {
    let Ok(value) = serde_json::from_str::<Value>(raw) else {
        return false;
    };
    value.is_object()
        && value["hosts"].as_array().is_some_and(|hosts| {
            hosts.iter().all(|h| {
                h.is_object()
                    && h["protocol"].is_string()
                    && (h["fingerprint"].is_null() || h["fingerprint"].is_object())
            })
        })
}

pub struct Supplied {
    pub grants: BTreeMap<String, Grant>,
    /// Account ids found in more than one entry, to be explained to the user.
    pub duplicated_accounts: BTreeSet<String>,
}

/// The usable grants among all stored ones, keyed like `all` by the CustomData
/// key, `FastVault.Grant.<entry UUID>`.
pub fn supplied(all: &BTreeMap<String, String>) -> Supplied {
    let mut grants: BTreeMap<String, Grant> = all
        .iter()
        .filter_map(|(key, raw)| Some((key.clone(), Grant::parse(raw)?)))
        .collect();
    let mut seen = BTreeSet::new();
    let duplicated_accounts: BTreeSet<String> = grants
        .values()
        .filter(|g| !seen.insert(g.account.as_str()))
        .map(|g| g.account.clone())
        .collect();
    grants.retain(|_, g| !duplicated_accounts.contains(&g.account));
    Supplied {
        grants,
        duplicated_accounts,
    }
}

fn mac(key: &[u8; 32], label: &str) -> Hmac<Sha256> {
    // HMAC pads a short key with zeros to the block size; doing it here avoids a fallible call.
    let mut block = Zeroizing::new([0u8; 64]);
    for (to, from) in block.iter_mut().zip(key) {
        *to = *from;
    }
    let mut mac = Hmac::<Sha256>::new((&*block).into());
    mac.update(label.as_bytes());
    mac
}

fn finish(mac: Hmac<Sha256>) -> [u8; 32] {
    mac.finalize().into_bytes().into()
}

// u32 LE length then the bytes. Every input comes from a file capped far below 4 GiB.
fn framed(mac: &mut Hmac<Sha256>, part: &str) {
    mac.update(&(part.len() as u32).to_le_bytes());
    mac.update(part.as_bytes());
}

/// Check value over all grants, in byte order of their keys.
pub fn digest(version_key: &[u8; 32], grants: &BTreeMap<String, String>) -> [u8; 32] {
    let mut mac = mac(version_key, "fastvault/v1/grants");
    for (key, value) in grants {
        framed(&mut mac, key);
        framed(&mut mac, value);
    }
    finish(mac)
}

fn truncated<const N: usize>(full: [u8; 32]) -> [u8; N] {
    let mut out = [0; N];
    for (to, from) in out.iter_mut().zip(full) {
        *to = from;
    }
    out
}

/// Changes when the user name or the password does (design 9.5).
pub fn credential_version(
    version_key: &[u8; 32],
    entry: &[u8; 16],
    username: &str,
    password: &str,
) -> [u8; 16] {
    let mut mac = mac(version_key, "fastvault/v1/credential-version");
    mac.update(entry);
    framed(&mut mac, username);
    framed(&mut mac, password);
    truncated(finish(mac))
}

pub fn version_key_id(version_key: &[u8; 32]) -> [u8; 8] {
    truncated(finish(mac(version_key, "fastvault/v1/version-key-id")))
}

/// `(domain, user)` from an entry's user name; `None` means do not supply.
pub fn split_account(protocol: Protocol, username: &str) -> Option<(&str, &str)> {
    let (domain, user) = match username.split_once('\\') {
        Some(parts) if protocol == Protocol::Rdp => parts,
        _ => ("", username),
    };
    let ambiguous = protocol == Protocol::Rdp && user.contains('\\');
    (!user.is_empty() && !ambiguous).then_some((domain, user))
}
