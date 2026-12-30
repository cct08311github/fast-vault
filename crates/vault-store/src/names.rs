//! Where each file lives and which names are ours.

use std::path::PathBuf;

use crate::{Error, KeyId};

#[derive(Debug, Clone)]
pub struct Layout {
    /// Local folder holding the vault; never a network or synced folder.
    pub root: PathBuf,
    /// Second backup location, if one is set up.
    pub second: Option<PathBuf>,
}

impl Layout {
    pub fn main(&self) -> PathBuf {
        self.root.join("vault.kdbx")
    }

    pub fn state(&self) -> PathBuf {
        self.root.join("state")
    }

    pub fn drafts(&self) -> PathBuf {
        self.root.join("drafts")
    }

    pub fn backups(&self) -> PathBuf {
        self.root.join("backups")
    }

    pub fn period(&self, key_id: &KeyId) -> PathBuf {
        self.backups().join(hex(key_id.iter().take(4)))
    }
}

fn hex<'a>(bytes: impl Iterator<Item = &'a u8>) -> String {
    bytes.map(|b| format!("{b:02x}")).collect()
}

/// The `<random>` part of our file names.
pub(crate) fn random() -> Result<String, Error> {
    let mut bytes = [0u8; 8];
    getrandom::fill(&mut bytes).map_err(|_| Error::Random)?;
    Ok(hex(bytes.iter()))
}

pub(crate) fn is_random(s: &str) -> bool {
    s.len() == 16 && s.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

fn number(s: &str) -> Option<u64> {
    let canonical = s.bytes().all(|b| b.is_ascii_digit()) && (s == "0" || !s.starts_with('0'));
    canonical.then(|| s.parse().ok())?
}

pub(crate) fn is_period(name: &str) -> bool {
    name.len() == 8 && name.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

pub(crate) const DAY: i64 = 86_400;
/// 9999-12-31 23:59:59 UTC, the last time a four-digit year can name.
const LAST_TIME: i64 = 253_402_300_799;

/// Year, month and day (UTC) of a day count since 1970, after Howard Hinnant.
pub(crate) fn civil(days: i64) -> (i64, i64, i64) {
    let z = days.clamp(0, LAST_TIME / DAY) + 719_468;
    let era = z / 146_097;
    let doe = z - era * 146_097;
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let day = doy - (153 * mp + 2) / 5 + 1;
    let month = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = yoe + era * 400 + i64::from(month <= 2);
    (year, month, day)
}

fn days(year: i64, month: i64, day: i64) -> i64 {
    let y = year - i64::from(month <= 2);
    let era = y / 400;
    let yoe = y - era * 400;
    let mp = (month + 9) % 12;
    let doy = (153 * mp + 2) / 5 + day - 1;
    era * 146_097 + yoe * 365 + yoe / 4 - yoe / 100 + doy - 719_468
}

/// `YYYYMMDD-HHMMSS` in UTC.
pub(crate) fn stamp(time: i64) -> String {
    let t = time.clamp(0, LAST_TIME);
    let (y, m, d) = civil(t / DAY);
    let s = t % DAY;
    let (h, min, sec) = (s / 3600, s / 60 % 60, s % 60);
    format!("{y:04}{m:02}{d:02}-{h:02}{min:02}{sec:02}")
}

fn unstamp(date: &str, clock: &str) -> Option<i64> {
    let digits = |s: &str, len| s.len() == len && s.bytes().all(|b| b.is_ascii_digit());
    if !digits(date, 8) || !digits(clock, 6) {
        return None;
    }
    let part = |s: &str, r: std::ops::Range<usize>| s.get(r)?.parse::<i64>().ok();
    let day = days(part(date, 0..4)?, part(date, 4..6)?, part(date, 6..8)?);
    let secs = part(clock, 0..2)? * 3600 + part(clock, 2..4)? * 60 + part(clock, 4..6)?;
    let time = day * DAY + secs;
    // Rejects dates such as month 13 or 31 February.
    (stamp(time) == format!("{date}-{clock}")).then_some(time)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BackupName {
    pub time: i64,
    pub revision: u64,
}

pub(crate) fn backup_name(time: i64, revision: u64) -> Result<String, Error> {
    Ok(format!(
        "vault-{}-{revision}-{}.kdbx",
        stamp(time),
        random()?
    ))
}

pub fn parse_backup(name: &str) -> Option<BackupName> {
    let rest = name.strip_prefix("vault-")?.strip_suffix(".kdbx")?;
    let mut parts = rest.split('-');
    let (date, clock) = (parts.next()?, parts.next()?);
    let (revision, rand) = (number(parts.next()?)?, parts.next()?);
    if parts.next().is_some() || !is_random(rand) {
        return None;
    }
    let time = unstamp(date, clock)?;
    Some(BackupName { time, revision })
}

pub(crate) fn recovery_name(time: i64) -> Result<String, Error> {
    Ok(format!("recovery-{}-{}.kdbx", stamp(time), random()?))
}

/// When a recovery file was made.
pub fn parse_recovery(name: &str) -> Option<i64> {
    let rest = name.strip_prefix("recovery-")?.strip_suffix(".kdbx")?;
    let mut parts = rest.split('-');
    let (date, clock, rand) = (parts.next()?, parts.next()?, parts.next()?);
    let ours = parts.next().is_none() && is_random(rand);
    ours.then(|| unstamp(date, clock))?
}

pub fn is_recovery(name: &str) -> bool {
    parse_recovery(name).is_some()
}

pub(crate) fn pending_name(revision: u64) -> Result<String, Error> {
    Ok(format!("vault.pending-{revision}-{}.kdbx", random()?))
}

pub(crate) const PREVIOUS: &str = "vault.previous-";

/// A main file held aside between the two non-replacing moves.
pub fn previous_name(revision: u64) -> Result<String, Error> {
    Ok(format!("{PREVIOUS}{revision}-{}.kdbx", random()?))
}

pub(crate) fn parse_pending(name: &str) -> Option<u64> {
    let rest = name
        .strip_prefix("vault.pending-")
        .or_else(|| name.strip_prefix(PREVIOUS))?
        .strip_suffix(".kdbx")?;
    let (revision, rand) = rest.split_once('-')?;
    is_random(rand).then(|| number(revision))?
}

pub(crate) fn is_draft(name: &str) -> bool {
    name.strip_suffix(".kdbx").is_some_and(is_random)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn stamps_are_utc_and_round_trip() {
        assert_eq!(stamp(0), "19700101-000000");
        assert_eq!(stamp(1_709_251_199), "20240229-235959");
        assert_eq!(stamp(i64::MIN), "19700101-000000");
        assert_eq!(stamp(i64::MAX), "99991231-235959");
        for t in [0, 951_782_400, 1_709_251_199, 4_102_444_800, LAST_TIME] {
            let name = backup_name(t, 7).unwrap();
            let want = BackupName {
                time: t,
                revision: 7,
            };
            assert_eq!(parse_backup(&name), Some(want));
        }
    }

    #[test]
    fn only_our_exact_names_match() {
        let good = "vault-20240229-235959-12-0123456789abcdef.kdbx";
        assert!(parse_backup(good).is_some());
        for bad in [
            "vault-20230229-235959-12-0123456789abcdef.kdbx",
            "vault-20240229-245959-12-0123456789abcdef.kdbx",
            "vault-20240229-235959-012-0123456789abcdef.kdbx",
            "vault-20240229-235959-+1-0123456789abcdef.kdbx",
            "vault-20240229-235959-12-0123456789ABCDEF.kdbx",
            "vault-20240229-235959-12-0123456789abcdef.kdbx.partial",
            "vault-20240229-235959-12-0123456789abcdef-x.kdbx",
            "vault-backup.kdbx",
            "recovery-20240229-235959-0123456789abcdef.kdbx",
        ] {
            assert_eq!(parse_backup(bad), None, "{bad}");
        }
        assert!(is_recovery(
            "recovery-20240229-235959-0123456789abcdef.kdbx"
        ));
        assert!(!is_recovery(good));
        assert_eq!(
            parse_pending("vault.pending-3-0123456789abcdef.kdbx"),
            Some(3)
        );
        assert_eq!(parse_pending("vault.pending-3-x.kdbx"), None);
        assert!(!is_draft("../0123456789abcdef.kdbx"));
    }
}
