//! Decisions that can be checked without operating the computer.

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

/// A name by itself cannot identify the test task. Both the single action
/// and its arguments must still point at the installation being removed.
pub fn test_task(dir: &Path, executable: &str, arguments: &str) -> bool {
    let expected = dir.join("machine-check.exe");
    let (Some(expected), Some(dir)) = (expected.to_str(), dir.to_str()) else {
        return false;
    };
    (executable == expected || executable == format!("\"{expected}\""))
        && arguments == format!("power loop --dir \"{dir}\"")
}

pub type Files = BTreeMap<PathBuf, [u8; 32]>;

#[derive(Clone, Default)]
pub struct Listing {
    pub files: Files,
    pub empty_period: bool,
}

impl Listing {
    pub fn matches(&self, expected: &Files) -> bool {
        !self.empty_period && self.files == *expected
    }
}

/// A readable mismatch is a failed check. Only an unreadable comparison
/// leaves the result unknown. Exercise the same decision for --sabotage.
pub fn matched_copies(
    comparison: Result<(Files, Listing), String>,
    sabotage: bool,
) -> Result<Option<Files>, String> {
    let (mine, mut theirs) = comparison?;
    if sabotage && theirs.matches(&mine) {
        theirs.files.pop_first();
    }
    Ok(theirs.matches(&mine).then_some(mine))
}

pub fn lock_delay(event: Option<u64>, locked: Option<u64>) -> Option<u64> {
    locked?.checked_sub(event?)
}

/// None means that input during the observation (or a missing reading)
/// prevents a verdict. Compare the two clocks over the actual interval,
/// allowing one polling step, even for a lock far earlier than expected.
pub fn idle_lock(elapsed: u64, idle: Option<u64>, locked: bool) -> Option<bool> {
    if idle?.saturating_add(100) < elapsed {
        return None;
    }
    Some(locked && (55_000..=75_000).contains(&elapsed))
}

/// The lock notification can arrive between sampling Windows and the editor.
/// Recheck the session once in that case, within the same observation.
pub fn screen_locked(
    seen: &mut bool,
    mut session_locked: impl FnMut() -> bool,
    editor_gone: impl FnOnce() -> bool,
) -> bool {
    *seen |= session_locked();
    let locked = editor_gone();
    if locked && !*seen {
        *seen = session_locked();
    }
    locked
}

pub fn cold_start(mode: &str, prepared: u64, now: u64, uptime: u64) -> bool {
    mode == "run"
        && uptime <= 900_000
        && now.checked_sub(uptime).is_some_and(|boot| prepared < boot)
}

pub fn positive(value: &str) -> Result<u64, String> {
    value
        .parse::<u64>()
        .ok()
        .filter(|n| *n > 0)
        .ok_or_else(|| "需要大於零的整數".into())
}

/// An interrupted append must never become the prefix of the next entry.
pub fn records(text: &str) -> Result<Vec<&str>, String> {
    if !text.is_empty() && !text.ends_with('\n') {
        return Err("紀錄最後一行沒有寫完，保留現場".into());
    }
    Ok(text.lines().collect())
}

/// Re-read a live log once if the snapshot ended in the middle of a write.
/// Never drop an incomplete row, even when the preceding rows would pass.
pub fn live_log(
    mut read: impl FnMut() -> Result<String, String>,
    wait: impl FnOnce(),
) -> Result<String, String> {
    let mut text = read()?;
    if !text.is_empty() && !text.ends_with('\n') {
        wait();
        let next = read()?;
        if !next.starts_with(&text) || !next.ends_with('\n') {
            return Err("紀錄尚未寫完或已變動，請保留現場核對".into());
        }
        text = next;
    }
    Ok(text)
}

/// Every continuation is a new file in the same identified folder. Its
/// name commits to the entire predecessor, including the interrupted row.
pub struct Segments {
    pub paths: Vec<PathBuf>,
    pub parts: Vec<String>,
    pub next: Option<PathBuf>,
}

pub fn segments(
    path: &Path,
    id: (u32, u64),
    names: &[String],
    mut read: impl FnMut(&Path, bool) -> Result<String, String>,
) -> Result<Segments, String> {
    use sha2::{Digest, Sha256};
    let invalid = "無法核對續測紀錄";
    let base = path.file_name().and_then(|s| s.to_str()).ok_or(invalid)?;
    let prefix = format!("{base}.resume-");
    let mut remaining: std::collections::BTreeSet<_> = names
        .iter()
        .filter(|name| name.to_ascii_lowercase().starts_with(&prefix))
        .collect();
    let mut paths = Vec::new();
    let mut parts = Vec::new();
    let mut left = 64_usize << 20;
    let mut name = base.to_owned();
    let next = loop {
        let current = path.with_file_name(&name);
        let text = read(&current, remaining.is_empty())?;
        left = left.checked_sub(text.len()).ok_or(invalid)?;
        paths.push(current);
        let torn = !text.is_empty() && !text.ends_with('\n');
        if torn {
            let digest = Sha256::new()
                .chain_update(id.0.to_le_bytes())
                .chain_update(id.1.to_le_bytes())
                .chain_update(name.as_bytes())
                .chain_update([0])
                .chain_update(text.as_bytes())
                .finalize();
            name.clone_from(&prefix);
            for byte in digest {
                use std::fmt::Write;
                write!(&mut name, "{byte:02x}").map_err(|_| invalid)?;
            }
        }
        parts.push(text);
        if !torn || !remaining.remove(&name) {
            break torn.then(|| path.with_file_name(name));
        }
    };
    if !remaining.is_empty() {
        return Err(invalid.into());
    }
    Ok(Segments { paths, parts, next })
}

#[derive(Default)]
pub struct SavedLog {
    pub last: u64,
    // The old loop could skip a single acknowledgement after a cut.
    missing: Vec<u64>,
    interrupted: Vec<u64>,
    unreported: bool,
}

impl SavedLog {
    pub fn interrupted(&self) -> bool {
        !self.interrupted.is_empty()
    }

    /// An interrupted acknowledgement is evidence that the save returned.
    /// Never start a second save until the first has been acknowledged.
    pub fn catch_up(&self, actual: u64, sabotage: bool) -> Option<bool> {
        match actual.checked_sub(self.last) {
            Some(0) if !sabotage && !self.unreported => Some(false),
            Some(1) if !sabotage => Some(true),
            _ => None,
        }
    }
}

pub fn saved_logs(parts: &[impl AsRef<str>]) -> Result<SavedLog, String> {
    let invalid = "存檔紀錄順序不符";
    let mut saved = SavedLog::default();
    for (i, part) in parts.iter().enumerate() {
        let mut text = part.as_ref();
        if i == 0 {
            text = text.strip_prefix("0\n").ok_or("缺少初次存檔紀錄")?;
        }
        if i + 1 < parts.len() && (text.is_empty() || text.ends_with('\n')) {
            return Err(invalid.into());
        }
        for line in text.split_inclusive('\n') {
            let Some(row) = line.strip_suffix('\n') else {
                let next = saved.last.checked_add(1).ok_or(invalid)?;
                if !next.to_string().starts_with(line) {
                    return Err(invalid.into());
                }
                saved.interrupted.push(saved.last);
                saved.unreported = true;
                continue;
            };
            let next = positive(row)?;
            if row.starts_with(['+', '0']) {
                return Err(invalid.into());
            }
            match next.checked_sub(saved.last) {
                Some(1) => (),
                Some(2) if !saved.unreported => saved.missing.push(next - 1),
                _ => return Err(invalid.into()),
            }
            saved.last = next;
            saved.unreported = false;
        }
    }
    if parts.is_empty() {
        return Err(invalid.into());
    }
    Ok(saved)
}

#[cfg(test)]
fn last_saved(text: &str) -> Result<u64, String> {
    records(text)?;
    Ok(saved_logs(&[text])?.last)
}

/// wevtutil supplies a single System event selected by provider and ID.
/// Use only the UTC timestamp and record number, never localized messages.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct BootEvent {
    record: u64,
    utc: i128,
}

impl BootEvent {
    pub fn read(bytes: &[u8]) -> Option<Option<Self>> {
        // /uni:true redirects UTF-16LE, with or without the byte order mark.
        let (pairs, rest) = bytes.as_chunks::<2>();
        if !rest.is_empty() {
            return None;
        }
        let words: Vec<_> = pairs.iter().copied().map(u16::from_le_bytes).collect();
        let text = String::from_utf16(&words).ok()?;
        let xml = text.trim_start_matches('\u{feff}').trim();
        if xml.is_empty() {
            return Some(None);
        }
        let (system, tail) = xml.split_once("<System>")?.1.split_once("</System>")?;
        if !tail.ends_with("</Event>") || tail.contains("<System>") {
            return None;
        }
        let id = system
            .split_once("<EventRecordID>")?
            .1
            .split_once("</EventRecordID>")?
            .0;
        let record = positive(id).ok()?;
        let value = system.split_once("<TimeCreated SystemTime=")?.1;
        let quote = value.chars().next().filter(|c| matches!(c, '\'' | '"'))?;
        let stamp = value
            .strip_prefix(quote)?
            .split_once(quote)?
            .0
            .strip_suffix('Z')?;
        let (whole, fraction) = stamp.split_once('.').unwrap_or((stamp, ""));
        if whole.len() != 19
            || !whole.is_ascii()
            || fraction.len() > 9
            || !fraction.bytes().all(|b| b.is_ascii_digit())
        {
            return None;
        }
        let (day, clock) = whole.split_once('T')?;
        let (year, rest) = day.split_once('-')?;
        let (month, day) = rest.split_once('-')?;
        let (hour, rest) = clock.split_once(':')?;
        let (minute, second) = rest.split_once(':')?;
        let date = time::Date::from_calendar_date(
            year.parse().ok()?,
            time::Month::try_from(month.parse::<u8>().ok()?).ok()?,
            day.parse().ok()?,
        )
        .ok()?;
        let utc = date
            .with_hms_nano(
                hour.parse().ok()?,
                minute.parse().ok()?,
                second.parse().ok()?,
                format!("{fraction:0<9}").parse().ok()?,
            )
            .ok()?
            .assume_utc()
            .unix_timestamp_nanos();
        Some(Some(Self { record, utc }))
    }

    /// Uptime is only a cross-check on event 12. It can start after event 41.
    /// Buffered events need not be appended in timestamp order.
    pub fn cut(
        self,
        boot: u64,
        now: u64,
        power: Option<Self>,
        shutdown: Option<Self>,
    ) -> &'static str {
        let second = 1_000_000_000;
        let end = (i128::from(now) + 1) * second;
        if (self.utc - i128::from(boot) * second).abs() >= 30 * second || self.utc >= end {
            return "unknown";
        }
        let earlier = |e: Self| e.record < self.record && e.utc < self.utc;
        if power.is_none_or(earlier) && shutdown.is_none_or(earlier) {
            return "no";
        }
        match (power, shutdown) {
            (Some(a), Some(b))
                if a.record > self.record
                    && b.record > self.record
                    && a.record != b.record
                    && self.utc <= a.utc
                    && a.utc <= b.utc
                    && b.utc < end =>
            {
                "yes"
            }
            _ => "unknown",
        }
    }
}

/// Keep missed observations in order with successful checks. A separate
/// total cannot show which boots actually ran the saving loop.
pub const SKIPPED: &str = "SKIP ack-dir";
pub const RELEASE_CUTS: u64 = 10;

#[derive(Default)]
pub struct Boots {
    pub total: usize,
    pub missed: usize,
    pub cuts: u64,
    pub unknown: usize,
    pub latest: Option<u64>,
    pub recovered: usize,
    pub pending: bool,
}

impl Boots {
    pub fn passed(&self, target: u64) -> bool {
        !self.pending && self.cuts >= target.max(RELEASE_CUTS)
    }

    pub fn same_boot(&self, boot: u64) -> Option<bool> {
        if boot == 0 {
            return None;
        }
        match self.latest {
            Some(prev) if prev.abs_diff(boot) < 60 => Some(true),
            Some(prev) if prev > boot => None,
            _ => Some(false),
        }
    }
}

/// A definite failure has priority even if another record is damaged.
pub fn observed_failure(parts: &[impl AsRef<str>]) -> bool {
    parts.iter().any(|part| {
        part.as_ref()
            .lines()
            .any(|line| line.split_whitespace().nth(2) == Some("FAIL"))
    })
}

/// Reconstruct the baseline from both logs. A cut in either log invalidates
/// the next observation, never earlier complete results. With the log disk
/// absent we may only check ordering, not confirm counts or resume a log.
pub fn boot_logs(parts: &[impl AsRef<str>], saves: Option<&SavedLog>) -> Result<Boots, String> {
    let invalid = "開機檢查紀錄不完整或順序不符";
    let mut summary = Boots::default();
    let mut count = 0;
    let mut baseline = false;
    let mut missing = saves.into_iter().flat_map(|s| &s.missing).peekable();
    let mut interrupted = saves.into_iter().flat_map(|s| &s.interrupted).peekable();
    for (i, part) in parts.iter().enumerate() {
        let text = part.as_ref();
        let active = i + 1 == parts.len();
        if !active && (text.is_empty() || text.ends_with('\n')) {
            return Err(invalid.into());
        }
        for line in text.split_inclusive('\n') {
            let torn = !line.ends_with('\n');
            let row = line.strip_suffix('\n').unwrap_or(line);
            if torn {
                if count == 0 || (active && saves.is_none()) {
                    return Err(invalid.into());
                }
                summary.recovered += 1;
                baseline = false;
                if SKIPPED.starts_with(row) {
                    continue;
                }
            } else if row == SKIPPED {
                summary.missed += 1;
                baseline = false;
                continue;
            }
            let (boot, rest) = row
                .strip_prefix("boot=")
                .and_then(|s| s.split_once(" cut="))
                .ok_or(invalid)?;
            let boot = positive(boot)?;
            let (cut, rest) = rest.split_once(" PASS count=").ok_or(invalid)?;
            let (saved, backups) = rest.split_once(" backups=").ok_or(invalid)?;
            let saved = positive(saved)?;
            let repeated = summary.same_boot(boot).ok_or(invalid)?;
            if repeated != (cut == "same-boot")
                || !matches!(cut, "yes" | "no" | "same-boot" | "unknown")
            {
                return Err(invalid.into());
            }
            if !repeated {
                summary.latest = Some(boot);
            }
            if (!torn || !backups.is_empty()) && positive(backups)?.to_string() != backups
                || row != format!("boot={boot} cut={cut} PASS count={saved} backups={backups}")
                || saved <= count
                || saves.is_some_and(|s| saved > s.last || torn && active && saved != s.last)
            {
                return Err(invalid.into());
            }
            // The old loop's only legitimate gap was just before a boot
            // check. An unexplained hole in the middle is not recoverable.
            if let Some(&missed) = missing.next_if(|&&n| n <= saved)
                && saved - missed != 1
            {
                return Err(invalid.into());
            }
            count = saved;
            while let Some(&after) = interrupted.next_if(|&&after| after < saved) {
                // The interrupted save was acknowledged before the next
                // boot's own save. It cannot be that boot's PASS count.
                if saved - after == 1 {
                    return Err(invalid.into());
                }
                summary.recovered += 1;
                baseline = false;
            }
            if torn {
                continue;
            }
            summary.total += 1;
            match cut {
                "yes" if baseline => summary.cuts += 1,
                "unknown" => summary.unknown += 1,
                _ => (),
            }
            baseline = true;
        }
    }
    if missing.next().is_some() {
        return Err(invalid.into());
    }
    for _ in interrupted {
        summary.recovered += 1;
        baseline = false;
    }
    summary.pending = !baseline;
    Ok(summary)
}

#[cfg(test)]
fn boots(text: &str, last: u64) -> Result<Boots, String> {
    records(text)?;
    boot_logs(
        &[text],
        Some(&SavedLog {
            last,
            ..SavedLog::default()
        }),
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn early_idle_locks_fail_unless_input_interrupted_the_observation() {
        assert_eq!(idle_lock(30_000, Some(30_000), true), Some(false));
        assert_eq!(idle_lock(30_000, Some(10_000), true), None);
        assert_eq!(idle_lock(60_000, Some(59_990), true), Some(true));
        assert_eq!(idle_lock(60_000, Some(55_000), true), None);
        assert_eq!(idle_lock(60_000, None, true), None);
        assert_eq!(idle_lock(90_000, Some(90_000), false), Some(false));
        assert_eq!(idle_lock(90_000, Some(58_000), false), None);
        for ms in [54_999, 55_000, 75_000, 75_001] {
            assert_eq!(
                idle_lock(ms, Some(ms), true),
                Some(ms == 55_000 || ms == 75_000)
            );
        }
    }

    #[test]
    fn the_test_task_must_point_at_this_copy_only() {
        let dir = Path::new("test folder");
        let exe = dir.join("machine-check.exe");
        let exe = exe.to_str().unwrap();
        let args = "power loop --dir \"test folder\"";
        assert!(test_task(dir, exe, args));
        assert!(test_task(dir, &format!("\"{exe}\""), args));
        assert!(!test_task(dir, "other.exe", args));
        assert!(!test_task(dir, exe, "power loop --dir \"other\""));
        assert!(!test_task(dir, exe, &format!("{args} --other")));
    }

    #[test]
    fn a_readable_mismatch_is_decisive() {
        let mine = Files::from([("backup".into(), [1; 32])]);
        let listing = |files| Listing {
            files,
            empty_period: false,
        };
        let same = Ok((mine.clone(), listing(mine.clone())));
        assert_eq!(matched_copies(same.clone(), false), Ok(Some(mine.clone())));
        assert_eq!(matched_copies(same, true), Ok(None));
        let changed = Files::from([("backup".into(), [2; 32])]);
        assert_eq!(
            matched_copies(Ok((mine.clone(), listing(changed))), false),
            Ok(None)
        );
        assert_eq!(
            matched_copies(Ok((mine, Listing::default())), false),
            Ok(None)
        );
        assert!(matched_copies(Err("讀取失敗".into()), false).is_err());
    }

    #[test]
    fn an_empty_period_is_incomplete_even_if_the_rest_matches() {
        let mine = Files::from([("backup".into(), [1; 32])]);
        let theirs = Listing {
            files: mine.clone(),
            empty_period: true,
        };
        assert!(!theirs.matches(&mine));
        assert_eq!(matched_copies(Ok((mine, theirs)), false), Ok(None));
    }

    #[test]
    fn a_live_log_must_include_every_complete_record() {
        let read = |next: &str| {
            let mut lines = ["0\n1", next].into_iter();
            live_log(|| Ok(lines.next().unwrap().to_string()), || {})
        };
        assert_eq!(read("0\n1\n2\n").unwrap(), "0\n1\n2\n");
        assert!(read("0\n1").is_err());
        assert!(read("0\n").is_err());
        assert!(read("0\n2\n").is_err());
        assert!(last_saved(&read("0\n1\n5\n").unwrap()).is_err());
        assert!(live_log(|| Err("無法讀取".into()), || panic!()).is_err());
        assert_eq!(live_log(|| Ok("0\n".into()), || panic!()).unwrap(), "0\n");
    }

    #[test]
    fn screen_lock_can_arrive_between_the_two_samples() {
        for locked in [true, false] {
            let mut windows = [false, locked].into_iter();
            let mut seen = false;
            assert!(screen_locked(
                &mut seen,
                || windows.next().unwrap(),
                || true
            ));
            assert_eq!(seen, locked);
        }
        let mut seen = false;
        assert!(!screen_locked(&mut seen, || true, || false));
        assert!(screen_locked(&mut seen, || false, || true));
        assert!(seen);
    }

    #[test]
    fn evidence_must_follow_event() {
        let at = 9_000_000_000;
        assert_eq!(lock_delay(Some(at), Some(at - 1)), None);
        assert_eq!(lock_delay(None, Some(at)), None);
        assert_eq!(lock_delay(Some(at), Some(at + 10_001)), Some(10_001));
    }

    #[test]
    fn prepare_must_precede_this_boot() {
        assert!(!cold_start("all", 1, 1_000_000, 10));
        assert!(!cold_start("run", 999_999, 1_000_000, 10));
        assert!(cold_start("run", 1, 1_000_000, 900_000));
        assert!(!cold_start("run", 1, 1_000_000, 900_001));
    }

    #[test]
    fn interrupted_or_invalid_records_cannot_pass() {
        for bad in ["", "0", "-1", "20x"] {
            assert!(positive(bad).is_err());
        }
        for bad in [
            "",
            "0\n1",
            "0\n1\n2",
            "0\n1\n\0\n",
            "0\n1\n1\n",
            "0\n3\n",
            "0\n\n",
            "1\n",
        ] {
            assert!(last_saved(bad).is_err());
        }
        assert_eq!(last_saved("0\n1\n3\n").unwrap(), 3);
    }

    #[test]
    fn each_continuation_is_bound_to_its_folder_and_every_preceding_byte() {
        let base = Path::new("saved.log");
        let load = |id, names: &[String], original: &str| {
            segments(base, id, names, |path, active| {
                Ok(if path == base {
                    original
                } else if active {
                    ""
                } else {
                    "2\n3"
                }
                .to_owned())
            })
        };
        let id = (1, 2);
        let original = "0\n1\n2";
        let next = load(id, &[], original).unwrap().next.unwrap();
        let first = next.to_str().unwrap().to_owned();
        let one = vec![first.clone()];
        let resumed = load(id, &one, original).unwrap();
        assert_eq!(resumed.paths, [base, &next]);
        assert!(resumed.next.is_none());
        assert_eq!(
            saved_logs(&resumed.parts).unwrap().catch_up(2, false),
            Some(true)
        );
        assert!(load((1, 3), &one, original).is_err());
        assert!(load(id, &one, "0\n1\n3").is_err());
        assert!(load(id, &one, "0\n1\n2\n").is_err());
        assert!(
            load(
                id,
                &[first.clone(), "saved.log.resume-unknown".into()],
                original
            )
            .is_err()
        );
        let second = segments(base, id, &one, |path, _| {
            Ok(if path == base { original } else { "2\n3" }.to_owned())
        })
        .unwrap()
        .next
        .unwrap()
        .to_str()
        .unwrap()
        .to_owned();
        assert!(load(id, std::slice::from_ref(&second), original).is_err());
        let again = load(id, &[first, second], original).unwrap();
        assert_eq!(again.parts, [original, "2\n3", ""]);
        assert_eq!(
            saved_logs(&again.parts).unwrap().catch_up(3, false),
            Some(true)
        );
    }

    #[test]
    fn a_verified_but_unreported_save_is_recorded_before_the_next_save() {
        let first = saved_logs(&["0\n1\n"]).unwrap();
        assert_eq!(first.catch_up(1, false), Some(false));
        assert_eq!(first.catch_up(2, false), Some(true));
        assert_eq!(first.catch_up(0, false), None);
        assert_eq!(first.catch_up(3, false), None);
        assert_eq!(first.catch_up(1, true), None);
        assert_eq!(first.catch_up(3, true), None);
        let second = saved_logs(&["0\n1\n2\n"]).unwrap();
        assert_eq!(second.catch_up(3, false), Some(true));
        for parts in [
            vec!["0\n1\n2"],
            vec!["0\n1\n2", ""],
            vec!["0\n1\n2", "2", ""],
        ] {
            let cut = saved_logs(&parts).unwrap();
            assert_eq!(cut.catch_up(1, false), None);
            assert_eq!(cut.catch_up(2, false), Some(true));
            assert_eq!(cut.catch_up(3, false), None);
        }
        for parts in [
            vec!["0\n1\n3"],
            vec!["0\n1\n2x"],
            vec!["0\n1\n2", "3\n"],
            vec!["0\n1\n", "2\n"],
            vec!["0\n\n1\n2"],
        ] {
            assert!(saved_logs(&parts).is_err());
        }
    }

    #[test]
    fn a_recovered_log_preserves_previous_cuts_and_requires_another_baseline() {
        let two =
            "boot=100 cut=no PASS count=1 backups=1\nboot=300 cut=yes PASS count=2 backups=1\n";
        let baseline = "boot=700 cut=yes PASS count=4 backups=2\n";
        let after = "boot=900 cut=yes PASS count=5 backups=2\n";
        let saved = saved_logs(&["0\n1\n2\n3\n4\n5\n"]).unwrap();
        for tail in ["SKIP ack", "boot=500 cut=yes PASS count=3 backups=1"] {
            let damaged = format!("{two}{tail}");
            let pending = boot_logs(&[damaged.as_str(), ""], Some(&saved)).unwrap();
            assert!(pending.pending);
            assert_eq!(pending.cuts, 1);
            let next = format!("{baseline}{after}");
            let history = boot_logs(&[damaged.as_str(), &next], Some(&saved)).unwrap();
            assert_eq!(history.total, 4);
            assert_eq!(history.cuts, 2);
            assert!(!history.pending);
        }
        let repaired = saved_logs(&["0\n1\n2\n3", "3\n4\n5\n"]).unwrap();
        assert!(repaired.interrupted());
        let pending = boot_logs(&[two], Some(&repaired)).unwrap();
        assert!(pending.pending);
        let history = boot_logs(&[format!("{two}{baseline}{after}")], Some(&repaired)).unwrap();
        assert_eq!(history.cuts, 2);
        assert!(!history.pending);
    }

    #[test]
    fn an_ambiguous_or_invalid_tail_never_erases_a_possible_failure() {
        let first = "boot=100 cut=no PASS count=1 backups=1\n";
        let saved = saved_logs(&["0\n1\n2\n"]).unwrap();
        for tail in [
            "b",
            "boot=300 cut=yes ",
            "boot=300 cut=yes F",
            "boot=300 cut=yes FAI",
            "boot=300 cut=yes PASS count=3 backups=1",
            "boot=300 cut=yes PASS count=1 backups=1",
            "boot=110 cut=yes PASS count=2 backups=1",
            "boot=300 cut=yes PASS count=2 backups=x",
            "SKIP ack-dir\ninvalid\nSKIP ack",
            "SKIP ack-x",
            "SKIP ack\n",
        ] {
            assert!(
                boot_logs(&[format!("{first}{tail}")], Some(&saved)).is_err(),
                "{tail}"
            );
        }
        for tail in ["FAIL", "FAIL\n", "FAIL\nSKIP ack", "FAIL\nbad\n"] {
            let log = format!("{first}boot=300 cut=yes {tail}");
            assert!(observed_failure(&[log]));
        }
        assert!(boot_logs(&[first, ""], Some(&saved)).is_err());
        let gap = saved_logs(&["0\n1\n3\n4\n"]).unwrap();
        assert!(boot_logs(&[first], Some(&gap)).is_err());
        for n in [2, 3, 4] {
            let log = format!("{first}boot=300 cut=yes PASS count={n} backups=1\n");
            assert_eq!(boot_logs(&[log], Some(&gap)).is_ok(), n == 3);
        }
    }

    fn xml_event(id: u64, time: &str) -> Vec<u8> {
        format!("\u{feff}<Event><System><TimeCreated SystemTime='{time}'/><EventRecordID>{id}</EventRecordID></System></Event>\r\n")
            .encode_utf16().flat_map(u16::to_le_bytes).collect()
    }

    #[test]
    fn the_boot_marker_precedes_the_power_event_even_when_uptime_does_not() {
        let event = |id, time| BootEvent::read(&xml_event(id, time)).unwrap().unwrap();
        let start = event(7, "2027-01-01T10:40:27.6670000Z");
        let power = event(12, "2027-01-01T10:40:29.887Z");
        let end = event(9, "2027-01-01T10:40:36.791000000Z");
        let boot = 1_798_800_030;
        assert!(power.utc < i128::from(boot) * 1_000_000_000);
        assert_eq!(start.cut(boot, boot + 90, Some(power), Some(end)), "yes");
        assert_eq!(start.cut(boot, boot + 90, None, None), "no");
        let old = event(4, "2027-01-01T10:36:39.248Z");
        let last = event(3, "2027-01-01T10:36:46.686Z");
        assert_eq!(start.cut(boot, boot + 90, Some(old), Some(last)), "no");
        let check = |a, b| start.cut(boot, boot + 90, a, b);
        assert_eq!(check(Some(power), Some(last)), "unknown");
        assert_eq!(check(Some(old), Some(end)), "unknown");
        assert_eq!(check(Some(power), None), "unknown");
        assert_eq!(check(None, Some(end)), "unknown");
        assert_eq!(check(Some(end), Some(power)), "unknown");
        assert_eq!(
            check(Some(BootEvent { record: 2, ..power }), Some(end)),
            "unknown"
        );
        assert_eq!(
            check(Some(BootEvent { record: 13, ..old }), Some(end)),
            "unknown"
        );
        assert_eq!(start.cut(boot, boot + 3, Some(power), Some(end)), "unknown");
        assert_eq!(
            start.cut(boot + 60, boot + 90, Some(power), Some(end)),
            "unknown"
        );
    }

    #[test]
    fn unreadable_event_output_is_not_a_clean_boot() {
        assert_eq!(BootEvent::read(&[]), Some(None));
        assert_eq!(BootEvent::read(&[255, 254]), Some(None));
        assert_eq!(BootEvent::read(&[3]), None);
        assert_eq!(BootEvent::read(&xml_event(1, "2027-02-29T10:40:27Z")), None);
        assert_eq!(
            BootEvent::read(&xml_event(1, "2027-01-01T10:40:27+08:00")),
            None
        );
        assert_eq!(BootEvent::read(&xml_event(0, "2027-01-01T10:40:27Z")), None);
        let event = xml_event(1, "2027-01-01T10:40:27Z");
        assert!(BootEvent::read(&event[2..]).unwrap().is_some());
        assert_eq!(BootEvent::read(&event[..event.len() - 8]), None);
        assert_eq!(BootEvent::read(&event.repeat(2)), None);
    }

    #[test]
    fn the_release_needs_ten_real_cuts_and_keeps_a_higher_target() {
        let mut log = String::new();
        for n in 1..=101 {
            log.push_str(&format!(
                "boot={} cut=yes PASS count={n} backups=1\n",
                n * 100
            ));
            let history = boots(&log, n).unwrap();
            assert_eq!(history.passed(1), n >= 11);
            assert_eq!(history.passed(10), n >= 11);
            assert_eq!(history.passed(100), n == 101);
            assert!(!history.passed(101));
        }
        log.push_str("SKIP ack-dir\n");
        assert!(!boots(&log, 101).unwrap().passed(1));
        log.push_str("boot=10300 cut=yes PASS count=102 backups=1\n");
        assert!(boots(&log, 102).unwrap().passed(100));
        assert_eq!(boots(&log, 102).unwrap().cuts, 100);
    }

    #[test]
    fn a_restart_of_the_writer_and_an_unknown_boot_cannot_finish_a_trial() {
        let mut log = String::new();
        for n in 1..=10 {
            log.push_str(&format!(
                "boot={} cut=yes PASS count={n} backups=1\n",
                n * 100
            ));
        }
        log.push_str("boot=1001 cut=same-boot PASS count=11 backups=1\n");
        log.push_str("boot=1100 cut=unknown PASS count=12 backups=1\n");
        let trial = boots(&log, 12).unwrap();
        assert_eq!((trial.cuts, trial.unknown), (9, 1));
        assert!(!trial.passed(10));
        log.push_str("boot=1200 cut=yes PASS count=13 backups=1\n");
        assert!(boots(&log, 13).unwrap().passed(10));
        log.push_str("SKIP ack-dir\n");
        assert!(!boots(&log, 13).unwrap().passed(10));
    }

    #[test]
    fn clock_rollback_is_rejected_before_logging_a_boot() {
        let first = "boot=1000 cut=no PASS count=1 backups=1\n";
        let history = boots(first, 1).unwrap();
        assert_eq!(history.same_boot(0), None);
        assert_eq!(history.same_boot(800), None);
        assert_eq!(history.same_boot(940), None);
        assert_eq!(history.same_boot(941), Some(true));
        assert_eq!(history.same_boot(1060), Some(false));
        assert!(
            boots(
                &format!("{first}boot=800 cut=yes PASS count=2 backups=1\n"),
                2
            )
            .is_err()
        );
    }

    #[test]
    fn a_skipped_check_requires_a_fresh_baseline_before_counting_another_cut() {
        let first = "boot=100 cut=no PASS count=1 backups=1\n";
        let again = "boot=300 cut=yes PASS count=2 backups=1\n";
        let next = "boot=500 cut=yes PASS count=3 backups=1\n";
        let recovered = format!("{first}{SKIPPED}\n{again}");
        let history = boots(&recovered, 2).unwrap();
        assert_eq!(history.total, 2);
        assert_eq!(history.missed, 1);
        assert_eq!(history.cuts, 0);
        assert_eq!(boots(&format!("{recovered}{next}"), 3).unwrap().cuts, 1);
        let twice = format!("{first}{again}{SKIPPED}\n{SKIPPED}\n{next}");
        let history = boots(&twice, 3).unwrap();
        assert_eq!(history.missed, 2);
        assert_eq!(history.cuts, 1);
        for invalid in [
            "SKIP ack",
            "SKIP ack\n",
            "SKIP ack-dir",
            "SKIP ack-dir extra\n",
        ] {
            assert!(boots(&format!("{first}{invalid}"), 1).is_err());
        }
    }

    #[test]
    fn count_only_distinct_verified_restarts_after_a_baseline() {
        let first = "boot=100 cut=yes PASS count=1 backups=1\n";
        assert_eq!(boots(first, 1).unwrap().cuts, 0);
        let second = format!("{first}boot=300 cut=yes PASS count=2 backups=1\n");
        assert_eq!(boots(&second, 2).unwrap().cuts, 1);
        assert!(boots(&second, 1).is_err());
        assert!(boots(second.trim_end(), 2).is_err());
        assert!(boots(&second.replace("300", "110"), 2).is_err());
        assert!(boots(&format!("{second}boot=400 cut=yes PASS\n"), 3).is_err());
        let failed = format!("{second}boot=400 cut=yes FAIL\n");
        assert!(observed_failure(&[&failed]));
        assert!(boots(&failed, 2).is_err());
    }
}
