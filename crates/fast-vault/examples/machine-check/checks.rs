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

pub fn last_saved(text: &str) -> Result<u64, String> {
    let rows = records(text)?;
    let Some((&"0", rest)) = rows.split_first() else {
        return Err("缺少初次存檔紀錄".into());
    };
    rest.iter().try_fold(0, |last, row| {
        let next = positive(row)?;
        // The last save before the cut might not have been acknowledged.
        match next.checked_sub(last) {
            Some(1 | 2) => Ok(next),
            _ => Err("存檔紀錄順序不符".into()),
        }
    })
}

/// Keep missed observations in order with successful checks. A separate
/// total cannot show which boots actually ran the saving loop.
pub const SKIPPED: &str = "SKIP ack-dir";

#[derive(Default)]
pub struct Boots {
    pub total: usize,
    pub missed: usize,
    pub cuts: u64,
    pub unknown: usize,
    pub failures: usize,
    pub latest: Option<u64>,
}

impl Boots {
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

pub fn boots(text: &str, last: u64) -> Result<Boots, String> {
    let mut summary = Boots::default();
    let mut count = 0;
    let mut baseline = false;
    let invalid = "開機檢查紀錄不完整或順序不符";
    for line in records(text)? {
        if line == SKIPPED {
            summary.missed += 1;
            baseline = false;
            continue;
        }
        let mut fields = line.split_whitespace();
        let mut field = |prefix: &str| {
            fields
                .next()
                .and_then(|s| s.strip_prefix(prefix))
                .ok_or(invalid)
        };
        let boot = positive(field("boot=")?)?;
        let cut = field("cut=")?;
        summary.total += 1;
        match fields.next() {
            Some("FAIL") => {
                summary.failures += 1;
                continue;
            }
            Some("PASS") => (),
            _ => return Err(invalid.into()),
        }
        let saved = fields
            .next()
            .and_then(|s| s.strip_prefix("count="))
            .ok_or(invalid)?;
        let backups = fields
            .next()
            .and_then(|s| s.strip_prefix("backups="))
            .ok_or(invalid)?;
        positive(backups)?;
        let saved = positive(saved)?;
        if saved <= count || saved > last || fields.next().is_some() {
            return Err(invalid.into());
        }
        count = saved;
        let repeated = summary.same_boot(boot).ok_or(invalid)?;
        if repeated != (cut == "same-boot") {
            return Err(invalid.into());
        }
        match cut {
            "yes" if baseline => summary.cuts += 1,
            "unknown" => summary.unknown += 1,
            "yes" | "no" | "same-boot" => (),
            _ => return Err(invalid.into()),
        }
        if !repeated {
            summary.latest = Some(boot);
        }
        baseline = true;
    }
    Ok(summary)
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
        assert_eq!(
            boots(&format!("{second}boot=400 cut=yes FAIL\n"), 2)
                .unwrap()
                .failures,
            1
        );
    }
}
