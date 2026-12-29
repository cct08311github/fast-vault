//! Decisions that can be checked without operating the computer.

pub fn lock_delay(event: Option<u64>, locked: Option<u64>) -> Option<u64> {
    locked?.checked_sub(event?)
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

#[derive(Default)]
pub struct Boots {
    pub total: usize,
    pub cuts: u64,
    pub unknown: usize,
    pub failures: usize,
    pub latest: Option<u64>,
}

pub fn boots(text: &str, last: u64) -> Result<Boots, String> {
    let mut summary = Boots::default();
    let mut count = 0;
    let invalid = "開機檢查紀錄不完整或順序不符";
    for line in records(text)? {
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
        let repeated = summary.latest.is_some_and(|prev| prev.abs_diff(boot) < 60);
        if repeated != (cut == "same-boot")
            || (!repeated && summary.latest.is_some_and(|prev| prev > boot))
        {
            return Err(invalid.into());
        }
        match cut {
            "yes" if summary.latest.is_some() => summary.cuts += 1,
            "unknown" => summary.unknown += 1,
            "yes" | "no" | "same-boot" => (),
            _ => return Err(invalid.into()),
        }
        if !repeated {
            summary.latest = Some(boot);
        }
    }
    Ok(summary)
}

#[cfg(test)]
mod tests {
    use super::*;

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
        for bad in ["", "0\n1", "0\n1\n1\n", "0\n3\n", "0\n\n", "1\n"] {
            assert!(last_saved(bad).is_err());
        }
        assert_eq!(last_saved("0\n1\n3\n").unwrap(), 3);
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
