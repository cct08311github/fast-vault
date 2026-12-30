mod common;

use std::path::{Path, PathBuf};

use common::*;
use vault_store::Error;
use vault_store::backup::{BackupKind, expired};
use vault_store::names::parse_backup;

const DAY: i64 = 86_400;

fn name(time: i64, revision: u64) -> String {
    // Built through the store so the format stays in one place.
    let d = disk();
    let path = store(&d).backup(&K1, revision, time, b"n").unwrap();
    path.file_name().unwrap().to_str().unwrap().to_owned()
}

fn kept(times: &[i64], now: i64) -> Vec<i64> {
    let names: Vec<String> = times.iter().map(|&t| name(t, 1)).collect();
    let gone = expired(&names, now);
    let mut kept: Vec<i64> = names
        .iter()
        .filter(|n| !gone.contains(n))
        .map(|n| parse_backup(n).unwrap().time)
        .collect();
    kept.sort();
    kept
}

#[test]
fn keeps_the_latest_twenty() {
    let old = NOW - 800 * DAY;
    let times: Vec<i64> = (0..25).map(|i| old + i).collect();
    assert_eq!(kept(&times, NOW), times[5..]);
}

#[test]
fn keeps_one_a_day_for_thirty_days_and_one_a_month_for_twelve() {
    // 20 saves today, so the older ones only survive by day or month.
    let today = NOW - NOW % DAY;
    let mut times: Vec<i64> = (0..20).map(|i| today + 100 + i).collect();
    let day_10 = [today - 10 * DAY + 1, today - 10 * DAY + 2];
    let day_40 = [today - 40 * DAY + 1, today - 40 * DAY + 2];
    let year_2 = today - 500 * DAY;
    times.extend(day_10.iter().chain(&day_40).chain([&year_2]));
    let got = kept(&times, today + 200);
    assert!(got.contains(&day_10[1]) && !got.contains(&day_10[0]));
    // Outside 30 days the newest of its month stays.
    assert!(got.contains(&day_40[1]) && !got.contains(&day_40[0]));
    assert!(!got.contains(&year_2));
    assert_eq!(got.len(), 22);
}

#[test]
fn retention_boundaries_use_complete_calendar_months_and_rolling_days() {
    // January 2027. The current month and eleven preceding months survive.
    let mut times: Vec<_> = (0..20).map(|n| NOW - n).collect();
    times.extend([
        NOW - 29 * DAY,
        NOW - 30 * DAY,
        NOW - 330 * DAY,
        NOW - 365 * DAY,
    ]);
    let got = kept(&times, NOW);
    assert!(got.contains(&(NOW - 29 * DAY)));
    assert!(!got.contains(&(NOW - 30 * DAY)));
    assert!(got.contains(&(NOW - 330 * DAY)));
    assert!(!got.contains(&(NOW - 365 * DAY)));
}

#[test]
fn other_names_are_never_expired() {
    let others: Vec<String> = (0..30)
        .map(|i| format!("recovery-20200101-000000-{i:016x}.kdbx"))
        .chain(["notes.txt".into(), "vault.kdbx".into()])
        .collect();
    assert_eq!(expired(&others, NOW), Vec::<String>::new());
}

#[test]
fn cleaning_spares_recovery_files_and_the_new_backup() {
    let d = disk();
    let s = store(&d);
    let recovery = s.write_recovery(&K1, NOW - 900 * DAY, b"recovery").unwrap();
    for i in 0..25 {
        s.backup(&K1, i, NOW - 900 * DAY + i as i64, b"old")
            .unwrap();
    }
    // The clock was set back: the new backup sorts before all the others.
    let new = s.backup(&K1, 99, 1000, b"new").unwrap();
    s.clean(&s.layout.period(&K1), &new, NOW);
    assert_eq!(d.get(&recovery).unwrap(), b"recovery");
    assert_eq!(d.get(&new).unwrap(), b"new");
    assert_eq!(contents(&d, &s.layout.period(&K1)).len(), 22);
}

#[test]
fn second_location_catches_up_including_recovery_files() {
    let d = disk();
    let s = store(&d);
    s.backup(&K1, 1, NOW, b"one").unwrap();
    s.write_recovery(&K2, NOW, b"recovery").unwrap();
    d.set_offline(Path::new("/second"), true);
    assert!(matches!(s.sync_second(NOW), Err(Error::Disk(_))));
    d.set_offline(Path::new("/second"), false);
    assert_eq!(s.sync_second(NOW), Ok(0));
    let second = s.backups(Path::new("/second")).unwrap();
    assert_eq!(second.len(), 2);
    assert!(second.iter().any(|b| b.kind == BackupKind::Recovery));
    let local = s.backups(&s.layout.backups()).unwrap();
    assert_eq!(local.len(), 2);
}

#[test]
fn a_vanished_recent_backup_or_recovery_is_still_an_error() {
    for recovery in [true, false] {
        let d = disk();
        let s = store(&d);
        let path = if recovery {
            s.write_recovery(&K1, NOW, b"recovery").unwrap()
        } else {
            s.backup(&K1, 1, NOW, b"latest").unwrap()
        };
        d.before_read(move |p| p == path, |disk, p| disk.delete(p));
        assert_eq!(
            s.sync_second(NOW),
            Err(Error::Disk(vault_store::disk::DiskError::NotFound))
        );
    }
}

#[test]
fn a_full_second_location_preserves_older_copies_until_the_newest_is_verified() {
    let d = disk();
    let s = store(&d);
    let second = Path::new("/second/11111111");
    for i in 0..24 {
        let n = name(NOW - 800 * DAY + i, 1);
        d.put(&second.join(n), b"older");
    }
    let recovery = s.write_recovery(&K1, NOW - 1, b"recovery").unwrap();
    d.put(&second.join(recovery.file_name().unwrap()), b"recovery");
    s.backup(&K1, 2, NOW, b"latest").unwrap();
    d.set_full(true);
    assert_eq!(
        s.sync_second(NOW),
        Err(Error::Disk(vault_store::disk::DiskError::Other(
            std::io::ErrorKind::StorageFull
        )))
    );
    assert_eq!(contents(&d, second).len(), 25);
    d.set_full(false);
    assert_eq!(s.sync_second(NOW), Ok(0));
    let after = contents(&d, second);
    assert_eq!(after.len(), 21);
    assert!(after.contains(&b"recovery".to_vec()));
    assert!(after.contains(&b"latest".to_vec()));
}

#[test]
fn an_outage_or_full_drive_stops_the_current_transfer() {
    for full in [true, false] {
        let d = disk();
        let s = store(&d);
        let first = s.backup(&K1, 1, NOW - 2, b"one").unwrap();
        let middle = s.backup(&K1, 2, NOW - 1, b"two").unwrap();
        let last = s.backup(&K1, 3, NOW, b"three").unwrap();
        let destination = Path::new("/second/11111111");
        let first_copy = destination.join(first.file_name().unwrap());
        let second_copy = destination.join(middle.file_name().unwrap());
        d.before_read(
            move |p| p == second_copy,
            move |disk, _| {
                if full {
                    disk.set_full(true);
                } else {
                    disk.set_offline(Path::new("/second"), true);
                }
                disk.before_read(move |p| p == last, |_, _| panic!("continued after outage"));
            },
        );
        assert!(s.sync_second(NOW).is_err());
        assert_eq!(d.get(&first_copy).unwrap(), b"one");
    }
}

#[test]
fn a_busy_recovery_is_kept_and_only_one_replacement_is_written() {
    for unreadable in [true, false] {
        let d = disk();
        let s = store(&d);
        let path = s.write_recovery(&K1, NOW, b"recovery").unwrap();
        assert_eq!(s.sync_second(NOW), Ok(0));
        d.put(&path, b"damaged");
        d.set_closed(&path, unreadable);
        d.set_busy(&path, !unreadable);
        for i in 1..=3 {
            assert!(s.has_recovery(&K1, &vault_store::hash(b"recovery"), NOW + i));
            assert_eq!(d.get(&path).unwrap(), b"damaged");
            assert_eq!(contents(&d, &s.layout.period(&K1)).len(), 2);
        }
    }
}

#[test]
fn an_unreadable_backup_does_not_stop_the_other_copies() {
    let d = disk();
    let s = store(&d);
    let old = s.backup(&K1, 1, NOW - DAY, b"old").unwrap();
    s.backup(&K1, 2, NOW, b"new").unwrap();
    s.write_recovery(&K2, NOW, b"recovery").unwrap();
    d.set_closed(&old, true);
    assert!(s.sync_second(NOW).is_err());
    assert_eq!(contents(&d, Path::new("/second/11111111")), [b"new"]);
    assert_eq!(contents(&d, Path::new("/second/22222222")), [b"recovery"]);
    d.set_closed(&old, false);
    assert_eq!(s.sync_second(NOW), Ok(0));
    assert_eq!(contents(&d, Path::new("/second/11111111")).len(), 2);
}

#[test]
fn a_missing_or_unmatched_recovery_is_not_confirmed() {
    let d = disk();
    let s = store(&d);
    let wanted = vault_store::hash(b"wanted");
    assert!(!s.has_recovery(&K1, &wanted, NOW));
    let path = s.write_recovery(&K1, NOW, b"other").unwrap();
    assert_eq!(s.sync_second(NOW), Ok(0));
    assert!(!s.has_recovery(&K1, &wanted, NOW));
    assert_eq!(d.get(&path).unwrap(), b"other");
}

#[test]
fn second_location_copy_that_differs_is_reported_not_overwritten() {
    let d = disk();
    let s = store(&d);
    let path = s.write_recovery(&K1, NOW, b"recovery").unwrap();
    s.sync_second(NOW).unwrap();
    let copy = PathBuf::from("/second/11111111").join(path.file_name().unwrap());
    d.put(&path, b"damaged!");
    assert_eq!(s.sync_second(NOW), Ok(1));
    assert_eq!(d.get(&copy).unwrap(), b"recovery");
}

#[test]
fn a_missing_second_location_is_not_created() {
    let d = vault_store::fake::FakeDisk::new();
    let s = store(&d);
    s.backup(&K1, 1, NOW, b"one").unwrap();
    assert!(s.sync_second(NOW).is_err());
    assert!(!d.files().iter().any(|p| p.starts_with("/second")));
}

#[test]
fn a_bad_copy_at_the_second_location_costs_no_good_ones() {
    let d = disk();
    let s = store(&d);
    let times: Vec<i64> = (0..25).map(|i| NOW - 800 * DAY + i).collect();
    for &t in &times {
        s.backup(&K1, 1, t, format!("{t}").as_bytes()).unwrap();
    }
    let all = |d: &vault_store::fake::FakeDisk| contents(d, Path::new("/second/11111111")).len();
    let newest = s.backups(&s.layout.backups()).unwrap();
    let newest = newest.last().unwrap().path.clone();
    let copy = PathBuf::from("/second/11111111").join(newest.file_name().unwrap());
    d.put(&copy, b"damaged");
    assert_eq!(s.sync_second(NOW), Ok(1));
    assert_eq!(all(&d), 25);
    d.delete(&copy);
    assert_eq!(s.sync_second(NOW), Ok(0));
    assert_eq!(all(&d), 20);
}

#[test]
fn what_an_interrupted_copy_left_is_in_nobodys_way() {
    let d = disk();
    let s = store(&d);
    let path = s.backup(&K1, 1, NOW, b"one").unwrap();
    let name = path.file_name().unwrap().to_str().unwrap();
    let second = PathBuf::from("/second/11111111");
    for left in ["partial", "00000000000000aa.partial"] {
        d.put(&second.join(format!("{name}.{left}")), b"half");
    }
    assert_eq!(s.sync_second(NOW), Ok(0));
    assert_eq!(contents(&d, &second), [b"one"]);
}

#[test]
fn a_file_that_exists_is_never_removed_by_a_failed_write() {
    let d = disk();
    let s = store(&d);
    let path = s.write_recovery(&K1, NOW, b"recovery").unwrap();
    s.sync_second(NOW).unwrap();
    d.delete(&path);
    let name = path.file_name().unwrap().to_str().unwrap();
    let other = path.with_file_name(format!("{name}.partial"));
    d.put(&other, b"being written");
    // Fetched back all the same, under the name on the paper.
    assert!(s.has_recovery(&K1, &vault_store::hash(b"recovery"), NOW));
    assert_eq!(d.get(&path).unwrap(), b"recovery");
    assert_eq!(d.get(&other).unwrap(), b"being written");
}

#[test]
fn a_recovery_file_comes_back_under_its_name() {
    let d = disk();
    let s = store(&d);
    let path = s.write_recovery(&K1, NOW, b"recovery").unwrap();
    s.sync_second(NOW).unwrap();
    d.delete(&path);
    assert!(s.has_recovery(&K1, &vault_store::hash(b"recovery"), NOW + DAY));
    assert_eq!(d.get(&path).unwrap(), b"recovery");
    assert_eq!(contents(&d, &s.layout.period(&K1)).len(), 1);
}

#[test]
fn a_damaged_recovery_file_makes_way_for_the_good_one() {
    let d = disk();
    let s = store(&d);
    let path = s.write_recovery(&K1, NOW, b"recovery").unwrap();
    s.sync_second(NOW).unwrap();
    d.put(&path, b"damaged!");
    assert!(s.has_recovery(&K1, &vault_store::hash(b"recovery"), NOW + DAY));
    assert_eq!(d.get(&path).unwrap(), b"recovery");
    // The damaged one is kept, but no longer keeps the places apart.
    assert_eq!(contents(&d, &s.layout.period(&K1)).len(), 2);
    assert_eq!(s.sync_second(NOW), Ok(0));
    let left = s.remove_periods(&[], &K2).unwrap();
    assert_eq!(left.unknown, 3);
}

#[test]
fn a_failed_recovery_repair_keeps_the_original_name() {
    let d = disk();
    let s = store(&d);
    let path = s.write_recovery(&K1, NOW, b"recovery").unwrap();
    assert_eq!(s.sync_second(NOW), Ok(0));
    d.put(&path, b"damaged");
    d.set_full(true);
    assert!(!s.has_recovery(&K1, &vault_store::hash(b"recovery"), NOW));
    assert_eq!(d.get(&path).unwrap(), b"damaged");
    assert_eq!(contents(&d, Path::new("/second/11111111")), [b"recovery"]);
}

#[test]
fn removing_old_periods_leaves_nothing_of_them() {
    let d = disk();
    let s = store(&d);
    let old = s.backup(&K1, 1, NOW, b"old").unwrap();
    s.backup(&K2, 2, NOW, b"new").unwrap();
    let half = |p: &Path| PathBuf::from(format!("{}.partial", p.display()));
    d.put(&half(&old), b"half");
    let unrelated = old.with_file_name(format!(
        "{}.custom.partial",
        old.file_name().unwrap().to_str().unwrap()
    ));
    d.put(&unrelated, b"unrelated");
    d.put(&old.with_file_name("notes.txt"), b"not ours");
    // Nothing goes while a place cannot be reached.
    d.set_offline(Path::new("/second"), true);
    assert!(s.remove_periods(&[K1], &K2).is_err());
    assert!(d.get(&old).is_some());
    d.set_offline(Path::new("/second"), false);
    let removed = s.remove_periods(&[K1], &K2).unwrap();
    assert_eq!((removed.stuck, removed.unknown), (0, 0));
    assert_eq!(d.get(&unrelated).unwrap(), b"unrelated");
    assert_eq!(contents(&d, &s.layout.period(&K1)).len(), 2);
    assert_eq!(
        d.get(&old.with_file_name("notes.txt")).unwrap(),
        b"not ours"
    );
    assert_eq!(contents(&d, &s.layout.period(&K2)), [b"new"]);
}
