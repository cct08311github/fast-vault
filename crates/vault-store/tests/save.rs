mod common;

use std::path::{Path, PathBuf};

use common::*;
use vault_store::Store;
use vault_store::disk::DiskError;
use vault_store::fake::FakeDisk;
use vault_store::files::{Action, Copy, MainFile, Outcome, Report, Save, Swap, Warnings};
use vault_store::state::Version;

fn request<'a>(bytes: &'a [u8], revision: u64, base: Option<(&[u8], u64)>) -> Save<'a> {
    Save {
        bytes,
        revision,
        key_id: K1,
        base: base.map(|(b, r)| Version::of(b, r)),
        main_key_id: K1,
        vault_id: VAULT,
        grants: Some([revision as u8; 32]),
        now: NOW + revision as i64,
    }
}

fn save(s: &mut Store, bytes: &[u8], rev: u64, base: Option<(&[u8], u64)>) -> Report {
    s.save(&request(bytes, rev, base))
}

fn saved(s: &mut Store, bytes: &[u8], rev: u64, base: Option<(&[u8], u64)>) {
    let report = save(s, bytes, rev, base);
    assert_eq!(report.outcome, Outcome::Saved);
    assert_eq!(report.warnings, Warnings::default());
}

const V1: &[u8] = b"content number one";
const V2: &[u8] = b"content number two, longer";
const V3: &[u8] = b"content number three, longer still";

fn main_path() -> PathBuf {
    layout().main()
}

fn main_of(d: &FakeDisk) -> Option<Vec<u8>> {
    d.get(&main_path())
}

fn before_read_number(
    d: &FakeDisk,
    path: PathBuf,
    n: usize,
    run: impl FnOnce(&FakeDisk, &Path) + Send + 'static,
) {
    let seen = std::cell::Cell::new(0);
    d.before_read(
        move |p| {
            if p != path {
                return false;
            }
            seen.set(seen.get() + 1);
            seen.get() == n
        },
        run,
    );
}

fn pending_of(s: &Store, d: &FakeDisk) -> Vec<Vec<u8>> {
    let startup = s.startup().unwrap();
    startup
        .pending
        .iter()
        .map(|p| d.get(&p.path).unwrap())
        .collect()
}

fn backups(d: &FakeDisk) -> Vec<Vec<u8>> {
    contents(d, &layout().period(&K1))
}

/// A disk holding a saved V1.
fn with_v1() -> FakeDisk {
    let d = disk();
    saved(&mut store(&d), V1, 1, None);
    d
}

/// A disk where V2 is written but the main file is held by another program.
fn waiting() -> FakeDisk {
    let d = with_v1();
    d.set_busy(&main_path(), true);
    let report = save(&mut store(&d), V2, 2, Some((V1, 1)));
    assert_eq!(report.outcome, Outcome::SavedPendingSwap);
    d
}

#[test]
fn a_main_file_changed_during_restart_keeps_the_staged_original() {
    let d = waiting();
    d.set_busy(&main_path(), false);
    let pending = store(&d).startup().unwrap().pending[0].path.clone();
    let original = layout()
        .root
        .join(vault_store::names::previous_name(1).unwrap());
    d.put(&original, V1);
    d.put(&main_path(), V2);
    d.delete(&pending);
    let observed = original.clone();
    d.before_read(move |p| p == observed, |disk, _| disk.put(&main_path(), V3));
    assert_eq!(store(&d).retry_swap().unwrap().0, Swap::NeedsChoice);
    assert_eq!(main_of(&d).unwrap(), V3);
    assert_eq!(d.get(&original).unwrap(), V1);
    assert_eq!(store(&d).state().unwrap().pending, Some(Version::of(V2, 2)));
}

#[test]
fn restart_finishes_both_halves_of_an_interrupted_swap_only_with_matching_records() {
    for installed in [false, true] {
        for obstacle in [
            "none",
            "changed",
            "outside",
            "missing record",
            "missing save",
            "wrong revision",
        ] {
            let d = waiting();
            d.set_busy(&main_path(), false);
            let waiting = store(&d).startup().unwrap().pending[0].path.clone();
            let revision = if obstacle == "wrong revision" { 9 } else { 1 };
            let previous = layout()
                .root
                .join(vault_store::names::previous_name(revision).unwrap());
            let old = if obstacle == "changed" { V3 } else { V1 };
            d.put(&previous, old);
            d.delete(&main_path());
            if installed && obstacle != "missing save" {
                d.put(&main_path(), V2);
                d.delete(&waiting);
            }
            match obstacle {
                "outside" => d.put(&main_path(), V3),
                "missing record" => d.delete(&layout().state()),
                "missing save" => d.delete(&waiting),
                _ => {}
            }
            let mut restarted = store(&d);
            if obstacle == "none" {
                assert_eq!(restarted.retry_swap().unwrap().0, Swap::Done);
                assert_eq!(main_of(&d).unwrap(), V2);
                assert!(d.get(&previous).is_none());
                assert_eq!(store(&d).startup().unwrap().action, Action::Open);
            } else {
                let before = main_of(&d);
                let saved = d.get(&waiting);
                assert_eq!(
                    restarted.retry_swap().unwrap().0,
                    Swap::NeedsChoice,
                    "{obstacle}"
                );
                assert_eq!(main_of(&d), before);
                assert_eq!(d.get(&waiting), saved);
                assert_eq!(d.get(&previous).unwrap(), old);
            }
        }
    }
}

#[test]
fn saving_replaces_the_main_file_and_backs_it_up() {
    let d = with_v1();
    let mut s = store(&d);
    saved(&mut s, V2, 2, Some((V1, 1)));
    assert_eq!(main_of(&d).unwrap(), V2);
    assert_eq!(backups(&d).len(), 2);
    let state = s.state().unwrap();
    assert_eq!(state.current, Some(Version::of(V2, 2)));
    assert_eq!(state.pending, None);
    assert_eq!(state.grants, Some([2; 32]));
    let start = s.startup().unwrap();
    assert_eq!(start.action, Action::Open);
    assert_eq!(start.main, MainFile::Present(Version::of(V2, 2).hash));
    assert!(
        !d.files()
            .iter()
            .any(|p| p.to_str().unwrap().contains("tmp"))
    );
}

#[test]
fn a_main_file_changed_elsewhere_is_not_written_over() {
    let d = with_v1();
    let mut s = store(&d);
    d.put(&main_path(), b"edited by another program");
    let before = d.files();
    let report = save(&mut s, V2, 2, Some((V1, 1)));
    assert_eq!(report.outcome, Outcome::ChangedElsewhere);
    assert_eq!(d.files(), before);
    // Reloading it does not record it; accepting it does.
    let changed: &[u8] = b"edited by another program";
    assert_eq!(
        save(&mut s, V2, 2, Some((changed, 1))).outcome,
        Outcome::ChangedElsewhere
    );
    s.resolve(Some(copy(changed, 1, K1)), &[], VAULT, None, NOW)
        .unwrap();
    // Saving on top of it first keeps a backup of that content.
    saved(&mut s, V2, 2, Some((b"edited by another program", 1)));
    assert!(backups(&d).contains(&b"edited by another program".to_vec()));
}

#[test]
fn a_main_file_that_appears_is_not_taken_for_a_new_vault() {
    let d = with_v1();
    let report = save(&mut store(&d), V2, 2, None);
    assert_eq!(report.outcome, Outcome::ChangedElsewhere);
}

#[test]
fn nothing_is_visible_when_the_new_file_cannot_be_written() {
    let d = with_v1();
    let mut s = store(&d);
    for inject in [FakeDisk::set_full, FakeDisk::set_fail_sync] {
        inject(&d, true);
        let report = save(&mut s, V2, 2, Some((V1, 1)));
        assert!(matches!(report.outcome, Outcome::Failed(_)), "{report:?}");
        inject(&d, false);
        assert_eq!(main_of(&d).unwrap(), V1);
        assert_eq!(s.startup().unwrap().pending.len(), 0);
        assert_eq!(s.startup().unwrap().action, Action::Open);
    }
}

#[test]
fn an_unwritable_backup_folder_is_only_a_warning() {
    let d = with_v1();
    d.set_read_only(&layout().backups(), true);
    let report = save(&mut store(&d), V2, 2, Some((V1, 1)));
    assert_eq!(report.outcome, Outcome::Saved);
    assert!(report.warnings.backup_not_updated);
    assert_eq!(main_of(&d).unwrap(), V2);
}

#[test]
fn an_unwritable_state_file_is_only_a_warning() {
    let d = with_v1();
    let mut s = store(&d);
    d.set_read_only(&layout().state(), true);
    let report = save(&mut s, V2, 2, Some((V1, 1)));
    assert_eq!(report.outcome, Outcome::Saved);
    assert!(report.warnings.state_not_written);
    assert_eq!(main_of(&d).unwrap(), V2);
}

#[test]
fn the_second_location_does_not_affect_saving() {
    let d = with_v1();
    let mut s = store(&d);
    d.set_offline(Path::new("/second"), true);
    saved(&mut s, V2, 2, Some((V1, 1)));
    assert!(s.sync_second(NOW).is_err());
    d.set_offline(Path::new("/second"), false);
    assert_eq!(s.sync_second(NOW), Ok(0));
    let checked = s.sync_current_to_second(NOW).unwrap().unwrap();
    assert!(s.record_second_ok(checked, NOW).unwrap());
    assert_eq!(s.state().unwrap().second_ok, Some(NOW));
    assert_eq!(contents(&d, Path::new("/second/11111111")).len(), 2);
}

#[test]
fn a_busy_second_copy_is_retried_and_never_reported_as_different() {
    for read in [2, 3] {
        for release in [true, false] {
            let d = with_v1();
            let mut s = store(&d);
            let first = s.sync_current_to_second(NOW).unwrap().unwrap();
            assert!(s.record_second_ok(first, NOW).unwrap());
            let location = Path::new("/second/11111111");
            let copy = d
                .files()
                .into_iter()
                .find(|p| p.starts_with(location))
                .unwrap();
            // Existing copy during transfer, candidate verification, final check.
            before_read_number(&d, copy.clone(), read, move |disk, p| {
                disk.set_closed(p, true);
                if release {
                    disk.release_after(2);
                }
            });
            let result = s.sync_current_to_second(NOW + 1);
            if release {
                let proof = result.unwrap().unwrap();
                assert!(s.record_second_ok(proof, NOW + 1).unwrap());
                assert_eq!(s.state().unwrap().second_ok, Some(NOW + 1));
            } else {
                assert_eq!(result, Err(vault_store::Error::Disk(DiskError::Busy)));
                assert_eq!(s.state().unwrap().second_ok, Some(NOW));
            }
            assert_eq!(d.get(&copy).unwrap(), V1);
        }
    }
}

#[test]
fn a_missing_record_during_the_last_check_is_not_a_new_save() {
    let d = with_v1();
    let s = store(&d);
    d.before_read(
        |p| p == main_path(),
        |disk, _| disk.delete(&layout().state()),
    );
    assert_eq!(
        s.sync_current_to_second(NOW),
        Err(vault_store::Error::Missing)
    );
    assert_eq!(main_of(&d).unwrap(), V1);
    assert_eq!(contents(&d, Path::new("/second/11111111")), [V1]);
}

#[test]
fn a_save_overtaking_a_second_check_defers_retention_until_the_next_transfer() {
    for during_transfer in [true, false] {
        let d = with_v1();
        let mut s = store(&d);
        let first = s.sync_current_to_second(NOW).unwrap().unwrap();
        assert!(s.record_second_ok(first, NOW).unwrap());
        let dir = Path::new("/second/11111111");
        for i in 0..24 {
            let old = s.backup(&K1, 0, NOW - 900 * 86_400 + i, b"old").unwrap();
            d.put(&dir.join(old.file_name().unwrap()), b"old");
            d.delete(&old);
        }
        let before = contents(&d, dir);
        d.before_read(
            move |p| {
                if during_transfer {
                    p.starts_with(layout().period(&K1))
                } else {
                    p == main_path()
                }
            },
            |disk, _| saved(&mut store(disk), V2, 2, Some((V1, 1))),
        );
        assert_eq!(s.sync_current_to_second(NOW + 1), Ok(None));
        assert_eq!(main_of(&d).unwrap(), V2);
        assert_eq!(contents(&d, dir), before);
        let mut latest = store(&d);
        assert_eq!(latest.state().unwrap().second_ok, Some(NOW));
        let proof = latest.sync_current_to_second(NOW + 2).unwrap().unwrap();
        assert!(latest.record_second_ok(proof, NOW + 2).unwrap());
        let after = contents(&d, dir);
        assert_eq!(after.len(), 20);
        assert!(after.contains(&V2.to_vec()));
    }
}

#[test]
fn a_busy_main_file_keeps_the_content_waiting() {
    let d = waiting();
    let mut s = store(&d);
    assert_eq!(main_of(&d).unwrap(), V1);
    assert_eq!(pending_of(&s, &d), [V2]);
    assert_eq!(s.startup().unwrap().action, Action::Swap);
    assert_eq!(s.retry_swap().unwrap().0, Swap::Waiting);
    d.set_busy(&main_path(), false);
    assert_eq!(s.retry_swap().unwrap().0, Swap::Done);
    assert_eq!(main_of(&d).unwrap(), V2);
    assert_eq!(s.startup().unwrap().pending.len(), 0);
    assert_eq!(s.retry_swap().unwrap().0, Swap::Nothing);
}

#[test]
fn a_waiting_file_must_be_read_before_declaring_an_external_change() {
    let d = waiting();
    let mut s = store(&d);
    let path = s.startup().unwrap().pending[0].path.clone();
    let unchanged = s.state().unwrap();
    d.set_busy(&main_path(), false);
    d.set_closed(&path, true);
    for restoring in [false, true] {
        let req = request(V3, 3, Some((V2, 2)));
        let report = if restoring {
            s.save_for_restore(&req)
        } else {
            s.save(&req)
        };
        assert_eq!(
            report.outcome,
            Outcome::Failed(vault_store::Error::Disk(DiskError::Busy))
        );
        assert_eq!(s.state().unwrap(), unchanged);
        assert_eq!(d.get(&path).unwrap(), V2);
        assert_eq!(main_of(&d).unwrap(), V1);
    }
    d.set_closed(&path, false);
    // Denying a move while still permitting reads is not a content conflict.
    d.set_busy(&path, true);
    assert_eq!(save(&mut s, V3, 3, Some((V2, 2))).outcome, Outcome::Saved);
    assert_eq!(main_of(&d).unwrap(), V3);
}

#[test]
fn only_the_waiting_version_can_be_the_base_of_another_save() {
    let d = waiting();
    let mut s = store(&d);
    d.set_busy(&main_path(), false);
    for base in [None, Some((V1, 1))] {
        assert_eq!(save(&mut s, V3, 3, base).outcome, Outcome::ChangedElsewhere);
        assert_eq!(main_of(&d).unwrap(), V1);
        assert_eq!(pending_of(&s, &d), [V2]);
    }
    let path = s.startup().unwrap().pending[0].path.clone();
    d.put(&path, b"modified");
    assert_eq!(
        save(&mut s, V3, 3, Some((V2, 2))).outcome,
        Outcome::ChangedElsewhere
    );
    assert_eq!(d.get(&path).unwrap(), b"modified");
}

#[test]
fn older_copies_survive_until_the_latest_local_backup_can_be_copied() {
    for state_writable in [true, false] {
        let d = with_v1();
        let mut s = store(&d);
        let dir = Path::new("/second/11111111");
        s.sync_current_to_second(NOW).unwrap().unwrap();
        for i in 0..24 {
            let old = s.backup(&K1, 0, NOW - 900 * 86_400 + i, b"old").unwrap();
            d.put(&dir.join(old.file_name().unwrap()), b"old");
            d.delete(&old);
        }
        let before = contents(&d, dir);
        assert_eq!(before.len(), 25);
        d.set_read_only(&layout().backups(), true);
        d.set_read_only(&layout().state(), !state_writable);
        let report = save(&mut s, V2, 2, Some((V1, 1)));
        assert_eq!(report.outcome, Outcome::Saved);
        assert!(report.warnings.backup_not_updated);
        assert_eq!(report.warnings.state_not_written, !state_writable);
        assert_eq!(
            s.sync_current_to_second(NOW),
            Err(vault_store::Error::Verify)
        );
        assert_eq!(contents(&d, dir), before);
        d.set_read_only(&layout().backups(), false);
        d.set_read_only(&layout().state(), false);
        assert!(s.flush_state());
        s.backup(&K1, 2, NOW + 2, V2).unwrap();
        let checked = s.sync_current_to_second(NOW + 2).unwrap().unwrap();
        assert!(s.record_second_ok(checked, NOW + 2).unwrap());
        let after = contents(&d, dir);
        assert_eq!(after.len(), 20);
        assert!(after.contains(&V2.to_vec()));
    }
}

#[test]
fn differing_copies_protect_only_their_own_period_without_certifying_the_transfer() {
    for recovery in [true, false] {
        let d = with_v1();
        let mut s = store(&d);
        let current = Path::new("/second/11111111");
        let earlier = Path::new("/second/22222222");
        let good = s.sync_current_to_second(NOW).unwrap().unwrap();
        assert!(s.record_second_ok(good, NOW).unwrap());
        let original = if recovery {
            s.write_recovery(&K2, NOW, b"earlier recovery").unwrap()
        } else {
            s.backup(&K2, 1, NOW, b"earlier backup").unwrap()
        };
        let other = earlier.join(original.file_name().unwrap());
        d.put(&other, b"keep this copy");
        let another = s.backup(&K2, 2, NOW + 1, b"also keep").unwrap();
        for (key, dir) in [(&K1, current), (&K2, earlier)] {
            for i in 0..24 {
                let old = s.backup(key, 0, NOW - 900 * 86_400 + i, b"old").unwrap();
                d.put(&dir.join(old.file_name().unwrap()), b"old");
                d.delete(&old);
            }
        }
        // A stale record must not allow cleanup even of a matching period.
        d.put(&main_path(), V2);
        assert_eq!(
            s.sync_current_to_second(NOW + 2),
            Err(vault_store::Error::SecondIncomplete {
                differs: 1,
                disk: None
            })
        );
        assert_eq!(contents(&d, current).len(), 25);
        d.put(&main_path(), V1);
        d.set_closed(&another, true);
        assert_eq!(
            s.sync_current_to_second(NOW + 2),
            Err(vault_store::Error::SecondIncomplete {
                differs: 1,
                disk: Some(DiskError::Busy)
            })
        );
        assert_eq!(contents(&d, current).len(), 25);
        assert_eq!(s.state().unwrap().second_ok, Some(NOW));
        d.set_closed(&another, false);
        assert_eq!(
            s.sync_current_to_second(NOW + 3),
            Err(vault_store::Error::SecondDiffers(1))
        );
        assert_eq!(s.state().unwrap().second_ok, Some(NOW));
        assert_eq!(contents(&d, earlier).len(), 26);
        assert_eq!(d.get(&other).unwrap(), b"keep this copy");
        assert_eq!(contents(&d, current).len(), 20);
        assert!(contents(&d, current).contains(&V1.to_vec()));
        d.put(&other, &d.get(&original).unwrap());
        let checked = s.sync_current_to_second(NOW + 4).unwrap().unwrap();
        assert!(s.record_second_ok(checked, NOW + 4).unwrap());
        assert_eq!(contents(&d, earlier).len(), 20 + usize::from(recovery));
    }
}

#[test]
fn a_legacy_record_without_a_destination_keeps_the_version_but_not_a_success_time() {
    let d = with_v1();
    let mut old: serde_json::Value =
        serde_json::from_slice(&d.get(&layout().state()).unwrap()).unwrap();
    assert!(old.get("second_location").is_none());
    old["second_ok"] = NOW.into();
    d.put(&layout().state(), &serde_json::to_vec(&old).unwrap());
    let mut s = store(&d);
    let state = s.state().unwrap();
    assert_eq!(state.current, Some(Version::of(V1, 1)));
    assert_eq!(state.second_ok, None);
    let verified = s.sync_current_to_second(NOW + 1).unwrap().unwrap();
    assert!(s.record_second_ok(verified, NOW + 1).unwrap());
    assert_eq!(store(&d).state().unwrap().second_ok, Some(NOW + 1));
}

#[test]
fn retention_during_transfer_still_checks_the_current_backup_and_cleans_the_second_folder() {
    let d = disk();
    let mut s = store(&d);
    saved(&mut s, V1, 1, None);
    let then = NOW - 900 * 86_400;
    let old = s.backup(&K1, 0, then, b"retired").unwrap();
    for i in 1..=24 {
        s.backup(&K1, 0, then + i, b"old").unwrap();
    }
    d.before_read(move |p| p == old, |disk, p| disk.delete(p));
    let checked = s.sync_current_to_second(NOW).unwrap().unwrap();
    assert!(s.record_second_ok(checked, NOW).unwrap());
    assert_eq!(s.state().unwrap().current, Some(Version::of(V1, 1)));
    let copies = contents(&d, Path::new("/second/11111111"));
    assert_eq!(copies.len(), 20);
    assert!(copies.contains(&V1.to_vec()));
    assert!(!copies.contains(&b"retired".to_vec()));
}

#[test]
fn restoring_requires_readable_undo_copies_of_both_versions() {
    for missing in [V1, V2] {
        for problem in ["gone", "damaged", "busy"] {
            let d = waiting();
            let mut s = store(&d);
            d.set_busy(&main_path(), false);
            let old = s
                .backups(&layout().backups())
                .unwrap()
                .into_iter()
                .find(|b| d.get(&b.path).as_deref() == Some(missing))
                .unwrap();
            match problem {
                "gone" => d.delete(&old.path),
                "damaged" => d.put(&old.path, b"damaged"),
                _ => d.set_closed(&old.path, true),
            }
            d.set_read_only(&layout().backups(), true);
            let req = request(V3, 3, Some((V2, 2)));
            let before = s.state();
            let report = s.save_for_restore(&req);
            assert!(matches!(report.outcome, Outcome::Failed(_)));
            assert!(report.warnings.backup_not_updated);
            assert_eq!(s.state(), before);
            assert_eq!(main_of(&d).unwrap(), V1);
            assert_eq!(pending_of(&s, &d), [V2]);
            d.set_read_only(&layout().backups(), false);
            assert_eq!(s.save_for_restore(&req).outcome, Outcome::Saved);
            for bytes in [V1, V2, V3] {
                assert!(s.backed_up(&K1, &vault_store::hash(bytes)));
            }
        }
    }
}

#[test]
fn a_second_success_is_for_the_checked_location_and_must_be_written() {
    let d = with_v1();
    let mut s = store(&d);
    let checked = s.sync_current_to_second(NOW).unwrap().unwrap();
    assert!(s.record_second_ok(checked, NOW).unwrap());
    assert_eq!(store(&d).state().unwrap().second_ok, Some(NOW));
    d.set_read_only(&layout().state(), true);
    assert!(s.record_second_ok(checked, NOW + 1).is_err());
    assert_eq!(s.state().unwrap().second_ok, Some(NOW));
    s.set_second(Some(PathBuf::from("/another")));
    assert!(!s.record_second_ok(checked, NOW + 2).unwrap());
    assert!(s.state_unsaved());
    assert_eq!(s.state().unwrap().second_ok, None);
    let restarted = Store::new(&d, s.layout.clone());
    assert_eq!(restarted.state().unwrap().second_ok, None);
    d.set_read_only(&layout().state(), false);
    assert!(s.flush_state());
    assert_eq!(store(&d).state().unwrap().second_ok, None);
}

/// Design section 12: save, save again, lock, quit, restart, release.
#[test]
fn saving_again_while_waiting_ends_with_the_last_content() {
    let d = waiting();
    let report = save(&mut store(&d), V3, 3, Some((V2, 2)));
    assert_eq!(report.outcome, Outcome::SavedPendingSwap);
    assert_eq!(pending_of(&store(&d), &d), [V3]);
    // Locking and quitting leave nothing in memory: a new store on the disk.
    let mut s = store(&d);
    assert_eq!(s.retry_swap().unwrap().0, Swap::Waiting);
    d.set_busy(&main_path(), false);
    assert_eq!(s.retry_swap().unwrap().0, Swap::Done);
    assert_eq!(main_of(&d).unwrap(), V3);
    assert_eq!(s.startup().unwrap().action, Action::Open);
}

#[test]
fn a_changed_main_file_or_lost_state_asks() {
    for lose_state in [false, true] {
        let d = waiting();
        d.set_busy(&main_path(), false);
        if lose_state {
            d.delete(&layout().state());
        } else {
            d.put(&main_path(), b"edited by another program");
        }
        let mut s = store(&d);
        let before = main_of(&d);
        assert_eq!(s.startup().unwrap().action, Action::Ask);
        assert_eq!(s.retry_swap().unwrap().0, Swap::NeedsChoice);
        assert_eq!(main_of(&d), before);
        assert_eq!(pending_of(&s, &d), [V2]);
    }
}

#[test]
fn state_from_garbage_or_a_newer_version_counts_as_missing() {
    let d = waiting();
    let mut state = store(&d).state().unwrap();
    state.version = 2;
    d.put(&layout().state(), &serde_json::to_vec(&state).unwrap());
    assert_eq!(store(&d).state(), None);
    d.put(&layout().state(), b"{");
    let s = store(&d);
    assert_eq!(s.state(), None);
    assert_eq!(s.startup().unwrap().action, Action::Ask);
}

#[test]
fn an_unreadable_pending_file_is_reported() {
    let d = waiting();
    let s = store(&d);
    let path = s.startup().unwrap().pending[0].path.clone();
    d.put(&path, &vec![0; (vault_store::MAX_FILE + 1) as usize]);
    let start = s.startup().unwrap();
    assert_eq!(start.pending[0].hash, None);
    assert_eq!(start.action, Action::Ask);
}

#[test]
fn a_missing_or_unreadable_main_without_a_match_offers_a_choice() {
    let d = with_v1();
    d.delete(&main_path());
    let s = store(&d);
    let start = s.startup().unwrap();
    assert_eq!(start.main, MainFile::Missing);
    assert_eq!(start.action, Action::ChooseReplacement);
    assert_eq!(s.backups(&layout().backups()).unwrap().len(), 1);

    d.put(&main_path(), &vec![0; (vault_store::MAX_FILE + 1) as usize]);
    let start = s.startup().unwrap();
    assert_eq!(start.main, MainFile::Unreadable);
    assert_eq!(start.action, Action::ChooseReplacement);
}

#[test]
fn a_missing_main_with_a_matching_pending_file_is_swapped_in() {
    let d = waiting();
    d.set_busy(&main_path(), false);
    d.delete(&main_path());
    let mut s = store(&d);
    assert_eq!(s.startup().unwrap().action, Action::Swap);
    assert_eq!(s.retry_swap().unwrap().0, Swap::Done);
    assert_eq!(main_of(&d).unwrap(), V2);
}

#[test]
fn a_swap_that_was_not_recorded_is_only_recorded() {
    let d = waiting();
    d.set_busy(&main_path(), false);
    d.put(&main_path(), V2);
    let mut s = store(&d);
    assert_eq!(s.startup().unwrap().action, Action::FinishRecord);
    assert_eq!(s.retry_swap().unwrap().0, Swap::Done);
    let state = s.state().unwrap();
    assert_eq!(
        (state.current, state.pending),
        (Some(Version::of(V2, 2)), None)
    );
}

fn copy(bytes: &[u8], revision: u64, key_id: [u8; 16]) -> Copy {
    Copy {
        version: Version::of(bytes, revision),
        key_id,
    }
}

/// Waiting on V2 while another program wrote V3 to the main file.
fn conflict() -> FakeDisk {
    let d = waiting();
    d.set_busy(&main_path(), false);
    d.put(&main_path(), V3);
    d
}

#[test]
fn a_busy_check_before_the_choice_does_not_commit_or_retire_anything() {
    let d = conflict();
    let mut s = store(&d);
    let before = s.state();
    before_read_number(&d, main_path(), 2, |disk, p| disk.set_closed(p, true));
    assert_eq!(
        s.resolve(Some(copy(V3, 3, K2)), &[copy(V2, 2, K1)], VAULT, None, NOW),
        Err(vault_store::Error::Disk(DiskError::Busy))
    );
    d.set_closed(&main_path(), false);
    assert_eq!(s.state(), before);
    assert_eq!(store(&d).state(), before);
    assert_eq!(main_of(&d).unwrap(), V3);
    assert_eq!(pending_of(&s, &d), [V2]);
}

#[test]
fn an_applied_choice_reports_a_late_lock_with_its_record_warning() {
    for cannot_write in [false, true] {
        let d = conflict();
        let mut s = store(&d);
        d.set_read_only(&layout().state(), cannot_write);
        before_read_number(&d, main_path(), 3, |disk, p| disk.set_closed(p, true));
        let chosen = copy(V3, 3, K2);
        let (swap, warnings) = s
            .resolve(Some(chosen), &[copy(V2, 2, K1)], VAULT, None, NOW)
            .unwrap();
        assert_eq!(swap, Swap::Unconfirmed(DiskError::Busy));
        assert_eq!(warnings.state_not_written, cannot_write);
        assert_eq!(s.state_unsaved(), cannot_write);
        assert_eq!(s.state().unwrap().current, Some(chosen.version));
        assert!(backups(&d).contains(&V2.to_vec()));
        d.set_read_only(&layout().state(), false);
        d.set_closed(&main_path(), false);
        assert!(s.flush_state());
        assert_eq!(main_of(&d).unwrap(), V3);
        assert_eq!(store(&d).startup().unwrap().action, Action::Open);
    }
}

#[test]
fn a_pending_choice_waits_only_while_the_selected_copy_is_still_there() {
    for cannot_write in [false, true] {
        for installed in [true, false] {
            let d = conflict();
            let mut s = store(&d);
            d.set_read_only(&layout().state(), cannot_write);
            if installed {
                let waiting = s.startup().unwrap().pending[0].path.clone();
                d.close_after_move(waiting, main_path());
            } else {
                d.set_busy(&main_path(), true);
            }
            let (swap, warnings) = s
                .resolve(Some(copy(V2, 2, K1)), &[copy(V3, 3, K2)], VAULT, None, NOW)
                .unwrap();
            assert_eq!(warnings.state_not_written, cannot_write);
            assert_eq!(s.state_unsaved(), cannot_write);
            assert!(s.backed_up(&K2, &vault_store::hash(V3)));
            d.set_closed(&main_path(), false);
            if installed {
                assert_eq!(swap, Swap::Unconfirmed(DiskError::Busy));
                assert_eq!(main_of(&d).unwrap(), V2);
                assert!(pending_of(&s, &d).is_empty());
            } else {
                assert_eq!(swap, Swap::Waiting);
                assert_eq!(main_of(&d).unwrap(), V3);
                assert_eq!(pending_of(&s, &d), [V2]);
            }
            d.set_read_only(&layout().state(), false);
            assert_eq!(s.retry_swap().unwrap(), (Swap::Done, Warnings::default()));
            assert_eq!(main_of(&d).unwrap(), V2);
            assert_eq!(store(&d).startup().unwrap().action, Action::Open);
        }
    }
}

#[test]
fn finishing_an_installed_copy_waits_for_a_confirmed_read() {
    let d = waiting();
    d.set_busy(&main_path(), false);
    d.put(&main_path(), V2);
    let mut s = store(&d);
    assert_eq!(s.startup().unwrap().action, Action::FinishRecord);
    d.set_fail_sync(true);
    assert!(matches!(
        s.retry_swap().unwrap().0,
        Swap::Unconfirmed(DiskError::Other(_))
    ));
    d.set_fail_sync(false);
    before_read_number(&d, main_path(), 2, |disk, p| disk.set_closed(p, true));
    assert_eq!(
        s.retry_swap().unwrap().0,
        Swap::Unconfirmed(DiskError::Busy)
    );
    assert_eq!(s.state().unwrap().pending, Some(Version::of(V2, 2)));
    d.set_closed(&main_path(), false);
    assert_eq!(s.retry_swap().unwrap().0, Swap::Done);
    assert_eq!(store(&d).startup().unwrap().action, Action::Open);
}

#[test]
fn both_choice_checks_outlast_a_short_lock_on_the_main_file() {
    for n in [2, 3] {
        let d = conflict();
        let mut s = store(&d);
        before_read_number(&d, main_path(), n, |disk, p| {
            disk.set_closed(p, true);
            disk.release_after(2);
        });
        let decision = s.resolve(Some(copy(V3, 3, K2)), &[copy(V2, 2, K1)], VAULT, None, NOW);
        assert_eq!(decision, Ok((Swap::Done, Warnings::default())));
        assert_eq!(s.startup().unwrap().action, Action::Open);
        assert_eq!(main_of(&d).unwrap(), V3);
        assert!(backups(&d).contains(&V2.to_vec()));
    }
}

#[test]
fn an_unreadable_retired_main_is_preserved_and_reported_as_busy() {
    for released_during_rollback in [true, false] {
        let d = conflict();
        let mut s = store(&d);
        let before = s.state();
        let retired = |p: &Path| {
            p.file_name()
                .is_some_and(|n| n.to_string_lossy().starts_with("vault.pending-3-"))
        };
        d.before_read(retired, move |disk, path| {
            disk.set_closed(path, true);
            if released_during_rollback {
                disk.release_after(6);
            }
        });
        assert_eq!(
            s.resolve(None, &[copy(V3, 3, K2), copy(V2, 2, K1)], VAULT, None, NOW),
            Err(vault_store::Error::Disk(DiskError::Busy))
        );
        assert_eq!(store(&d).state(), before);
        assert!(s.backed_up(&K2, &vault_store::hash(V3)));
        if released_during_rollback {
            assert_eq!(main_of(&d).as_deref(), Some(V3));
            assert_eq!(pending_of(&store(&d), &d), [V2]);
        } else {
            let path = d.files().into_iter().find(|p| retired(p)).unwrap();
            d.set_closed(&path, false);
            assert_eq!(main_of(&d), None);
            let pending = pending_of(&store(&d), &d);
            assert!(pending.contains(&V2.to_vec()));
            assert!(pending.contains(&V3.to_vec()));
        }
    }
}

#[test]
fn a_failed_retirement_sync_restores_the_main_name_when_free() {
    let d = conflict();
    let mut s = store(&d);
    let before = s.state();
    d.before_read(
        |p| {
            p.file_name()
                .is_some_and(|n| n.to_string_lossy().starts_with("vault.pending-3-"))
        },
        |disk, _| disk.set_fail_sync(true),
    );
    let result = s.resolve(None, &[copy(V3, 3, K2), copy(V2, 2, K1)], VAULT, None, NOW);
    assert!(matches!(result, Err(vault_store::Error::Disk(_))));
    d.set_fail_sync(false);
    assert_eq!(main_of(&d).as_deref(), Some(V3));
    assert_eq!(store(&d).state(), before);
    assert_eq!(pending_of(&store(&d), &d), [V2]);
    assert!(s.backed_up(&K2, &vault_store::hash(V3)));
}

#[test]
fn a_failed_retirement_sync_keeps_an_arriving_file_and_the_original() {
    let d = conflict();
    let mut s = store(&d);
    d.before_read(
        |p| {
            p.file_name()
                .is_some_and(|n| n.to_string_lossy().starts_with("vault.pending-3-"))
        },
        |disk, _| {
            disk.put(&main_path(), b"external");
            disk.set_fail_sync(true);
        },
    );
    let result = s.resolve(None, &[copy(V3, 3, K2), copy(V2, 2, K1)], VAULT, None, NOW);
    assert!(matches!(result, Err(vault_store::Error::Disk(_))));
    d.set_fail_sync(false);
    assert_eq!(main_of(&d).unwrap(), b"external");
    let pending = pending_of(&store(&d), &d);
    assert!(pending.contains(&V2.to_vec()));
    assert!(pending.contains(&V3.to_vec()));
    assert!(s.backed_up(&K2, &vault_store::hash(V3)));
}

#[test]
fn resolving_moves_the_other_copy_into_its_own_period() {
    for keep_main in [true, false] {
        let d = conflict();
        let mut s = store(&d);
        let (main, pending) = (copy(V3, 3, K2), copy(V2, 2, K1));
        let (chosen, other) = if keep_main {
            (main, pending)
        } else {
            (pending, main)
        };
        let (swap, _) = s.resolve(Some(chosen), &[other], VAULT, None, NOW).unwrap();
        assert_eq!(swap, Swap::Done);
        let (kept, moved) = if keep_main { (V3, V2) } else { (V2, V3) };
        assert_eq!(main_of(&d).unwrap(), kept);
        assert!(contents(&d, &layout().period(&other.key_id)).contains(&moved.to_vec()));
        assert_eq!(s.startup().unwrap().pending.len(), 0);
        assert_eq!(s.startup().unwrap().action, Action::Open);
    }
}

#[test]
fn resolving_must_account_for_every_copy_and_save_it_first() {
    let d = conflict();
    let mut s = store(&d);
    let err = s
        .resolve(Some(copy(V3, 3, K1)), &[], VAULT, None, NOW)
        .unwrap_err();
    assert_eq!(err, vault_store::Error::NotCovered);
    d.set_read_only(&layout().backups(), true);
    let err = s.resolve(Some(copy(V2, 2, K1)), &[copy(V3, 3, K2)], VAULT, None, NOW);
    assert!(err.is_err());
    assert_eq!(main_of(&d).unwrap(), V3);
    assert_eq!(pending_of(&s, &d), [V2]);
}

#[test]
fn an_edit_during_retirement_is_never_removed() {
    let mut changed = 0;
    for n in 0..40 {
        let d = conflict();
        let mut s = store(&d);
        d.put_at(n, &main_path(), b"external");
        let result = s.resolve(None, &[copy(V3, 3, K2), copy(V2, 2, K1)], VAULT, None, NOW);
        if d.put_pending() {
            assert_eq!(result.unwrap().0, Swap::Done);
            assert_eq!(main_of(&d), None);
            break;
        }
        changed += 1;
        assert_eq!(result, Err(vault_store::Error::NotCovered), "op {n}");
        assert_eq!(main_of(&d).unwrap(), b"external", "op {n}");
        assert!(s.backed_up(&K2, &vault_store::hash(V3)), "op {n}");
        assert!(s.backed_up(&K1, &vault_store::hash(V2)), "op {n}");
    }
    assert!(changed >= 5);
}

#[test]
fn rollback_after_a_changed_main_file_outlasts_a_brief_lock() {
    let d = conflict();
    let mut s = store(&d);
    d.before_read(
        |p| {
            p.file_name()
                .is_some_and(|n| n.to_string_lossy().starts_with("vault.pending-3-"))
        },
        |disk, p| {
            disk.put(p, b"external");
            disk.set_busy(p, true);
            disk.release_after(1);
        },
    );
    assert_eq!(
        s.resolve(None, &[copy(V3, 3, K2), copy(V2, 2, K1)], VAULT, None, NOW),
        Err(vault_store::Error::NotCovered)
    );
    assert_eq!(main_of(&d).unwrap(), b"external");
    assert_eq!(pending_of(&s, &d), [V2]);
}

#[test]
fn retiring_both_copies_leaves_them_in_backups_only() {
    let d = conflict();
    let mut s = store(&d);
    s.resolve(None, &[copy(V3, 3, K2), copy(V2, 2, K1)], VAULT, None, NOW)
        .unwrap();
    assert_eq!(main_of(&d), None);
    assert!(contents(&d, &layout().period(&K2)).contains(&V3.to_vec()));
    assert!(backups(&d).contains(&V2.to_vec()));
    assert_eq!(s.startup().unwrap().pending.len(), 0);
    assert_eq!(s.startup().unwrap().action, Action::ChooseReplacement);
}

#[test]
fn a_damaged_main_file_is_renamed_and_never_overwritten() {
    let d = with_v1();
    let mut s = store(&d);
    d.put(&main_path(), b"damage one");
    let first = s.mark_damaged(NOW).unwrap();
    d.put(&main_path(), b"damage two");
    let second = s.mark_damaged(NOW).unwrap();
    assert_eq!(d.get(&first).unwrap(), b"damage one");
    assert_eq!(d.get(&second).unwrap(), b"damage two");
    let name = first.file_name().unwrap().to_str().unwrap();
    assert!(name.starts_with("vault.damaged-2027"), "{name}");
    assert_eq!(
        s.mark_damaged(NOW),
        Err(vault_store::Error::Disk(DiskError::NotFound))
    );
}

#[test]
fn neither_recorded_nor_swapped_means_not_saved() {
    for before in [with_v1 as fn() -> FakeDisk, waiting] {
        let d = before();
        let mut s = store(&d);
        let base: (&[u8], u64) = if pending_of(&s, &d).is_empty() {
            (V1, 1)
        } else {
            (V2, 2)
        };
        let files = d.files();
        d.set_busy(&main_path(), true);
        d.set_read_only(&layout().state(), true);
        let report = save(&mut s, V3, 3, Some(base));
        assert_eq!(
            report.outcome,
            Outcome::Failed(vault_store::Error::NotRecorded)
        );
        // The new file and its backup are gone; anything waiting stays.
        assert_eq!(d.files(), files);
        assert!(!s.state_unsaved());
    }
}

#[test]
fn an_unrecorded_save_never_takes_back_a_different_file() {
    let d = with_v1();
    let mut s = store(&d);
    let state = s.state();
    d.set_read_only(&layout().state(), true);
    d.before_read(
        |p| p.extension().is_some_and(|e| e == "partial"),
        |disk, _| {
            let pending = disk
                .files()
                .into_iter()
                .find(|p| {
                    p.file_name()
                        .unwrap()
                        .to_str()
                        .unwrap()
                        .starts_with("vault.pending-")
                })
                .unwrap();
            disk.put(&pending, V3);
        },
    );
    let report = save(&mut s, V2, 2, Some((V1, 1)));
    assert_eq!(report.outcome, Outcome::ChangedElsewhere);
    assert_eq!(main_of(&d).unwrap(), V1);
    assert_eq!(pending_of(&s, &d), [V3]);
    assert!(backups(&d).contains(&V2.to_vec()));
    assert_eq!(s.state(), state);
}

#[test]
fn a_failed_final_sync_does_not_remove_a_changed_copy() {
    let d = disk();
    let s = store(&d);
    d.before_read(
        |p| p.extension().is_some_and(|e| e == "partial"),
        |disk, path| {
            // Rename the verified temporary, then fail at the final sync.
            let destination = path.with_extension("").with_extension("");
            disk.set_fail_sync(true);
            disk.put_at(1, &destination, V3);
        },
    );
    assert!(s.backup(&K1, 2, NOW, V2).is_err());
    assert!(!d.put_pending());
    assert_eq!(backups(&d), [V3]);
}

#[test]
fn an_unrecorded_save_keeps_a_changed_backup_during_rollback() {
    let d = with_v1();
    let mut s = store(&d);
    d.set_read_only(&layout().state(), true);
    d.set_busy(&main_path(), true);
    d.before_read(
        |p| p.extension().is_some_and(|e| e == "partial"),
        |disk, path| {
            // The next two operations finish the backup. The main file is
            // busy, so taking back the waiting file is the next write.
            let copy = path.with_extension("").with_extension("");
            disk.put_at(2, &copy, V3);
        },
    );
    let report = save(&mut s, V2, 2, Some((V1, 1)));
    assert_eq!(
        report.outcome,
        Outcome::Failed(vault_store::Error::NotRecorded)
    );
    assert!(!d.put_pending());
    assert_eq!(main_of(&d).unwrap(), V1);
    assert!(pending_of(&s, &d).is_empty());
    assert!(backups(&d).contains(&V1.to_vec()));
    assert!(backups(&d).contains(&V3.to_vec()));
}

#[test]
fn an_unrecorded_save_that_already_moved_keeps_its_record_and_backup() {
    let d = with_v1();
    let mut s = store(&d);
    d.set_read_only(&layout().state(), true);
    d.before_read(
        |p| p.extension().is_some_and(|e| e == "partial"),
        |disk, _| {
            let pending = disk
                .files()
                .into_iter()
                .find(|p| {
                    p.file_name()
                        .unwrap()
                        .to_str()
                        .unwrap()
                        .starts_with("vault.pending-")
                })
                .unwrap();
            disk.put(&main_path(), V2);
            disk.delete(&pending);
        },
    );
    let report = save(&mut s, V2, 2, Some((V1, 1)));
    assert_eq!(report.outcome, Outcome::RecordsMismatch);
    assert!(s.state_unsaved());
    assert_eq!(s.state().unwrap().pending, Some(Version::of(V2, 2)));
    assert!(backups(&d).contains(&V2.to_vec()));
    d.set_read_only(&layout().state(), false);
    assert_eq!(s.retry_swap().unwrap().0, Swap::Done);
    assert_eq!(main_of(&d).unwrap(), V2);
    assert!(!s.state_unsaved());
}

#[test]
fn what_cannot_be_taken_back_keeps_its_backup() {
    let d = with_v1();
    let mut s = store(&d);
    d.set_busy(&main_path(), true);
    d.set_read_only(&layout().state(), true);
    d.set_keeps(&layout().root);
    let report = save(&mut s, V2, 2, Some((V1, 1)));
    let not_saved = Outcome::Failed(vault_store::Error::NotRecorded);
    assert_eq!(report.outcome, not_saved);
    assert_eq!(pending_of(&s, &d), [V2]);
    assert!(s.backed_up(&K1, &vault_store::hash(V2)));
}

/// A virus scanner or the like has only a quick look.
#[test]
fn a_file_held_for_a_moment_is_waited_for() {
    let d = with_v1();
    d.set_closed(&main_path(), true);
    d.set_closed(&layout().state(), true);
    d.release_after(3);
    let mut s = store(&d);
    assert!(s.state().is_some());
    d.set_closed(&main_path(), true);
    d.release_after(3);
    let report = save(&mut s, V2, 2, Some((V1, 1)));
    assert_eq!(report.outcome, Outcome::Saved);
    assert_eq!(report.warnings, Default::default());
}

#[test]
fn a_record_that_cannot_be_written_is_held_and_retried() {
    let d = with_v1();
    let mut s = store(&d);
    d.set_read_only(&layout().state(), true);
    let report = save(&mut s, V2, 2, Some((V1, 1)));
    assert_eq!(report.outcome, Outcome::Saved);
    assert!(report.warnings.state_not_written);
    assert!(s.state_unsaved());
    assert_eq!(s.state().unwrap().current, Some(Version::of(V2, 2)));
    assert_eq!(s.retry_swap().unwrap().0, Swap::Nothing);
    assert!(s.state_unsaved());
    // The next save goes by the record in memory, not the stale one.
    assert_eq!(save(&mut s, V3, 3, Some((V2, 2))).outcome, Outcome::Saved);
    d.set_read_only(&layout().state(), false);
    assert!(s.flush_state());
    assert!(!s.state_unsaved());
    assert_eq!(store(&d).state().unwrap().current, Some(Version::of(V3, 3)));
}

#[test]
fn a_main_file_changed_during_the_save_is_left_alone() {
    let mut mismatches = 0;
    for n in 0..40 {
        let d = with_v1();
        d.put_at(n, &main_path(), b"written meanwhile");
        let mut s = store(&d);
        let report = save(&mut s, V2, 2, Some((V1, 1)));
        if !d.put_pending() {
            assert_eq!(main_of(&d).unwrap(), b"written meanwhile", "op {n}");
            assert!(s.backed_up(&K1, &vault_store::hash(V2)));
        } else {
            assert_eq!(main_of(&d).unwrap(), V2);
        }
        if report.outcome == Outcome::RecordsMismatch {
            mismatches += 1;
            assert_eq!(main_of(&d).unwrap(), b"written meanwhile");
            assert_eq!(pending_of(&s, &d), [V2]);
            assert_eq!(s.startup().unwrap().action, Action::Ask);
        } else {
            assert_eq!(report.outcome, Outcome::Saved, "op {n}");
        }
    }
    assert!(mismatches > 3);
}

/// A password change (K1 to K2) that is waiting for the main file.
fn rekey_waiting(s: &mut Store, d: &FakeDisk) {
    d.set_busy(&main_path(), true);
    let report = s.save(&Save {
        key_id: K2,
        ..request(V2, 2, Some((V1, 1)))
    });
    assert_eq!(report.outcome, Outcome::SavedPendingSwap);
    d.set_busy(&main_path(), false);
}

#[test]
fn a_new_password_is_swapped_in_automatically_only_within_the_session() {
    let d = with_v1();
    let mut s = store(&d);
    rekey_waiting(&mut s, &d);
    assert_eq!(s.retry_swap().unwrap().0, Swap::Done);
    assert_eq!(s.state().unwrap().current_key_id, Some(K2));

    for restart in [false, true] {
        let d = with_v1();
        let mut s = store(&d);
        rekey_waiting(&mut s, &d);
        if restart {
            s = store(&d);
        } else {
            s.lock();
        }
        assert_eq!(s.startup().unwrap().action, Action::ConfirmPassword);
        assert_eq!(s.retry_swap().unwrap().0, Swap::NeedsPassword);
        assert_eq!(main_of(&d).unwrap(), V1);
        s.confirm_password(Version::of(V2, 2).hash);
        assert_eq!(s.retry_swap().unwrap().0, Swap::Done);
        assert_eq!(main_of(&d).unwrap(), V2);
    }
}

#[test]
fn saving_again_during_a_password_change_keeps_the_old_main_period() {
    let d = with_v1();
    let mut s = store(&d);
    rekey_waiting(&mut s, &d);
    d.set_busy(&main_path(), true);
    let report = s.save(&Save {
        key_id: K2,
        // Even from a caller that names the new period, the record counts.
        main_key_id: K2,
        ..request(V3, 3, Some((V2, 2)))
    });
    assert_eq!(report.outcome, Outcome::SavedPendingSwap);
    d.set_busy(&main_path(), false);
    s.lock();
    assert_eq!(s.retry_swap().unwrap().0, Swap::NeedsPassword);
}

#[test]
fn crash_during_a_password_change_leaves_a_password_that_opens() {
    for n in 0.. {
        let mut crashed = false;
        for mode in [CrashMode::Before, CrashMode::Partial, CrashMode::After] {
            let d = with_v1();
            d.crash_at(n, mode);
            let _ = store(&d).save(&Save {
                key_id: K2,
                ..request(V2, 2, Some((V1, 1)))
            });
            if !d.crashed() {
                continue;
            }
            crashed = true;
            for v in d.variants() {
                let after = d.reboot(v);
                let what = format!("op {n} {mode:?} {v:?}");
                let mut s = store(&after);
                let before = main_of(&after);
                s.retry_swap().unwrap();
                // After a restart nothing with the new password moves unasked.
                assert_eq!(main_of(&after), before, "{what}");
                match before {
                    Some(main) => assert!(main == V1 || main == V2, "{what}"),
                    None => assert!(pending_of(&s, &after).iter().any(|p| p == V2), "{what}"),
                }
            }
        }
        if !crashed {
            break;
        }
    }
}

// ---- Every order of save, retry and save again ----

#[derive(Debug, Clone, Copy, PartialEq)]
enum Step {
    Save,
    Retry,
    Occupy,
    Release,
    Restart,
}

#[test]
fn every_order_of_save_and_retry_ends_with_the_newest_content() {
    use Step::*;
    const STEPS: [Step; 5] = [Save, Retry, Occupy, Release, Restart];
    for code in 0..5u32.pow(5) {
        let order: Vec<Step> = (0..5)
            .map(|i| STEPS[(code / 5u32.pow(i) % 5) as usize])
            .collect();
        let d = with_v1();
        let mut s = store(&d);
        let (mut newest, mut revision) = (V1.to_vec(), 1);
        for step in &order {
            match step {
                Save => {
                    let bytes = format!("content {}", revision + 1).into_bytes();
                    let report = save(&mut s, &bytes, revision + 1, Some((&newest, revision)));
                    assert!(
                        matches!(report.outcome, Outcome::Saved | Outcome::SavedPendingSwap),
                        "{order:?}: {report:?}"
                    );
                    (newest, revision) = (bytes, revision + 1);
                }
                Retry => {
                    let swap = s.retry_swap().unwrap().0;
                    assert!(
                        matches!(swap, Swap::Nothing | Swap::Done | Swap::Waiting),
                        "{order:?}: {swap:?}"
                    );
                }
                Occupy => d.set_busy(&main_path(), true),
                Release => d.set_busy(&main_path(), false),
                Restart => s = store(&d),
            }
        }
        d.set_busy(&main_path(), false);
        s.retry_swap().unwrap();
        assert_eq!(main_of(&d).unwrap(), newest, "{order:?}");
        assert_eq!(s.startup().unwrap().action, Action::Open, "{order:?}");
        assert!(pending_of(&s, &d).is_empty(), "{order:?}");
    }
}

#[test]
fn step_seven_failing_without_a_record_reports_the_change() {
    let (mut reported, mut moved_first) = (0, 0);
    for n in 0..40 {
        let d = with_v1();
        let mut s = store(&d);
        d.set_read_only(&layout().state(), true);
        d.put_at(n, &main_path(), b"written meanwhile");
        let report = save(&mut s, V2, 2, Some((V1, 1)));
        if d.put_pending() {
            assert_eq!(main_of(&d).unwrap(), V2);
            assert_eq!(report.outcome, Outcome::Saved);
            break;
        }
        assert_eq!(main_of(&d).unwrap(), b"written meanwhile", "op {n}");
        assert!(pending_of(&s, &d).is_empty(), "op {n}");
        let backed_up = backups(&d).contains(&V2.to_vec());
        if report.outcome == Outcome::Saved {
            // The new content was in place first and was then written over.
            // It is kept in a backup and the change is noticed next time.
            moved_first += 1;
            assert!(backed_up, "op {n}");
            assert_eq!(
                save(&mut s, V3, 3, Some((V2, 2))).outcome,
                Outcome::ChangedElsewhere,
                "op {n}"
            );
        } else {
            reported += 1;
            assert_eq!(report.outcome, Outcome::ChangedElsewhere, "op {n}");
            // Neither the new file nor its backup stays behind.
            assert!(!backed_up, "op {n}");
            // Every change made before the move is reported.
            assert_eq!(moved_first, 0, "op {n}");
        }
    }
    assert!(reported > 3 && moved_first > 0);
}

#[test]
fn saving_on_with_a_state_that_is_never_writable() {
    for before in [with_v1 as fn() -> FakeDisk, waiting] {
        let d = before();
        d.set_busy(&main_path(), false);
        let mut s = store(&d);
        d.set_read_only(&layout().state(), true);
        let waiting_before = pending_of(&s, &d).pop();
        let (mut newest, mut revision): (Vec<u8>, u64) = match &waiting_before {
            Some(waiting) => (waiting.clone(), 2),
            None => (V1.to_vec(), 1),
        };
        for _ in 0..3 {
            let bytes = format!("content {}", revision + 1).into_bytes();
            let report = save(&mut s, &bytes, revision + 1, Some((&newest, revision)));
            assert_eq!(report.outcome, Outcome::Saved);
            (newest, revision) = (bytes, revision + 1);
        }
        assert!(s.state_unsaved());
        assert!(pending_of(&s, &d).is_empty());
        // Restarted with the old record still on disk.
        for v in d.variants() {
            let after = d.reboot(v);
            let mut s = store(&after);
            // Power loss may undo the removal of the replaced waiting file.
            // It must then be asked about, never moved over newer content.
            let returned = pending_of(&s, &after);
            assert!(returned.iter().eq(&waiting_before) || returned.is_empty());
            // The old record names it either way, so its absence is told too.
            let expected = match waiting_before {
                Some(_) => Swap::NeedsChoice,
                None => Swap::Nothing,
            };
            after.set_busy(&main_path(), true);
            s.retry_swap().unwrap();
            after.set_busy(&main_path(), false);
            assert_eq!(s.retry_swap().unwrap().0, expected, "{v:?}");
            assert_eq!(main_of(&after).unwrap(), newest, "{v:?}");
        }
    }
}

#[test]
fn drafts_and_the_second_location_run_beside_a_save() {
    let d = with_v1();
    let mut s = store(&d);
    let files = s.files();
    std::thread::scope(|scope| {
        scope.spawn(|| {
            files.store_draft(b"draft".to_vec()).ok().unwrap();
            files.sync_second(NOW).unwrap();
        });
        saved(&mut s, V2, 2, Some((V1, 1)));
    });
    assert_eq!(main_of(&d).unwrap(), V2);
    assert_eq!(files.drafts().unwrap().len(), 1);
}

// ---- Interrupting every operation ----

use vault_store::fake::CrashMode;

struct Scenario {
    name: &'static str,
    setup: fn() -> FakeDisk,
    /// The content the save builds on.
    base: Option<(&'static [u8], u64)>,
    new: (&'static [u8], u64),
    /// Content of the last "saved", and of the last "waiting to be swapped".
    saved: Option<&'static [u8]>,
    waiting: Option<&'static [u8]>,
}

/// After a reboot, `retry_swap` must leave a state where nothing is lost and
/// nothing is left unmentioned.
fn check(sc: &Scenario, d: &FakeDisk, context: &str) {
    let mut s = store(d);
    let (swap, _) = s.retry_swap().unwrap();
    let start = s.startup().unwrap();
    let pending = pending_of(&s, d);
    let main = main_of(d);
    let new = sc.new.0;
    let what = format!("{context} swap={swap:?} action={:?}", start.action);

    let kept = main.as_deref() == sc.saved
        || main.as_deref() == Some(new)
        || sc.waiting.is_some_and(|w| main.as_deref() == Some(w));
    assert!(
        kept,
        "{what}: main is neither the saved nor the new content"
    );
    if let Some(waiting) = sc.waiting {
        let in_main = main.as_deref() == Some(waiting) || main.as_deref() == Some(new);
        let listed = pending.iter().any(|p| p == waiting || p == new);
        assert!(in_main || listed, "{what}: waiting content is gone");
    }
    // A copy that differs from the main file is either swapped or asked about.
    if pending.iter().any(|p| Some(p) != main.as_ref()) {
        assert_ne!(start.action, Action::Open, "{what}: copy skipped");
        assert_ne!(start.action, Action::FinishRecord, "{what}: copy skipped");
    }
    // Carrying on from an open vault works.
    if start.action == Action::Open
        && let Some(bytes) = &main
    {
        let revision = if bytes == new { sc.new.1 } else { 1 };
        let report = save(&mut s, b"saved after the crash", 9, Some((bytes, revision)));
        assert_eq!(report.outcome, Outcome::Saved, "{what}");
    }
}

fn check_reported(sc: &Scenario, d: &FakeDisk, outcome: Outcome) {
    let what = format!("{} after {outcome:?}", sc.name);
    match outcome {
        Outcome::Saved => assert_eq!(main_of(d).as_deref(), Some(sc.new.0), "{what}"),
        Outcome::SavedPendingSwap => {
            let mut s = store(d);
            assert_eq!(s.retry_swap().unwrap().0, Swap::Done, "{what}");
            assert_eq!(main_of(d).as_deref(), Some(sc.new.0), "{what}");
        }
        _ => panic!("{what}"),
    }
}

fn crash_everywhere(sc: &Scenario) {
    let mut n = 0;
    loop {
        let mut crashed = false;
        for mode in [CrashMode::Before, CrashMode::Partial, CrashMode::After] {
            let d = (sc.setup)();
            d.crash_at(n, mode);
            let report = save(&mut store(&d), sc.new.0, sc.new.1, sc.base);
            if !d.crashed() {
                // Power lost right after the answer: it must still hold.
                for v in d.variants() {
                    check_reported(sc, &d.reboot(v), report.outcome);
                }
                continue;
            }
            crashed = true;
            for v in d.variants() {
                let after = d.reboot(v);
                let context = format!("{} op {n} {mode:?} {v:?} {report:?}", sc.name);
                check(sc, &after, &context);
                // The same again with the main file still occupied.
                let after = d.reboot(v);
                after.set_busy(&main_path(), true);
                let mut s = store(&after);
                s.retry_swap().unwrap();
                after.set_busy(&main_path(), false);
                check(sc, &after, &format!("{context} busy"));
            }
        }
        if !crashed {
            break;
        }
        n += 1;
    }
    assert!(n > 5, "{}: only {n} operations", sc.name);
}

#[test]
fn crash_while_creating_a_vault() {
    crash_everywhere(&Scenario {
        name: "fresh",
        setup: disk,
        base: None,
        new: (V1, 1),
        saved: None,
        waiting: None,
    });
}

#[test]
fn crash_during_a_normal_save() {
    crash_everywhere(&Scenario {
        name: "normal",
        setup: with_v1,
        base: Some((V1, 1)),
        new: (V2, 2),
        saved: Some(V1),
        waiting: None,
    });
}

#[test]
fn crash_while_saving_again_during_a_wait() {
    crash_everywhere(&Scenario {
        name: "pending",
        setup: || {
            let d = waiting();
            d.set_busy(&main_path(), false);
            d
        },
        base: Some((V2, 2)),
        new: (V3, 3),
        saved: Some(V1),
        waiting: Some(V2),
    });
}

#[test]
fn crash_while_the_main_file_is_busy() {
    crash_everywhere(&Scenario {
        name: "busy",
        setup: || {
            let d = with_v1();
            d.set_busy(&main_path(), true);
            d
        },
        base: Some((V1, 1)),
        new: (V2, 2),
        saved: Some(V1),
        waiting: None,
    });
    crash_everywhere(&Scenario {
        name: "busy and pending",
        setup: waiting,
        base: Some((V2, 2)),
        new: (V3, 3),
        saved: Some(V1),
        waiting: Some(V2),
    });
}

#[test]
fn crash_during_retry_keeps_the_waiting_content() {
    for n in 0.. {
        let mut crashed = false;
        for mode in [CrashMode::Before, CrashMode::Partial, CrashMode::After] {
            let d = waiting();
            d.set_busy(&main_path(), false);
            d.crash_at(n, mode);
            let _ = store(&d).retry_swap();
            if !d.crashed() {
                continue;
            }
            crashed = true;
            for v in d.variants() {
                let after = d.reboot(v);
                let mut s = store(&after);
                s.retry_swap().unwrap();
                assert_eq!(main_of(&after).unwrap(), V2, "op {n} {mode:?} {v:?}");
                assert_eq!(s.startup().unwrap().action, Action::Open);
            }
        }
        if !crashed {
            break;
        }
    }
}

#[test]
fn crash_during_resolve_loses_neither_copy() {
    for keep in [Some(V3), Some(V2), None] {
        for n in 0.. {
            let mut crashed = false;
            for mode in [CrashMode::Before, CrashMode::Partial, CrashMode::After] {
                let d = conflict();
                let (main, pending) = (copy(V3, 3, K2), copy(V2, 2, K1));
                let (chosen, others) = match keep {
                    Some(v) if v == V3 => (Some(main), vec![pending]),
                    Some(_) => (Some(pending), vec![main]),
                    None => (None, vec![main, pending]),
                };
                d.crash_at(n, mode);
                let result = store(&d).resolve(chosen, &others, VAULT, None, NOW);
                if !d.crashed() {
                    assert_eq!(result.unwrap().0, Swap::Done);
                    assert_eq!(main_of(&d).as_deref(), keep);
                    continue;
                }
                crashed = true;
                for v in d.variants() {
                    let after = d.reboot(v);
                    let mut s = store(&after);
                    s.retry_swap().unwrap();
                    let what = format!("{keep:?} op {n} {mode:?} {v:?}");
                    for (copy, period) in [(V2, K1), (V3, K2)] {
                        let visible = main_of(&after).as_deref() == Some(copy)
                            || pending_of(&s, &after).iter().any(|b| b == copy)
                            || s.backed_up(&period, &vault_store::hash(copy));
                        assert!(visible, "{what}: copy lost");
                    }
                    let main = main_of(&after);
                    if pending_of(&s, &after)
                        .iter()
                        .any(|p| Some(p) != main.as_ref())
                    {
                        assert_ne!(s.startup().unwrap().action, Action::Open, "{what}");
                    }
                }
            }
            if !crashed {
                assert!(n > 1, "no interrupted resolve for {keep:?}");
                break;
            }
        }
    }
}

#[test]
fn an_unrecorded_newer_copy_stops_the_automatic_swap() {
    let d = waiting();
    d.put(Path::new("/r/vault.pending-3-0123456789abcdef.kdbx"), V3);
    d.set_busy(&main_path(), false);
    let mut s = store(&d);
    assert_eq!(s.retry_swap().unwrap().0, Swap::NeedsChoice);
    assert_eq!(main_of(&d).unwrap(), V1);
    assert_eq!(pending_of(&s, &d).len(), 2);
}

#[test]
fn a_replaced_file_that_stays_is_ignored_only_while_its_replacement_exists() {
    let d = waiting();
    let mut s = store(&d);
    let old = s.startup().unwrap().pending[0].path.clone();
    d.set_busy(&old, true);
    save(&mut s, V3, 3, Some((V2, 2)));
    assert_eq!(pending_of(&s, &d), [V3]);
    assert_eq!(s.startup().unwrap().action, Action::Swap);

    let newer = s.startup().unwrap().pending[0].path.clone();
    let bytes = d.get(&newer).unwrap();
    d.delete(&newer);
    assert_eq!(pending_of(&s, &d), [V2]);
    assert_eq!(s.startup().unwrap().action, Action::Ask);

    d.put(&newer, &bytes);
    d.set_busy(&old, false);
    d.set_busy(&main_path(), false);
    assert_eq!(s.retry_swap().unwrap().0, Swap::Done);
    assert_eq!(d.get(&old), None);
}

#[test]
fn every_order_of_save_and_retry_with_a_failing_state_file() {
    #[derive(Debug, Clone, Copy)]
    enum Move {
        Save,
        Retry,
        Occupy,
        Release,
        Block,
        Unblock,
    }
    use Move::*;
    const STEPS: [Move; 6] = [Save, Retry, Occupy, Release, Block, Unblock];
    for code in 0..6u32.pow(5) {
        let order: Vec<Move> = (0..5)
            .map(|i| STEPS[(code / 6u32.pow(i) % 6) as usize])
            .collect();
        let d = with_v1();
        let mut s = store(&d);
        let (mut newest, mut revision) = (V1.to_vec(), 1);
        for step in &order {
            match step {
                Save => {
                    let bytes = format!("content {}", revision + 1).into_bytes();
                    let report = save(&mut s, &bytes, revision + 1, Some((&newest, revision)));
                    match report.outcome {
                        Outcome::Saved | Outcome::SavedPendingSwap => {
                            (newest, revision) = (bytes, revision + 1);
                        }
                        // Said not to be saved: the caller keeps what it had.
                        Outcome::Failed(vault_store::Error::NotRecorded) => {}
                        other => panic!("{order:?}: {other:?}"),
                    }
                }
                Retry => {
                    let swap = s.retry_swap().unwrap().0;
                    assert!(
                        matches!(swap, Swap::Nothing | Swap::Done | Swap::Waiting),
                        "{order:?}: {swap:?}"
                    );
                }
                Occupy => d.set_busy(&main_path(), true),
                Release => d.set_busy(&main_path(), false),
                Block => d.set_read_only(&layout().state(), true),
                Unblock => d.set_read_only(&layout().state(), false),
            }
        }
        d.set_busy(&main_path(), false);
        d.set_read_only(&layout().state(), false);
        s.retry_swap().unwrap();
        assert!(!s.state_unsaved(), "{order:?}");
        assert_eq!(main_of(&d).unwrap(), newest, "{order:?}");
        let s = store(&d);
        assert_eq!(s.startup().unwrap().action, Action::Open, "{order:?}");
        assert!(pending_of(&s, &d).is_empty(), "{order:?}");
    }
}

#[test]
fn a_main_file_that_cannot_even_be_read_keeps_the_new_content_waiting() {
    let d = with_v1();
    let mut s = store(&d);
    d.set_closed(&main_path(), true);
    let report = save(&mut s, V2, 2, Some((V1, 1)));
    assert_eq!(report.outcome, Outcome::SavedPendingSwap);
    assert_eq!(report.warnings, Warnings::default());
    // Changed by the program that had it open: then the user is asked.
    let elsewhere = d.get(&main_path()).unwrap();
    d.put(&main_path(), b"edited by another program");
    d.set_closed(&main_path(), false);
    assert_eq!(s.retry_swap().unwrap().0, Swap::NeedsChoice);
    d.put(&main_path(), &elsewhere);
    assert_eq!(s.retry_swap().unwrap().0, Swap::Done);
    assert_eq!(main_of(&d).unwrap(), V2);
}

#[test]
fn without_a_record_a_main_file_must_be_read_first() {
    let d = with_v1();
    d.delete(&layout().state());
    d.set_closed(&main_path(), true);
    let before = d.files();
    let report = save(&mut store(&d), V2, 2, Some((V1, 1)));
    assert_eq!(report.outcome, Outcome::Failed(DiskError::Busy.into()));
    assert_eq!(d.files(), before);
}

#[test]
fn a_main_file_that_may_not_be_replaced_is_no_ordinary_wait() {
    let d = with_v1();
    let mut s = store(&d);
    d.set_read_only(&main_path(), true);
    let report = save(&mut s, V2, 2, Some((V1, 1)));
    assert_eq!(report.outcome, Outcome::SavedPendingSwap);
    assert!(report.warnings.refused);
    let (swap, warnings) = s.retry_swap().unwrap();
    assert!(swap == Swap::Waiting && warnings.refused);
    d.set_read_only(&main_path(), false);
    assert_eq!(s.retry_swap().unwrap(), (Swap::Done, Warnings::default()));
}

/// Every waiting file but the recorded one, as if it could not be removed.
fn leave_replaced(d: &FakeDisk) -> PathBuf {
    let left = main_path().with_file_name("vault.pending-2-00000000000000aa.kdbx");
    d.put(&left, V2);
    left
}

#[test]
fn a_replaced_file_the_user_never_saw_does_not_block_a_choice() {
    let d = waiting();
    let mut s = store(&d);
    // V3 replaces the waiting V2, of which a copy cannot be removed.
    let left = leave_replaced(&d);
    d.set_busy(&left, true);
    let report = save(&mut s, V3, 3, Some((V2, 2)));
    assert_eq!(report.outcome, Outcome::SavedPendingSwap);
    d.set_busy(&main_path(), false);
    d.put(&main_path(), b"another program");
    assert_eq!(pending_of(&s, &d), [V3]);
    let (main, pending) = (copy(b"another program", 9, K2), copy(V3, 3, K1));
    let (swap, _) = s.resolve(Some(pending), &[main], VAULT, None, NOW).unwrap();
    // It is still there, but stays forgotten.
    assert_eq!((swap, d.get(&left).is_some()), (Swap::Done, true));
    assert_eq!(s.startup().unwrap().action, Action::Open);
    assert_eq!(store(&d).startup().unwrap().action, Action::Open);
    d.set_busy(&left, false);
    saved(&mut s, V1, 10, Some((V3, 3)));
    assert_eq!(d.get(&left), None);
}

#[test]
fn many_saves_while_waiting_keep_the_record_small() {
    let d = waiting();
    let mut s = store(&d);
    let mut before = V2.to_vec();
    for rev in 3..900 {
        let bytes = format!("content {rev}").into_bytes();
        let report = save(&mut s, &bytes, rev, Some((&before, rev - 1)));
        before = bytes;
        assert_eq!(report.outcome, Outcome::SavedPendingSwap);
    }
    let size = d.get(&layout().state()).unwrap().len();
    assert!(size < 4096, "{size}");
    d.set_busy(&main_path(), false);
    let mut s = store(&d);
    assert_eq!(s.startup().unwrap().action, Action::Swap);
    assert_eq!(s.retry_swap().unwrap().0, Swap::Done);
    assert_eq!(main_of(&d).unwrap(), b"content 899");
}

#[test]
fn a_second_copy_of_the_main_file_is_removed() {
    let d = waiting();
    d.set_busy(&main_path(), false);
    d.put(&main_path(), V2);
    let mut s = store(&d);
    assert_eq!(s.retry_swap().unwrap().0, Swap::Done);
    assert_eq!(pending_of(&s, &d).len(), 0);
    saved(&mut s, V3, 3, Some((V2, 2)));
    assert_eq!(store(&d).startup().unwrap().action, Action::Open);
}

#[test]
fn a_record_in_use_is_not_a_missing_one() {
    let d = waiting();
    let path = layout().state();
    d.set_closed(&path, true);
    let mut s = store(&d);
    assert!(!s.read_state());
    assert_eq!(s.state(), None);
    d.set_closed(&path, false);
    assert!(s.read_state());
    assert_eq!(s.state().unwrap().pending, Some(Version::of(V2, 2)));
}

#[test]
fn impossible_records_count_as_missing() {
    let d = with_v1();
    let path = layout().state();
    let good = String::from_utf8(d.get(&path).unwrap()).unwrap();
    let max = "\"max_revision\":1";
    assert!(good.contains(max), "{good}");
    let bad = good.replace(max, "\"max_revision\":9000000000000000000");
    d.put(&path, bad.as_bytes());
    let mut s = store(&d);
    assert!(s.read_state());
    assert_eq!(s.state(), None);
}
