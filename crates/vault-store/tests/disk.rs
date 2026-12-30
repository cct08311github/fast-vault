use std::path::Path;

use vault_store::Store;
use vault_store::disk::{Disk, DiskError, RealDisk};
use vault_store::fake::{Content, CrashMode, FakeDisk, Variant};
use vault_store::files::{Action, Outcome, Save};
use vault_store::names::Layout;
use vault_store::state::Version;

fn contract(d: &dyn Disk, root: &Path) {
    let (a, b) = (root.join("a"), root.join("b"));
    d.create_dir(root).unwrap();
    d.create_dir(root).unwrap();
    assert_eq!(d.read(&a, 100), Err(DiskError::NotFound));
    d.create_new(&a, b"one").unwrap();
    assert_eq!(d.create_new(&a, b"x"), Err(DiskError::AlreadyExists));
    d.sync(&a).unwrap();
    assert_eq!(d.read(&a, 3).unwrap(), b"one");
    assert_eq!(d.read(&a, 2), Err(DiskError::TooLarge));
    d.create_new(&b, b"two").unwrap();
    assert_eq!(d.rename(&a, &b), Err(DiskError::AlreadyExists));
    let one = vault_store::hash(b"one");
    let two = vault_store::hash(b"two");
    let first = Version::of(b"one", 1);
    let second = Version::of(b"two", 2);
    for (expected, new) in [(None, one), (Some(first), one), (Some(second), two)] {
        assert_eq!(
            d.replace_checked(&a, &b, expected, new),
            Err(DiskError::AlreadyExists)
        );
        assert_eq!(d.read(&a, 3).unwrap(), b"one");
        assert_eq!(d.read(&b, 3).unwrap(), b"two");
    }
    d.replace(&a, &b).unwrap();
    assert_eq!(d.read(&b, 100).unwrap(), b"one");
    assert_eq!(
        d.replace_checked(&a, &b, Some(first), one),
        Err(DiskError::AlreadyExists)
    );
    d.replace_checked(&b, &a, Some(second), one).unwrap();
    assert_eq!(d.read(&a, 3).unwrap(), b"one");
    d.rename(&a, &b).unwrap();
    d.rename(&b, &a).unwrap();
    let names: Vec<_> = d.list(root).unwrap().into_iter().map(|i| i.name).collect();
    assert_eq!(names, ["a"]);
    d.remove(&a).unwrap();
    assert_eq!(d.remove(&a), Err(DiskError::NotFound));
    assert_eq!(d.list(&root.join("none")), Err(DiskError::NotFound));
    assert_eq!(
        d.create_child(&root.join("none/period")),
        Err(DiskError::NotFound)
    );
    assert_eq!(d.list(&root.join("none")), Err(DiskError::NotFound));
}

#[test]
fn a_file_too_large_to_compare_is_a_conflict() {
    let root = Path::new(env!("CARGO_TARGET_TMPDIR")).join(format!("large-{}", std::process::id()));
    std::fs::create_dir(&root).unwrap();
    let (big, small) = (root.join("big"), root.join("small"));
    std::fs::File::create_new(&big)
        .unwrap()
        .set_len(vault_store::MAX_FILE + 1)
        .unwrap();
    RealDisk.create_new(&small, b"one").unwrap();
    let one = vault_store::hash(b"one");
    for (from, to) in [(&big, &small), (&small, &big)] {
        assert_eq!(
            RealDisk.replace_checked(from, to, Some(Version::of(b"one", 1)), one),
            Err(DiskError::AlreadyExists)
        );
    }
    assert_eq!(
        std::fs::metadata(&big).unwrap().len(),
        vault_store::MAX_FILE + 1
    );
    assert_eq!(RealDisk.read(&small, 3).unwrap(), b"one");
    std::fs::remove_dir_all(root).unwrap();
}

#[test]
fn real_disk_keeps_the_contract() {
    let root = Path::new(env!("CARGO_TARGET_TMPDIR")).join(format!("disk-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&root);
    contract(&RealDisk, &root);
    std::fs::remove_dir_all(&root).unwrap();
}

#[test]
fn saving_works_on_the_real_file_system() {
    let root = Path::new(env!("CARGO_TARGET_TMPDIR")).join(format!("save-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&root);
    let second = root.join("second");
    std::fs::create_dir_all(&second).unwrap();
    let layout = Layout {
        root: root.join("local"),
        second: Some(second.clone()),
    };
    let mut store = Store::new(&RealDisk, layout);
    let mut base = None;
    for (revision, bytes) in [(1, b"one".as_slice()), (2, b"two")] {
        let report = store.save(&Save {
            bytes,
            revision,
            key_id: [1; 16],
            base,
            main_key_id: [1; 16],
            vault_id: [2; 16],
            grants: None,
            now: 1_800_000_000,
        });
        assert_eq!(report.outcome, Outcome::Saved);
        assert_eq!(report.warnings, Default::default());
        base = Some(Version::of(bytes, revision));
    }
    assert_eq!(std::fs::read(store.layout.main()).unwrap(), b"two");
    assert_eq!(store.startup().unwrap().action, Action::Open);
    assert_eq!(store.sync_second(1_800_000_000), Ok(0));
    assert_eq!(store.backups(&second).unwrap().len(), 2);
    std::fs::remove_dir_all(&root).unwrap();
}

#[test]
fn fake_disk_keeps_the_contract() {
    contract(&FakeDisk::new(), Path::new("/r"));
}

#[test]
fn unsynced_data_may_be_lost_or_torn() {
    let d = FakeDisk::new();
    let a = Path::new("/r/a");
    d.create_dir(Path::new("/r")).unwrap();
    d.create_new(a, b"abcd").unwrap();
    let after = |names, content| d.reboot(Variant { names, content }).get(a);
    assert_eq!(after(0, Content::Current), None);
    assert_eq!(after(1, Content::Durable), Some(vec![]));
    assert_eq!(after(1, Content::Torn), Some(b"ab".to_vec()));
    d.sync(a).unwrap();
    for v in d.variants() {
        assert_eq!(d.reboot(v).get(a), Some(b"abcd".to_vec()));
    }
}

#[test]
fn crash_stops_every_later_operation() {
    let d = FakeDisk::new();
    d.create_dir(Path::new("/r")).unwrap();
    d.crash_at(1, CrashMode::After);
    d.create_new(Path::new("/r/a"), b"a").unwrap();
    assert!(d.create_new(Path::new("/r/b"), b"b").is_err());
    assert!(d.crashed());
    assert!(d.read(Path::new("/r/a"), 9).is_err());
    assert_eq!(d.files().len(), 2);
}
