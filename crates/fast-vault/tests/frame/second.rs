//! The frame reads settings.txt and its own background lane does every
//! transfer. Renaming a test directory covers a local path only.

use std::collections::BTreeMap;
use std::os::windows::fs::MetadataExt;
use std::os::windows::io::AsRawHandle;

use fast_vault::app::Alert;
use fast_vault::pages::alerts;
use vault_store::disk::DiskError;
use vault_store::names::{is_recovery, parse_backup};
use vault_store::{Error, Store, hash};
use vault_win::disk::WinDisk;
use windows::Win32::Foundation::HANDLE;
use windows::Win32::Storage::FileSystem::{
    BY_HANDLE_FILE_INFORMATION, FILE_ATTRIBUTE_REPARSE_POINT, FILE_FLAG_BACKUP_SEMANTICS,
    FILE_FLAG_OPEN_REPARSE_POINT, GetFileInformationByHandle,
};

use super::*;

type Copies = BTreeMap<PathBuf, Vec<u8>>;

fn identity(path: &Path) -> Option<(u32, u64)> {
    let dir = fs::File::options()
        .access_mode(0)
        .custom_flags(FILE_FLAG_OPEN_REPARSE_POINT.0 | FILE_FLAG_BACKUP_SEMANTICS.0)
        .open(path)
        .ok()?;
    let meta = dir.metadata().ok()?;
    if !meta.is_dir() || meta.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT.0 != 0 {
        return None;
    }
    let mut info = BY_HANDLE_FILE_INFORMATION::default();
    // SAFETY: the directory stays open and Windows fills this one record.
    unsafe { GetFileInformationByHandle(HANDLE(dir.as_raw_handle()), &mut info) }.ok()?;
    let index = (u64::from(info.nFileIndexHigh) << 32) | u64::from(info.nFileIndexLow);
    (index != 0 && info.dwVolumeSerialNumber != 0).then_some((info.dwVolumeSerialNumber, index))
}

fn copies(root: &Path) -> std::io::Result<Copies> {
    let mut found = Copies::new();
    for period in fs::read_dir(root)? {
        let period = period?;
        let name = period.file_name();
        assert!(
            period.file_type()?.is_dir()
                && name
                    .to_str()
                    .is_some_and(|s| s.len() == 8 && s.bytes().all(|b| b.is_ascii_hexdigit()))
        );
        assert_eq!(
            period.metadata()?.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT.0,
            0
        );
        let before = found.len();
        for entry in fs::read_dir(period.path())? {
            let item = entry?;
            let leaf = item.file_name();
            assert!(
                item.file_type()?.is_file()
                    && leaf
                        .to_str()
                        .is_some_and(|s| is_recovery(s) || parse_backup(s).is_some())
            );
            assert_eq!(
                item.metadata()?.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT.0,
                0
            );
            found.insert(PathBuf::from(&name).join(leaf), fs::read(item.path())?);
        }
        assert!(found.len() > before, "empty backup period");
    }
    Ok(found)
}

fn save(layout: &Layout, title: &str, online: bool, previous: Option<i64>) -> Vec<u8> {
    let before = fs::read(layout.main()).unwrap();
    key(VK_E, true);
    wait(|a| a.editing() == Some(Slot::Title));
    key(VK_A, true);
    write(title);
    wait(|a| a.typed(Slot::Title) == title);
    let since = Instant::now();
    key(VK_S, true);
    wait(|a| a.busy.is_none() && matches!(a.page, Page::Entry));
    assert!(
        look(|a| a.state.settled
            && !a.state.backup_missing
            && a.problem.is_none()
            && a.vault()
                .is_some_and(|v| v.entries().iter().any(|e| e.title.as_str() == title)))
            == Some(true)
    );
    // The file lane records the time only after the second lane confirms
    // the current revision. A previous success alone cannot satisfy this.
    while look(|a| {
        if online {
            a.second_error.is_none() && a.state.second_ok > previous
        } else {
            a.second_error.is_some()
        }
    }) != Some(true)
    {
        assert!(
            since.elapsed() < Duration::from_secs(60),
            "second location did not report"
        );
        pump();
        std::thread::sleep(Duration::from_millis(50));
    }
    let after = fs::read(layout.main()).unwrap();
    assert!(before != after);
    let disk = WinDisk::new(layout.root.clone());
    let state = Store::new(&disk, layout.clone()).state().unwrap();
    assert!(state.pending.is_none() && state.current.is_some_and(|v| v.hash == hash(&after)));
    assert!(look(|a| a.state.second_ok) == Some(state.second_ok));
    if !online {
        assert!(state.second_ok == previous);
        assert!(matches!(
            look(|a| a.second_error),
            Some(Some(Error::Disk(DiskError::NotFound)))
        ));
        assert!(
            look(|a| alerts(a)
                .iter()
                .any(|(alert, text)| *alert == Alert::SecondOld && text.contains("未完整同步")))
                == Some(true)
        );
    }
    after
}

pub(super) fn automatic(root: &Path, source: &Path) -> Observation {
    let local = root.join("local");
    let parent = std::path::absolute(root.join("connected")).unwrap();
    let away = parent.with_file_name("away");
    let second = parent.join("copies");
    for dir in [&local, &parent, &second] {
        fs::create_dir(dir).unwrap();
    }
    let id = identity(&second).ok_or("cannot identify test directory")?;
    let marker = parent.join("test-id");
    let token = root.file_name().unwrap().as_encoded_bytes();
    fs::File::create_new(&marker)
        .unwrap()
        .write_all(token)
        .unwrap();
    let mut layout = fixture(
        &local,
        &source.join("vault.kdbx"),
        &source.join("state"),
        false,
    );
    layout.second = Some(second.clone());
    let listing = |_| "cannot read test backups";
    // Include the recovery file produced by the original window test.
    for (name, data) in copies(&source.join("backups")).map_err(listing)? {
        let path = layout.backups().join(name);
        fs::create_dir_all(path.parent().unwrap()).unwrap();
        fs::File::create_new(path)
            .unwrap()
            .write_all(&data)
            .unwrap();
    }
    let settings = format!("idle=30\nsecond={}\n", second.to_str().unwrap());
    fs::write(local.join("settings.txt"), &settings).unwrap();
    let hwnd = open(&local);
    let result = (|| {
        assert!(
            look(|a| a.settings.second == layout.second
                && a.layout.second == layout.second
                && !a.settings.temporary()
                && a.state.second_ok.is_none())
                == Some(true)
        );
        key(VK_DOWN, false);
        let initial = save(&layout, "before", true, None);
        let first = look(|a| a.state.second_ok).flatten().unwrap();
        let before = copies(&second).map_err(listing)?;
        assert!(before == copies(&layout.backups()).map_err(listing)?);
        assert!(before.values().any(|bytes| *bytes == initial));
        assert!(
            before
                .keys()
                .any(|p| is_recovery(p.file_name().unwrap().to_str().unwrap()))
        );

        // Timestamps have second precision. An erroneous offline success
        // must be distinguishable from the real one before disconnection.
        wait(|a| a.now.secs > first);
        fs::rename(&parent, &away).unwrap();
        assert!(!parent.try_exists().unwrap());
        let offline = save(&layout, "offline", false, Some(first));
        assert!(!parent.try_exists().unwrap());
        fs::rename(&away, &parent).unwrap();
        if identity(&second) != Some(id)
            || !fs::symlink_metadata(&marker).is_ok_and(|m| {
                m.is_file() && m.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT.0 == 0
            })
            || !fs::read(&marker).is_ok_and(|bytes| bytes == token)
        {
            return Err("reconnected directory identity or marker unconfirmed");
        }
        assert!(copies(&second).map_err(listing)? == before);
        assert!(!before.values().any(|bytes| *bytes == offline));
        assert!(
            copies(&layout.backups())
                .map_err(listing)?
                .values()
                .any(|bytes| *bytes == offline)
        );

        let latest = save(&layout, "after", true, Some(first));
        if identity(&second) != Some(id) {
            return Err("second directory identity changed during catch-up");
        }
        let final_set = copies(&second).map_err(listing)?;
        assert!(final_set == copies(&layout.backups()).map_err(listing)?);
        assert!(
            before
                .iter()
                .all(|(name, bytes)| final_set.get(name) == Some(bytes))
        );
        assert!(
            [offline, latest]
                .iter()
                .all(|expected| final_set.values().any(|v| v == expected))
        );
        assert!(fs::read(local.join("settings.txt")).unwrap() == settings.as_bytes());
        Ok(format!(
            "local path only, {} files including recovery matched",
            final_set.len()
        ))
    })();
    close(hwnd);
    result
}
