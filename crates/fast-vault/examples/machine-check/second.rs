//! The second backup location on a disk of another kind: the same bytes after
//! a save, and what was missed while it was away is copied later. The folder
//! is given through the settings file the program reads.

use std::collections::BTreeSet;
use std::fs::{self, File};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::Command;

use vault_store::names::{parse_backup, parse_recovery};
use windows::Win32::Storage::FileSystem::{GetDriveTypeW, GetVolumeInformationW};
use windows::core::HSTRING;

use crate::checks::{Files, Listing, matched_copies};
use crate::driver::*;
use crate::observations::{self, SecondSave};
use crate::report::{Outcome, Report};

const MARKER: &str = "machine-check.marker";

fn disk(e: std::io::Error) -> String {
    format!("讀寫測試資料夾失敗（{}）", e.kind())
}

/// Refuse unknown names, links and incomplete listings. Only the second
/// location has a marker. An empty period is not a complete copy.
fn files(folder: &Path, second: bool) -> Result<Listing, String> {
    let mut found = Listing::default();
    for period in fs::read_dir(folder).map_err(disk)? {
        let period = period.map_err(disk)?;
        if second && period.file_name() == MARKER {
            continue;
        }
        let name = period
            .file_name()
            .into_string()
            .map_err(|_| "無法核對時期")?;
        if name.len() != 8 || !name.bytes().all(|b| b.is_ascii_hexdigit()) {
            return Err("有不屬於測試的項目".into());
        }
        let _period = hold_dir(&period.path())?;
        let before = found.files.len();
        for file in fs::read_dir(period.path()).map_err(disk)? {
            let file = file.map_err(disk)?;
            let leaf = file.file_name().into_string().map_err(|_| "無法核對檔名")?;
            if parse_backup(&leaf).is_none() && parse_recovery(&leaf).is_none() {
                return Err("有不屬於測試的檔案".into());
            }
            let hash = checked_hash(&file.path())?;
            found.files.insert(PathBuf::from(&name).join(leaf), hash);
        }
        // Finish the scan. An inaccessible folder still makes the comparison
        // inconclusive, but a readable empty period is evidence of a gap.
        found.empty_period |= found.files.len() == before;
    }
    Ok(found)
}

#[test]
fn an_empty_destination_period_is_a_readable_mismatch() {
    let root = std::env::current_exe()
        .unwrap()
        .with_file_name(made_up("second-test"));
    fs::create_dir(&root).unwrap();
    let period = root.join("0123abcd");
    fs::create_dir(&period).unwrap();
    let theirs = files(&root, true).unwrap();
    assert!(theirs.empty_period);
    let mine = Files::from([(PathBuf::from("0123abcd").join("backup"), [1; 32])]);
    assert_eq!(matched_copies(Ok((mine, theirs)), false), Ok(None));
    fs::remove_dir(period).unwrap();
    fs::remove_dir(root).unwrap();
}

struct Second {
    dir: PathBuf,
    id: (u32, u64),
    marker: String,
}

impl Second {
    fn create(base: &Path) -> Result<Self, String> {
        let _base = hold_dir(base)?;
        if fs::read_dir(base).map_err(disk)?.next().is_some() {
            return Err("--dir 要是已經存在、讀得到的空資料夾".into());
        }
        let dir = base.join(made_up("FastVaultCheck"));
        fs::create_dir(&dir).map_err(disk)?;
        let id = directory_id(&hold_dir(&dir)?)?;
        let marker = made_up("second");
        let mut file = File::create_new(dir.join(MARKER)).map_err(disk)?;
        file.write_all(marker.as_bytes())
            .and_then(|()| file.sync_all())
            .map_err(disk)?;
        Ok(Self { dir, id, marker })
    }

    // No handle stays open while the disk is meant to be disconnected.
    fn verify(&self) -> Result<File, String> {
        let dir = hold_dir(&self.dir)?;
        if directory_id(&dir)? != self.id
            || read_plain(&self.dir.join(MARKER), 128)? != self.marker.as_bytes()
        {
            return Err("無法確認第二位置是本輪建立的資料夾".into());
        }
        Ok(dir)
    }

    fn compare(&self, local: &Path) -> Result<(Files, Listing), String> {
        let _second = self.verify()?;
        let _local = hold_dir(local)?;
        let mine = files(local, false)?;
        if mine.empty_period {
            return Err("本機時期資料夾是空的，無法核對".into());
        }
        let mine = mine.files;
        let theirs = files(&self.dir, true)?;
        if !mine.keys().any(|p| {
            p.file_name()
                .and_then(|s| s.to_str())
                .and_then(parse_backup)
                .is_some()
        }) || !mine.keys().any(|p| {
            p.file_name()
                .and_then(|s| s.to_str())
                .and_then(parse_recovery)
                .is_some()
        }) {
            return Err("本機沒有可核對的備份及復原檔".into());
        }
        Ok((mine, theirs))
    }

    fn synced(&self, local: &Path, sabotage: bool) -> Result<Option<Files>, String> {
        let mut result = Err("尚未核對".into());
        wait(60, || {
            result = self.compare(local);
            matches!(&result, Ok((mine, theirs)) if theirs.matches(mine))
        });
        matched_copies(result, sabotage)
    }

    fn clean(&self, local: &Path, expected: &Files) -> Result<(), String> {
        let dir = self.verify()?;
        let (mine, theirs) = self.compare(local)?;
        if mine != *expected || !theirs.matches(expected) {
            return Err("結束前資料已變動".into());
        }
        let mut periods = BTreeSet::new();
        for (name, expected) in expected {
            let file = self.dir.join(name);
            let period = file.parent().ok_or("找不到時期資料夾")?;
            let _period = hold_dir(period)?;
            if checked_hash(&file)? != *expected {
                return Err("檔案已變動".into());
            }
            fs::remove_file(&file).map_err(disk)?;
            periods.insert(period.to_owned());
        }
        for period in periods {
            fs::remove_dir(period).map_err(disk)?;
        }
        self.verify()?;
        fs::remove_file(self.dir.join(MARKER)).map_err(disk)?;
        drop(dir);
        fs::remove_dir(&self.dir).map_err(disk)
    }
}

fn filesystem(folder: &Path) -> String {
    let mut root: PathBuf = folder.components().take(2).collect::<PathBuf>();
    root.push("");
    let root = HSTRING::from(root.as_os_str());
    let mut name = [0u16; 32];
    // SAFETY: the text ends in zero and the buffer outlives the call.
    let (kind, known) = unsafe {
        let known = GetVolumeInformationW(&root, None, None, None, None, Some(&mut name));
        (GetDriveTypeW(&root), known)
    };
    let name = String::from_utf16_lossy(&name);
    let name = match known {
        Ok(()) => name.trim_end_matches('\0'),
        Err(_) => "不明",
    };
    // DRIVE_REMOVABLE, DRIVE_FIXED, DRIVE_REMOTE.
    let kind = match kind {
        2 => "卸除式",
        3 => "固定磁碟",
        4 => "網路",
        _ => "其他",
    };
    format!("{name}，{kind}")
}

/// Has the disk taken away or brought back, by a command or by a person.
fn change(command: Option<&str>, ask: &str) -> Result<(), String> {
    let Some(command) = command else {
        println!("{ask}，完成後按 Enter。");
        let mut line = String::new();
        if std::io::stdin().read_line(&mut line).map_err(disk)? == 0 {
            return Err("沒有收到操作確認".into());
        }
        return Ok(());
    };
    // Its output may name the computer.
    let done = Command::new(system_tool("cmd.exe")?)
        .args(["/c", command])
        .output();
    match done {
        Ok(out) if out.status.success() => Ok(()),
        _ => Err("指令失敗".into()),
    }
}

pub fn run(args: &Args) -> Result<i32, String> {
    let exe = args.exe()?;
    let dir = args
        .get("dir")
        .ok_or("要用 --dir 指定第二個位置的空資料夾")?;
    let dir = std::path::absolute(dir).map_err(|e| e.kind().to_string())?;
    let mut report = Report::new("second");
    report.fact("FastVault.exe SHA-256", program(&exe));
    report.fact("第二位置", filesystem(&dir));
    let trial = new_vault(&exe)?;
    let second = Second::create(&dir)?;
    let result: Result<(), String> = (|| {
        let path = second.dir.to_str().ok_or("資料夾名稱無法寫進設定檔")?;
        if path.contains(['\r', '\n']) {
            return Err("資料夾名稱無法寫進設定檔".into());
        }
        let settings = format!("idle=30\nunused=60\nsecond={path}\n");
        second.verify()?;
        let trial = trial.restart(&exe, &settings)?;
        let local = trial.root.join("backups");
        let expected = steps(args, &mut report, &trial, &second, &local);
        let closed = trial.app.close();
        if let Some(expected) = observations::after_close(expected, closed)? {
            second.clean(&local, &expected)?;
        }
        Ok(())
    })();
    if let Err(why) = result {
        report.check(
            Outcome::Unverified,
            "第二位置未完成驗證或清理",
            format!("{why}，請保留現場核對"),
        );
    }
    report.finish(&args.out()?)
}

fn check_save(trial: &Trial, report: &mut Report, stage: SecondSave) -> bool {
    let entry = Entry::made_up();
    let saved = trial
        .add(&entry)
        .and_then(|()| trial.stored())
        .map(|entries| {
            entries
                .iter()
                .any(|e| e.0 == entry.title && e.1 == entry.password)
        });
    let (verdict, name, detail) = stage.check(saved, trial.app.exited());
    report.check(
        verdict.map_or(Outcome::Unverified, Outcome::of),
        name,
        detail,
    );
    verdict == Some(true)
}

fn steps(
    args: &Args,
    report: &mut Report,
    trial: &Trial,
    second: &Second,
    local: &Path,
) -> Result<Option<Files>, String> {
    trial
        .app
        .key(windows::Win32::UI::Input::KeyboardAndMouse::VK_ESCAPE)?;
    if !check_save(trial, report, SecondSave::BeforeDetach) {
        return Ok(None);
    }
    let Some(before) = second.synced(local, args.sabotage)? else {
        report.check(
            Outcome::Fail,
            "存檔後逐位元組相同",
            "副本不完整或內容不同，保留現場",
        );
        return Ok(None);
    };
    report.check(
        Outcome::Pass,
        "存檔後逐位元組相同",
        format!("共 {} 個檔", before.len()),
    );

    change(args.get("detach"), "請拿走第二位置（退出磁碟或中斷共用）")?;
    let base = second.dir.parent().ok_or("找不到指定位置")?;
    // A missing subfolder or an access error alone is not a disconnection.
    if !matches!(fs::read_dir(base), Err(e) if matches!(e.raw_os_error(), Some(2 | 3 | 15 | 21 | 53 | 64 | 67 | 1167 | 1231)))
    {
        return Err("無法確認第二位置已離線".into());
    }
    if !check_save(trial, report, SecondSave::Offline) {
        return Ok(None);
    }

    change(args.get("attach"), "請把第二位置接回原處")?;
    if !wait(30, || fs::read_dir(base).is_ok()) {
        return Err("第二位置沒有接回來".into());
    }
    let (mine, theirs) = second.compare(local)?;
    if !theirs.matches(&before)
        || !before
            .iter()
            .all(|(key, value)| mine.get(key) == Some(value))
    {
        report.check(
            Outcome::Fail,
            "接回的內容與取走前相同",
            "內容不同，保留現場",
        );
        return Ok(None);
    }
    let behind = mine.len() - before.len();
    if behind == 0 {
        return Err("沒有可核對的離線備份".into());
    }
    if !check_save(trial, report, SecondSave::AfterAttach) {
        return Ok(None);
    }
    let Some(expected) = second.synced(local, false)? else {
        report.check(
            Outcome::Fail,
            "接回後下一次存檔補齊",
            "副本不完整或內容不同，保留現場",
        );
        return Ok(None);
    };
    report.check(
        Outcome::Pass,
        "接回後下一次存檔補齊",
        format!("接回時缺 {behind} 個，之後 {} 個檔相同", expected.len()),
    );
    Ok(Some(expected))
}
