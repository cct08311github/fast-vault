//! The second backup location on a disk of another kind: the same bytes after
//! a save, and what was missed while it was away is copied later. The folder
//! is given through the settings file the program reads.

use std::path::{Path, PathBuf};
use std::process::Command;

use windows::Win32::Storage::FileSystem::{GetDriveTypeW, GetVolumeInformationW};
use windows::core::HSTRING;

use crate::driver::*;
use crate::report::{Outcome, Report};

/// The backups and recovery files, by their path below the folder.
fn files(folder: &Path) -> Vec<PathBuf> {
    let mut all = Vec::new();
    for period in std::fs::read_dir(folder).into_iter().flatten().flatten() {
        for file in std::fs::read_dir(period.path())
            .into_iter()
            .flatten()
            .flatten()
        {
            all.push(PathBuf::from(period.file_name()).join(file.file_name()));
        }
    }
    all.sort();
    all
}

/// Local files that are not there byte for byte, and files only there.
fn differences(local: &Path, second: &Path) -> (usize, usize) {
    let (mine, theirs) = (files(local), files(second));
    let missing = mine.iter().filter(|f| {
        let (a, b) = (std::fs::read(local.join(f)), std::fs::read(second.join(f)));
        !matches!((a, b), (Ok(a), Ok(b)) if a == b)
    });
    let more = theirs.iter().filter(|f| !mine.contains(f));
    (missing.count(), more.count())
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
        std::io::stdin()
            .read_line(&mut line)
            .map_err(|e| e.kind().to_string())?;
        return Ok(());
    };
    // Its output may name the computer.
    let done = Command::new("cmd").args(["/c", command]).output();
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
    let empty = std::fs::read_dir(&dir).map(|mut d| d.next().is_none());
    if !empty.unwrap_or(false) {
        return Err("--dir 要是已經存在、讀得到的空資料夾".into());
    }
    let mut report = Report::new("second");
    report.fact("FastVault.exe SHA-256", program(&exe));
    report.fact("第二位置", filesystem(&dir));
    let settings = format!(
        "idle=30\nunused=60\nsecond={}\n",
        dir.to_str().ok_or("資料夾名稱無法寫進設定檔")?
    );
    let trial = new_vault(&exe)?.restart(&exe, &settings)?;
    let result = steps(args, &mut report, &trial, &dir);
    // What we put there, and nothing else: the folder was empty.
    for period in std::fs::read_dir(&dir).into_iter().flatten().flatten() {
        let _ = std::fs::remove_dir_all(period.path());
    }
    result?;
    trial.app.close()?;
    report.finish(&args.out()?)
}

fn steps(args: &Args, report: &mut Report, trial: &Trial, dir: &Path) -> Result<(), String> {
    let local = trial.root.join("backups");
    let same = || differences(&local, dir) == (0, 0);
    let told = || {
        let (missing, more) = differences(&local, dir);
        format!(
            "本機 {} 個檔，第二位置缺少或不同 {missing} 個，多出 {more} 個",
            files(&local).len()
        )
    };
    // The keys do not leave the edit page: the search keeps the list in hand.
    trial
        .app
        .key(windows::Win32::UI::Input::KeyboardAndMouse::VK_ESCAPE)?;
    trial.add(&Entry::made_up())?;
    wait(60, same);
    if args.sabotage
        && let Some(file) = files(dir).first()
    {
        let mut bytes = std::fs::read(dir.join(file)).map_err(|e| e.kind().to_string())?;
        bytes.push(0);
        std::fs::write(dir.join(file), bytes).map_err(|e| e.kind().to_string())?;
    }
    report.check(Outcome::of(same()), "存檔後逐位元組相同", told());

    change(args.get("detach"), "請拿走第二位置（退出磁碟或中斷共用）")?;
    let away = std::fs::read_dir(dir).is_err();
    let entry = Entry::made_up();
    trial.add(&entry)?;
    let saved = trial.stored()?.iter().any(|e| e.0 == entry.title);
    report.check(Outcome::of(saved), "第二位置不在時照常存檔", "");

    change(args.get("attach"), "請把第二位置接回原處")?;
    if !wait(30, || std::fs::read_dir(dir).is_ok()) {
        return Err("第二位置沒有接回來".into());
    }
    let behind = differences(&local, dir).0;
    if !away || behind == 0 {
        report.check(
            Outcome::Unverified,
            "接回後下一次存檔補齊",
            "第二位置沒有真的離開過",
        );
        return Ok(());
    }
    // The program copies after a save, so what was missed follows the next one.
    trial.add(&Entry::made_up())?;
    wait(60, same);
    report.check(
        Outcome::of(same()),
        "接回後下一次存檔補齊",
        format!("接回時缺 {behind} 個；之後{}", told()),
    );
    Ok(())
}
