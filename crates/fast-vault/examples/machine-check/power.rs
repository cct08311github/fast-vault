//! Saving in a loop until the power goes, again after each start (design 12).
//! It uses the store, flow and disk of the product, without the window, so it
//! runs at boot with nobody logged on.

use std::io::Write;
use std::os::windows::fs::OpenOptionsExt;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::Instant;

use vault_core::guard::keep_keys_with;
use vault_core::kdf::KdfParams;
use vault_core::random::SystemRandom;
use vault_core::tree::FieldEdit;
use vault_flow::{Desk, Look, Session, World};
use vault_store::Store;
use vault_store::files::Outcome as Saved;
use vault_store::names::{Layout, parse_backup, parse_recovery};
use vault_win::disk::WinDisk;

use crate::checks::{boots, last_saved, positive, records};
use crate::driver::*;
use crate::report::{Outcome, Report};
use windows::Win32::UI::Shell::FOLDERID_ProgramFiles;

/// The vault here holds only a counter, so this opens nothing of anybody's.
const PASSWORD: &str = "power-check made up 7Qx2";
const TASK: &str = "FastVaultPowerCheck";
const MARKER: &str = "power.marker";
const FILE_FLAG_WRITE_THROUGH: u32 = 0x8000_0000;

fn now() -> u64 {
    std::time::UNIX_EPOCH.elapsed().map_or(0, |d| d.as_secs())
}

fn kind(e: std::io::Error) -> String {
    format!("磁碟：{}", e.kind())
}

/// On the disk when this returns, as far as the disk tells the truth.
fn append(path: &Path, line: &str) -> Result<(), String> {
    let mut file = std::fs::OpenOptions::new()
        .create(true)
        .append(true)
        .custom_flags(
            FILE_FLAG_WRITE_THROUGH
                | windows::Win32::Storage::FileSystem::FILE_FLAG_OPEN_REPARSE_POINT.0,
        )
        .open(path)
        .map_err(kind)?;
    file.write_all(format!("{line}\n").as_bytes())
        .map_err(kind)?;
    file.sync_all().map_err(kind)
}

fn managed() -> Result<PathBuf, String> {
    Ok(known_folder(&FOLDERID_ProgramFiles, None)?.join("FastVaultCheck"))
}

fn read_log(path: &Path) -> Result<String, String> {
    String::from_utf8(read_plain(path, 64 << 20)?).map_err(|_| "無法讀取完整紀錄".into())
}

struct Places {
    dir: PathBuf,
    /// Where what was saved is noted, on another disk if there is one.
    acks: PathBuf,
}

impl Places {
    fn dir(args: &Args) -> Result<PathBuf, String> {
        let dir = match args.get("dir") {
            Some(dir) => PathBuf::from(dir),
            // Only administrators may write here, and the task runs a program
            // from this folder as SYSTEM.
            None => managed()?,
        };
        std::path::absolute(dir).map_err(kind)
    }

    fn of(args: &Args) -> Result<Self, String> {
        let dir = Self::dir(args)?;
        let id = directory_id(&hold_dir(&dir)?)?;
        let marker = read_log(&dir.join(MARKER))?;
        let parts = records(&marker)?;
        let [volume, index, ack, ack_volume, ack_index] = parts.as_slice() else {
            return Err("無法確認測試標記".into());
        };
        let acks = PathBuf::from(ack);
        let aid = directory_id(&hold_dir(&acks)?)?;
        if !acks.is_absolute()
            || volume.parse().ok() != Some(id.0)
            || index.parse().ok() != Some(id.1)
            || ack_volume.parse().ok() != Some(aid.0)
            || ack_index.parse().ok() != Some(aid.1)
        {
            return Err("無法確認測試資料夾".into());
        }
        Ok(Self { dir, acks })
    }

    fn vault(&self) -> PathBuf {
        self.dir.join("vault")
    }

    fn acks(&self) -> PathBuf {
        self.acks.join("saved.log")
    }

    fn results(&self) -> PathBuf {
        self.dir.join("results.log")
    }

    fn last_saved(&self) -> Result<u64, String> {
        last_saved(&read_log(&self.acks())?)
    }

    fn target(&self) -> Result<u64, String> {
        let text = read_log(&self.dir.join("target"))?;
        let rows = records(&text)?;
        match rows.as_slice() {
            [target] => positive(target),
            _ => Err("目標次數無效".into()),
        }
    }
}

macro_rules! world {
    () => {
        &mut World {
            physical_memory: 8 << 30,
            now: now() as i64,
            rng: &mut SystemRandom,
        }
    };
}

fn layout(root: &Path) -> Layout {
    Layout {
        root: root.into(),
        second: None,
    }
}

fn save(
    desk: &mut Desk,
    session: &mut Session,
    vault: &vault_core::vault::Vault,
) -> Result<bool, String> {
    let (cipher, next) = session
        .begin_save(vault, world!())
        .map_err(|e| format!("準備存檔失敗：{e:?}"))?;
    let report = desk.save(&cipher, now() as i64);
    session
        .end_save(next, &report, world!())
        .map_err(|e| format!("存檔收尾失敗：{e:?}"))?;
    match report.outcome {
        Saved::Saved => Ok(true),
        // Another program holds the file; the program would wait as well.
        Saved::SavedPendingSwap => Ok(false),
        other => Err(format!("存檔失敗：{other:?}")),
    }
}

fn init(places: &Places) -> Result<(), String> {
    let root = places.vault();
    let disk = WinDisk::new(root.clone());
    let mut desk = Desk::new(Store::new(&disk, layout(&root)));
    if !matches!(desk.look(false), Ok(Look::New)) {
        return Err("資料夾裡已經有保險箱".into());
    }
    // Small: what is tried is the saving, not the key.
    let mut kdf = KdfParams::new_argon2id(3, &mut SystemRandom).map_err(|_| "沒有亂數")?;
    if let KdfParams::Argon2 { memory_bytes, .. } = &mut kdf {
        *memory_bytes = 64 << 10;
    }
    let mut session =
        Session::create(PASSWORD, kdf, world!()).map_err(|e| format!("建不了：{e:?}"))?;
    let mut vault = session.vault().clone();
    let group = vault.groups()[0].id;
    let count = FieldEdit {
        name: "Password",
        value: Some("0"),
        protected: true,
    };
    vault
        .add_entry(&group, &[count], now() as i64, &mut SystemRandom)
        .map_err(|_| "建不了項目")?;
    if !save(&mut desk, &mut session, &vault)? {
        return Err("第一次存檔沒有完成".into());
    }
    append(&places.acks(), "0")
}

/// Opens what the last boot left, as the program would without asking.
fn open(desk: &mut Desk) -> Result<(Session, u64), String> {
    let look = desk
        .look(false)
        .map_err(|e| format!("讀不了資料夾：{e:?}"))?;
    let copies = match look {
        Look::New => return Err("保險箱不見了".into()),
        Look::Choose(_) => return Err("要使用者選一份才能開".into()),
        Look::Ready(copies) => copies,
    };
    let (_, opened) = desk
        .open_first(&copies, PASSWORD, world!())
        .map_err(|e| format!("打不開：{e:?}"))?;
    let facts = opened.facts().map_err(|e| format!("打不開：{e:?}"))?;
    let on_disk = desk
        .enter(&facts, &copies, now() as i64)
        .map_err(|e| format!("換不上：{e:?}"))?;
    let session = opened.into_session(on_disk, false);
    let vault = session.vault();
    let entries = vault.entries();
    let count = entries.first().and_then(|e| vault.field(&e.id, "Password"));
    let count = count.and_then(|c| c.parse().ok()).ok_or("內容不對")?;
    Ok((session, count))
}

fn next(session: &Session, count: u64) -> Result<vault_core::vault::Vault, String> {
    let mut vault = session.vault().clone();
    let id = vault.entries().first().ok_or("內容不對")?.id;
    let text = count.checked_add(1).ok_or("計數溢位")?.to_string();
    let edit = FieldEdit {
        name: "Password",
        value: Some(&text),
        protected: true,
    };
    vault
        .edit_entry(&id, &[edit], now() as i64)
        .map_err(|_| "改不了項目")?;
    Ok(vault)
}

fn names(folder: &Path) -> Result<Vec<String>, String> {
    let all = std::fs::read_dir(folder).map_err(kind)?;
    all.map(|e| Ok(e.map_err(kind)?.file_name().to_string_lossy().into_owned()))
        .collect()
}

/// After a save that went through nothing is left over, and every backup opens.
fn tidy(root: &Path) -> Result<usize, String> {
    let extra: Vec<String> = names(root)?
        .into_iter()
        .filter(|n| !["vault.kdbx", "state", "backups"].contains(&n.as_str()))
        .collect();
    if !extra.is_empty() {
        return Err(format!("多出的檔：{}", extra.join("、")));
    }
    if !root.join("vault.kdbx").is_file() || !root.join("state").is_file() {
        return Err("少了正式檔或 state".into());
    }
    let main = checked_hash(&root.join("vault.kdbx"))?;
    let (mut count, mut copy_of_main) = (0, false);
    for period in names(&root.join("backups"))? {
        let folder = root.join("backups").join(period);
        for name in names(&folder)? {
            if parse_recovery(&name).is_some() {
                continue;
            }
            if parse_backup(&name).is_none() {
                return Err(format!("備份資料夾有多出的檔：{name}"));
            }
            stored(&folder.join(&name), PASSWORD).map_err(|e| format!("有一份備份{e}"))?;
            copy_of_main |= checked_hash(&folder.join(&name))? == main;
            count += 1;
        }
    }
    match copy_of_main {
        true => Ok(count),
        false => Err("最新內容沒有備份".into()),
    }
}

/// Whether Windows noted at this boot that it had not been shut down.
fn was_cut() -> &'static str {
    let since = ticks();
    let query = format!(
        "*[System[Provider[@Name='Microsoft-Windows-Kernel-Power'] and (EventID=41) and TimeCreated[timediff(@SystemTime) <= {since}]]]"
    );
    let Ok(tool) = system_tool("wevtutil.exe") else {
        return "unknown";
    };
    let asked = Command::new(tool)
        .args(["qe", "System", "/c:1", "/f:text"])
        .arg(format!("/q:{query}"))
        .output();
    match asked {
        Ok(out) if out.status.success() => match out.stdout.is_empty() {
            true => "no",
            false => "yes",
        },
        _ => "unknown",
    }
}

fn verify_and_save(args: &Args, places: &Places) -> Result<(), String> {
    let boot = now().checked_sub(ticks() / 1000).ok_or("開機時間無效")?;
    let results = places.results();
    let last = places.last_saved()?;
    let history = boots(&read_log(&results)?, last)?;
    if history.failures > 0 {
        return Err("先前已經失敗，保留現場，不再存檔".into());
    }
    let seen = history.latest.is_some_and(|at| at.abs_diff(boot) < 60);
    let cut = match seen {
        true => "same-boot",
        // The event log starts a little after us.
        false => {
            if args.get("seconds").is_none() {
                pause(30_000);
            }
            was_cut()
        }
    };
    let said = last
        .checked_add(if args.sabotage { 2 } else { 0 })
        .ok_or("計數溢位")?;
    let root = places.vault();
    let disk = WinDisk::new(root.clone());
    let mut desk = Desk::new(Store::new(&disk, layout(&root)));
    let mut step = || -> Result<(), String> {
        let (mut session, count) = open(&mut desk)?;
        // The very last save may have finished without being noted.
        if count != said && Some(count) != said.checked_add(1) {
            return Err(format!("內容是第 {count} 次，最後回報存好的是第 {said} 次"));
        }
        let vault = next(&session, count)?;
        let done = wait(60, || {
            desk.settled() || desk.retry().is_ok() && desk.settled()
        });
        if !done || !save(&mut desk, &mut session, &vault)? {
            return Err("開機後第一次存檔沒有完成".into());
        }
        let mut count = count + 1;
        append(&places.acks(), &count.to_string())?;
        let backups = tidy(&root)?;
        append(
            &results,
            &format!("boot={boot} cut={cut} PASS count={count} backups={backups}"),
        )?;
        println!("開機後檢查通過，繼續存檔直到斷電。");
        let seconds = args.get("seconds").map(positive).transpose()?;
        let start = Instant::now();
        while seconds.is_none_or(|s| start.elapsed().as_secs() < s) {
            let vault = next(&session, count)?;
            if save(&mut desk, &mut session, &vault)? {
                count += 1;
                append(&places.acks(), &count.to_string())?;
            } else {
                pause(1000);
                desk.retry().map_err(|e| format!("換不上：{e:?}"))?;
                // What is waiting is the newest content.
                if desk.settled() {
                    count += 1;
                    append(&places.acks(), &count.to_string())?;
                }
            }
        }
        Ok(())
    };
    let done = step();
    if let Err(why) = &done {
        println!("FAIL {why}");
        append(&results, &format!("boot={boot} cut={cut} FAIL"))?;
    }
    done
}

fn schtasks(args: &[&str]) -> bool {
    let Ok(tool) = system_tool("schtasks.exe") else {
        return false;
    };
    let done = Command::new(tool).args(args).output();
    done.is_ok_and(|o| o.status.success())
}

fn create(args: &Args) -> Result<Places, String> {
    let dir = Places::dir(args)?;
    let target = positive(args.get("target").unwrap_or("20"))?;
    if dir.try_exists().map_err(kind)? {
        return Err("資料夾已經存在，請先確認是否為先前的測試資料".into());
    }
    let acks = match args.get("ack-dir") {
        Some(a) => std::path::absolute(a).map_err(kind)?,
        None => dir.clone(),
    };
    std::fs::create_dir(&dir).map_err(kind)?;
    let id = directory_id(&hold_dir(&dir)?)?;
    let acks = if acks == dir {
        dir.clone()
    } else {
        std::fs::create_dir_all(&acks).map_err(kind)?;
        let _base = hold_dir(&acks)?;
        let dedicated = acks.join(made_up("FastVaultCheck"));
        std::fs::create_dir(&dedicated).map_err(kind)?;
        dedicated
    };
    let aid = directory_id(&hold_dir(&acks)?)?;
    let path = acks
        .to_str()
        .filter(|s| !s.contains(['\r', '\n']))
        .ok_or("資料夾名稱無法記錄")?;
    append(
        &dir.join(MARKER),
        &format!("{}\n{}\n{path}\n{}\n{}", id.0, id.1, aid.0, aid.1),
    )?;
    append(&dir.join("target"), &target.to_string())?;
    std::fs::File::create_new(dir.join("results.log")).map_err(kind)?;
    Ok(Places { dir, acks })
}

fn remove(places: &Places) -> Result<(), String> {
    if places.dir.join("installed").try_exists().map_err(kind)? {
        if places.dir != managed()?
            || read_log(&places.dir.join("installed"))? != format!("{TASK}\n")
        {
            return Err("無法確認開機工作".into());
        }
        let _ = schtasks(&["/End", "/TN", TASK]);
        if !schtasks(&["/Delete", "/TN", TASK, "/F"]) {
            return Err("無法移除開機工作，保留測試資料".into());
        }
        std::fs::remove_file(places.dir.join("installed")).map_err(kind)?;
    }
    if places.acks != places.dir {
        std::fs::remove_file(places.acks()).map_err(kind)?;
        std::fs::remove_dir(&places.acks).map_err(kind)?;
    }
    std::fs::remove_dir_all(&places.dir).map_err(kind)
}

fn status(args: &Args, places: &Places) -> Result<i32, String> {
    let mut report = Report::new("power");
    let stopped = places.dir.join("stopped").try_exists().map_err(kind)?;
    if stopped {
        report.check(Outcome::Fail, "斷電測試已停止", "保留現場核對");
        return report.finish(&args.out()?);
    }
    let text = read_log(&places.results())?;
    let last = places.last_saved()?;
    let history = boots(&text, last)?;
    let target = places.target()?;
    let cuts = history.cuts;
    let fails = history.failures;
    report.fact("開機後檢查次數", history.total);
    report.fact("其中 Windows 記為非正常關機且通過", cuts);
    report.fact("非正常關機與否不明", history.unknown);
    report.fact("最後回報存好的次數", last);
    report.check(
        Outcome::of(fails == 0),
        "沒有任何一次檢查失敗",
        format!("{fails} 次失敗"),
    );
    report.check(
        if cuts >= target {
            Outcome::Pass
        } else {
            Outcome::Unverified
        },
        "斷電次數達到目標",
        format!("{cuts}／{target}"),
    );
    report.finish(&args.out()?)
}

pub fn run(args: &Args, what: &str) -> Result<i32, String> {
    if !matches!(what, "init" | "install" | "loop" | "status" | "remove") {
        return Err("power 後面要接 init、install、loop、status 或 remove".into());
    }
    if args.get("seconds").is_some() && what != "loop"
        || args.get("target").is_some() && !matches!(what, "install" | "init")
    {
        return Err("目標或時間參數不適用".into());
    }
    args.get("seconds").map(positive).transpose()?;
    if !keep_keys_with(vault_win::memory::keep) {
        return Err("無法保護金鑰".into());
    }
    match what {
        "init" => {
            init(&create(args)?)?;
            Ok(0)
        }
        "install" => {
            if Places::dir(args)? != managed()? || !elevated() {
                return Err("開機工作必須由管理員安裝在指定的 Program Files 測試資料夾".into());
            }
            let places = create(args)?;
            let _dir = hold_dir(&places.dir)?;
            let exe = places.dir.join("machine-check.exe");
            let installed = init(&places).and_then(|()| {
                // A copy of our own, which stays where the task expects it.
                let me = std::env::current_exe().map_err(kind)?;
                std::fs::copy(me, &exe).map_err(kind)?;
                let run = format!(
                    "\"{}\" power loop --dir \"{}\"",
                    exe.display(),
                    places.dir.display()
                );
                let made = schtasks(&[
                    "/Create", "/TN", TASK, "/TR", &run, "/SC", "ONSTART", "/RU", "SYSTEM",
                ]);
                // The task keeps the default time limit of three days; each boot starts it anew.
                match made {
                    true => append(&places.dir.join("installed"), TASK),
                    false => Err("建不了開機排程，請以系統管理員執行".into()),
                }
            });
            installed?;
            println!("已安裝開機工作。重新開機一次即開始；之後反覆斷電，用 power status 看結果。");
            Ok(0)
        }
        "loop" => {
            let places = Places::of(args)?;
            let stopped = places.dir.join("stopped");
            if stopped.try_exists().map_err(kind)? {
                println!("FAIL 先前已經失敗，保留現場");
                return Ok(1);
            }
            places.target()?;
            match verify_and_save(args, &places) {
                Ok(()) => Ok(0),
                Err(why) => {
                    println!("FAIL {why}");
                    if append(&stopped, "FAIL").is_err() {
                        println!("無法寫入停止記錄，請保留現場核對");
                    }
                    Ok(1)
                }
            }
        }
        "status" => status(args, &Places::of(args)?),
        _ => {
            remove(&Places::of(args)?)?;
            println!("已移除開機工作與測試資料。");
            Ok(0)
        }
    }
}
