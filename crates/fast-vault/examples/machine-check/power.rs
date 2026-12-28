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

use crate::driver::*;
use crate::report::{Outcome, Report};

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
        .custom_flags(FILE_FLAG_WRITE_THROUGH)
        .open(path)
        .map_err(kind)?;
    file.write_all(format!("{line}\n").as_bytes())
        .map_err(kind)?;
    file.sync_all().map_err(kind)
}

/// The lines that were written in full.
fn lines(path: &Path) -> Vec<String> {
    let text = std::fs::read_to_string(path).unwrap_or_default();
    let whole = text.rsplit_once('\n').map_or("", |t| t.0);
    whole.lines().map(str::to_owned).collect()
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
            None => PathBuf::from(std::env::var_os("ProgramFiles").ok_or("沒有 ProgramFiles")?)
                .join("FastVaultCheck"),
        };
        std::path::absolute(dir).map_err(kind)
    }

    fn of(args: &Args) -> Result<Self, String> {
        let dir = Self::dir(args)?;
        let marker = std::fs::read_to_string(dir.join(MARKER))
            .map_err(|_| "這裡沒有本程式建立的斷電測試（先執行 power install 或 init）")?;
        let acks = PathBuf::from(marker.trim());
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

    fn last_saved(&self) -> u64 {
        let lines = lines(&self.acks());
        lines
            .iter()
            .filter_map(|l| l.parse().ok())
            .max()
            .unwrap_or(0)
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
    let text = (count + 1).to_string();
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
    let main = file_hash(&root.join("vault.kdbx"));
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
            copy_of_main |= file_hash(&folder.join(&name)) == main;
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
    let since = ticks() + 120_000;
    let query = format!(
        "*[System[Provider[@Name='Microsoft-Windows-Kernel-Power'] and (EventID=41) and TimeCreated[timediff(@SystemTime) <= {since}]]]"
    );
    let asked = Command::new("wevtutil")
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
    if places.dir.join("stopped").exists() {
        return Err("先前已經失敗，保留現場，不再存檔".into());
    }
    let boot = now() - ticks() / 1000;
    let results = places.results();
    // A second run in the same boot says nothing about a power cut.
    let seen = lines(&results).iter().any(|l| {
        let at = l.split_whitespace().find_map(|w| w.strip_prefix("boot="));
        let at: Option<u64> = at.and_then(|a| a.parse().ok());
        at.is_some_and(|a| a.abs_diff(boot) < 60)
    });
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
    let said = places.last_saved() + if args.sabotage { 2 } else { 0 };
    let root = places.vault();
    let disk = WinDisk::new(root.clone());
    let mut desk = Desk::new(Store::new(&disk, layout(&root)));
    let mut step = || -> Result<(), String> {
        let (mut session, count) = open(&mut desk)?;
        // The very last save may have finished without being noted.
        if count != said && count != said + 1 {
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
        let seconds: Option<u64> = args.get("seconds").and_then(|s| s.parse().ok());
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
        append(&results, &format!("boot={boot} cut={cut} FAIL {why}"))?;
        append(&places.dir.join("stopped"), why)?;
    }
    done
}

fn schtasks(args: &[&str]) -> bool {
    let done = Command::new("schtasks").args(args).output();
    done.is_ok_and(|o| o.status.success())
}

fn create(args: &Args) -> Result<Places, String> {
    let dir = Places::dir(args)?;
    if dir.exists() {
        return Err("資料夾已經存在；先執行 power remove，或換一個 --dir".into());
    }
    let acks = match args.get("ack-dir") {
        Some(a) => std::path::absolute(a).map_err(kind)?,
        None => dir.clone(),
    };
    std::fs::create_dir_all(&dir).map_err(kind)?;
    std::fs::create_dir_all(&acks).map_err(kind)?;
    let places = Places { dir, acks };
    if places.acks().exists() {
        return Err("--ack-dir 裡已經有 saved.log".into());
    }
    let marker = places.acks.to_str().ok_or("資料夾名稱無法記錄")?;
    append(&places.dir.join(MARKER), marker)?;
    let target = args.get("target").unwrap_or("20");
    append(&places.dir.join("target"), target)?;
    Ok(places)
}

fn remove(places: &Places) -> Result<(), String> {
    let _ = schtasks(&["/End", "/TN", TASK]);
    let task = !schtasks(&["/Query", "/TN", TASK]) || schtasks(&["/Delete", "/TN", TASK, "/F"]);
    let _ = std::fs::remove_file(places.acks());
    let gone = wait(20, || {
        let _ = std::fs::remove_dir_all(&places.dir);
        !places.dir.exists()
    });
    match task && gone {
        true => Ok(()),
        false => Err("沒有清乾淨：請以系統管理員執行，並確認排程與資料夾".into()),
    }
}

fn status(args: &Args, places: &Places) -> Result<i32, String> {
    let results = lines(&places.results());
    let mut report = Report::new("power");
    let count = |word: &str| {
        let with = |l: &&String| l.split_whitespace().any(|w| w == word);
        results.iter().filter(with).count()
    };
    let cuts = results
        .iter()
        .filter(|l| l.contains(" cut=yes PASS"))
        .count();
    let target: usize = lines(&places.dir.join("target"))
        .first()
        .and_then(|t| t.parse().ok())
        .unwrap_or(20);
    report.fact("開機後檢查次數", results.len());
    report.fact("其中 Windows 記為非正常關機且通過", cuts);
    report.fact("非正常關機與否不明", count("cut=unknown"));
    report.fact("最後回報存好的次數", places.last_saved());
    report.fact(
        "成功紀錄的磁碟",
        if places.acks == places.dir {
            "同一顆"
        } else {
            "另一個資料夾"
        },
    );
    for line in results.iter().filter(|l| l.contains(" FAIL ")) {
        report.fact("失敗", line);
    }
    let fails = count("FAIL");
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
    if !keep_keys_with(vault_win::memory::keep) {
        return Err("無法保護金鑰".into());
    }
    match what {
        "init" => {
            init(&create(args)?)?;
            Ok(0)
        }
        "install" => {
            let places = create(args)?;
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
                    "/Create", "/TN", TASK, "/TR", &run, "/SC", "ONSTART", "/RU", "SYSTEM", "/F",
                ]);
                // The task keeps the default time limit of three days; each boot starts it anew.
                match made {
                    true => Ok(()),
                    false => Err("建不了開機排程，請以系統管理員執行".into()),
                }
            });
            if installed.is_err() {
                let _ = remove(&places);
            }
            installed?;
            println!("已安裝開機工作。重新開機一次即開始；之後反覆斷電，用 power status 看結果。");
            Ok(0)
        }
        "loop" => match verify_and_save(args, &Places::of(args)?) {
            Ok(()) => Ok(0),
            Err(why) => {
                println!("FAIL {why}");
                Ok(1)
            }
        },
        "status" => status(args, &Places::of(args)?),
        _ => {
            remove(&Places::of(args)?)?;
            println!("已移除開機工作與測試資料。");
            Ok(0)
        }
    }
}
