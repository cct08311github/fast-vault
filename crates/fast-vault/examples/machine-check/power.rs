//! Saving in a loop until the power goes, again after each start (design 12).
//! It uses the store, flow and disk of the product, without the window, so it
//! runs at boot with nobody logged on.

use std::io::Write;
use std::os::windows::fs::{MetadataExt, OpenOptionsExt};
use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::Instant;

use vault_core::guard::keep_keys_with;
use vault_core::kdf::KdfParams;
use vault_core::random::SystemRandom;
use vault_core::tree::FieldEdit;
use vault_flow::{Desk, Look, Session, World};
use vault_store::Store;
use vault_store::disk::Disk;
use vault_store::files::Outcome as Saved;
use vault_store::names::{Layout, parse_backup, parse_recovery};
use vault_win::disk::WinDisk;

use crate::checks::{
    BootEvent, RELEASE_CUTS, SKIPPED, Segments, boot_logs, live_log, observed_failure, positive,
    records, saved_logs, segments, test_task,
};
use crate::driver::*;
use crate::report::{Outcome, Report, UNVERIFIED};
use windows::Win32::UI::Shell::FOLDERID_ProgramFiles;

/// The vault here holds only a counter, so this opens nothing of anybody's.
const PASSWORD: &str = "power-check made up 7Qx2";
const TASK: &str = "FastVaultPowerCheck";
const MARKER: &str = "power.marker";
const REMOVING: &str = "removing.marker";
const CREATING: &str = "power.marker.new";
const FINISHING: &str = "removing.marker.new";
const INSTALLED: &str = "installed";
const INSTALLING: &str = "installed.new";
const MANUAL: &str = "無法確認本輪標記。保留現場，請人工核對兩端資料夾的身分、內容及同名開機工作，勿逕行刪除或重裝。";
const RETRY: &str = "請先留存結果，再用原測試目錄執行 power remove，確認清理完成後重試。";
const FILE_FLAG_WRITE_THROUGH: u32 = 0x8000_0000;

fn now() -> u64 {
    std::time::UNIX_EPOCH.elapsed().map_or(0, |d| d.as_secs())
}

fn kind(e: std::io::Error) -> String {
    format!("磁碟：{}", e.kind())
}

/// On the disk when this returns, as far as the disk tells the truth.
fn append(path: &Path, line: &str) -> Result<(), String> {
    write_record(path, line, true)
}

fn append_log(path: &Path, line: &str) -> Result<(), String> {
    write_record(path, line, false)
}

fn write_record(path: &Path, line: &str, create: bool) -> Result<(), String> {
    let mut file = std::fs::OpenOptions::new()
        .create(create)
        .append(true)
        .share_mode(windows::Win32::Storage::FileSystem::FILE_SHARE_READ.0)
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

fn status_log(path: &Path) -> Result<String, String> {
    let read = || {
        String::from_utf8(read_appending(path, 64 << 20)?)
            .map_err(|_| "無法讀取完整紀錄".to_string())
    };
    let first = read()?;
    if !first.ends_with('\n') && observed_failure(&[&first]) {
        return Ok(first);
    }
    let mut initial = Some(first);
    live_log(|| initial.take().map_or_else(read, Ok), || pause(100))
}

fn read_segments(path: &Path, live: bool) -> Result<Segments, String> {
    let parent = path.parent().ok_or("無法核對紀錄位置")?;
    let held = hold_dir(parent)?;
    segments(path, directory_id(&held)?, &names(parent)?, |p, active| {
        if live && active {
            status_log(p)
        } else {
            read_log(p)
        }
    })
}

/// Only called after both histories and the boot time have been checked.
/// A cut just after creating the empty file is safe to replay.
fn resume(log: &Segments) -> Result<&Path, String> {
    if let Some(next) = &log.next {
        std::fs::File::create_new(next)
            .and_then(|f| f.sync_all())
            .map_err(kind)?;
        Ok(next)
    } else {
        Ok(log.paths.last().ok_or("缺少紀錄")?)
    }
}

struct Places {
    dir: PathBuf,
    id: (u32, u64),
    /// Where what was saved is noted, on another disk if there is one.
    acks: PathBuf,
    ack_id: (u32, u64),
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

    /// Removing the local test task must also work with the other disk away.
    fn local(args: &Args, marker: &str) -> Result<Self, String> {
        let dir = Self::dir(args)?;
        let id = directory_id(&hold_dir(&dir)?)?;
        let marker =
            String::from_utf8(read_plain(&dir.join(marker), 1 << 20)?).map_err(|_| MANUAL)?;
        let parts = records(&marker)?;
        let [volume, index, ack, ack_volume, ack_index] = parts.as_slice() else {
            return Err("無法確認測試標記".into());
        };
        let acks = PathBuf::from(ack);
        let ack_id = (
            ack_volume.parse().map_err(|_| "無法確認紀錄磁碟")?,
            ack_index.parse().map_err(|_| "無法確認紀錄資料夾")?,
        );
        if !acks.is_absolute()
            || volume.parse().ok() != Some(id.0)
            || index.parse().ok() != Some(id.1)
            || ack_id.0 == 0
            || ack_id.1 == 0
            || acks == dir && ack_id != id
        {
            return Err("無法確認測試資料夾".into());
        }
        Ok(Self {
            dir,
            id,
            acks,
            ack_id,
        })
    }

    fn check_acks(&self) -> Result<std::fs::File, String> {
        let dir = hold_dir(&self.acks)?;
        if directory_id(&dir)? != self.ack_id {
            return Err("無法確認紀錄資料夾".into());
        }
        Ok(dir)
    }

    /// The startup task may run before the original log disk is mounted.
    /// A missed observation is local evidence, never a successful cut.
    fn startup_acks(&self, seconds: u64) -> Result<std::fs::File, String> {
        if self.acks == self.dir {
            return self.check_acks();
        }
        let mut held = None;
        wait(seconds, || {
            held = self.check_acks().ok();
            held.is_some()
        });
        if let Some(dir) = held {
            return Ok(dir);
        }
        // The remote count is not available yet. Validate the local
        // sequence before appending and check the count on reconnection.
        let results = read_segments(&self.results(), false)?;
        if observed_failure(&results.parts) {
            return Err("已有檢查失敗，請保留現場".into());
        }
        boot_logs(&results.parts, None)?;
        append_log(results.paths.last().ok_or("缺少開機紀錄")?, SKIPPED)?;
        Err("未能確認原紀錄磁碟，本次開機未執行存檔檢查".into())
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
) -> Result<bool, Stop> {
    let (cipher, next) = session
        .begin_save(vault, world!())
        .map_err(|_| Stop::SAVE_PREPARE)?;
    let report = desk.save(&cipher, now() as i64);
    session
        .end_save(next, &report, world!())
        .map_err(|_| Stop::SAVE_FINISH)?;
    match report.outcome {
        Saved::Saved => Ok(true),
        // Another program holds the file; the program would wait as well.
        Saved::SavedPendingSwap => Ok(false),
        Saved::ChangedElsewhere => Err(Stop::SAVE_CHANGED),
        Saved::RecordsMismatch => Err(Stop::SAVE_MISMATCH),
        Saved::Failed(_) => Err(Stop::SAVE_WRITE),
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
    let mut session = Session::create(PASSWORD, kdf, world!()).map_err(|_| "無法建立測試保險箱")?;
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
    if !save(&mut desk, &mut session, &vault).map_err(Stop::record)? {
        return Err("第一次存檔沒有完成".into());
    }
    append(&places.acks(), "0")
}

/// Opens what the last boot left, as the program would without asking.
fn open(desk: &mut Desk) -> Result<(Session, u64), Stop> {
    let look = desk.look(false).map_err(|_| Stop::OPEN_READ)?;
    let copies = match look {
        Look::New => return Err(Stop::OPEN_MISSING),
        Look::Choose(_) => return Err(Stop::OPEN_CHOICE),
        Look::Ready(copies) => copies,
    };
    let (at, opened) = desk
        .open_first(&copies, PASSWORD, world!())
        .map_err(|_| Stop::OPEN_UNLOCK)?;
    if at != 0 || opened.notices.older_than.is_some() || opened.notices.another_vault {
        return Err(Stop::OPEN_CONFIRM);
    }
    let facts = opened.facts().map_err(|_| Stop::OPEN_FACTS)?;
    let on_disk = desk
        .enter(&facts, &copies, now() as i64)
        .map_err(|_| Stop::OPEN_SWAP)?;
    let session = opened.into_session(on_disk, false);
    let vault = session.vault();
    let entries = vault.entries();
    let count = entries.first().and_then(|e| vault.field(&e.id, "Password"));
    let count = count
        .and_then(|c| c.parse().ok())
        .ok_or(Stop::OPEN_COUNTER)?;
    Ok((session, count))
}

fn next(session: &Session, count: u64) -> Result<vault_core::vault::Vault, Stop> {
    let mut vault = session.vault().clone();
    let id = vault.entries().first().ok_or(Stop::SAVE_EDIT)?.id;
    let text = count.checked_add(1).ok_or(Stop::SAVE_OVERFLOW)?.to_string();
    let edit = FieldEdit {
        name: "Password",
        value: Some(&text),
        protected: true,
    };
    vault
        .edit_entry(&id, &[edit], now() as i64)
        .map_err(|_| Stop::SAVE_EDIT)?;
    Ok(vault)
}

fn names(folder: &Path) -> Result<Vec<String>, String> {
    let all = std::fs::read_dir(folder).map_err(kind)?;
    all.map(|e| Ok(e.map_err(kind)?.file_name().to_string_lossy().into_owned()))
        .collect()
}

/// After a save that went through nothing is left over, and every backup opens.
fn tidy(root: &Path) -> Result<usize, Stop> {
    let list = |dir: &Path| names(dir).map_err(|_| Stop::BACKUP_LIST);
    let extra = list(root)?
        .into_iter()
        .any(|n| !["vault.kdbx", "state", "backups"].contains(&n.as_str()));
    if extra {
        return Err(Stop::BACKUP_EXTRA);
    }
    if !root.join("vault.kdbx").is_file() || !root.join("state").is_file() {
        return Err(Stop::BACKUP_MISSING);
    }
    let main = checked_hash(&root.join("vault.kdbx")).map_err(|_| Stop::BACKUP_READ)?;
    let (mut count, mut copy_of_main) = (0, false);
    for period in list(&root.join("backups"))? {
        let folder = root.join("backups").join(period);
        for name in list(&folder)? {
            if parse_recovery(&name).is_some() {
                continue;
            }
            if parse_backup(&name).is_none() {
                return Err(Stop::BACKUP_NAME);
            }
            stored(&folder.join(&name), PASSWORD).map_err(|_| Stop::BACKUP_OPEN)?;
            copy_of_main |=
                checked_hash(&folder.join(&name)).map_err(|_| Stop::BACKUP_READ)? == main;
            count += 1;
        }
    }
    match copy_of_main {
        true => Ok(count),
        false => Err(Stop::BACKUP_STALE),
    }
}

/// Query one event per provider. A missing result differs from a failed query.
fn was_cut(boot: u64) -> &'static str {
    let Ok(tool) = system_tool("wevtutil.exe") else {
        return "unknown";
    };
    let latest = |provider: &str, id: u32| {
        let query = format!("*[System[Provider[@Name='{provider}'] and (EventID={id})]]");
        let out = Command::new(&tool)
            .args(["qe", "System", "/c:1", "/rd:true", "/f:xml", "/uni:true"])
            .arg(format!("/q:{query}"))
            .output()
            .ok()?;
        if !out.status.success() {
            return None;
        }
        BootEvent::read(&out.stdout)
    };
    match (
        latest("Microsoft-Windows-Kernel-General", 12),
        latest("Microsoft-Windows-Kernel-Power", 41),
        latest("EventLog", 6008),
    ) {
        (Some(Some(start)), Some(power), Some(shutdown)) => start.cut(boot, now(), power, shutdown),
        _ => "unknown",
    }
}

/// Only these fixed descriptions may enter a report. Incomplete evidence
/// stops the loop before any further saves, without claiming a vault failure.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Stop {
    Fail(&'static str),
    Mismatch {
        actual: u64,
        reported: u64,
        sabotage: bool,
    },
    Unknown(&'static str),
}

// Keep the writers, reader's allow-list and round-trip tests in sync.
macro_rules! failures {
    ($($name:ident => $code:literal),+ $(,)?) => {
        $(const $name: Self = Self::Fail($code);)+
        const FAILURES: &[Self] = &[$(Self::$name),+];
    };
}

impl Stop {
    failures! {
        PRIOR => "FAIL",
        OPEN => "FAIL open",
        SAVE => "FAIL save",
        BACKUP => "FAIL backup",
        COUNT => "FAIL count-mismatch",
        OPEN_READ => "FAIL open read",
        OPEN_MISSING => "FAIL open missing",
        OPEN_CHOICE => "FAIL open choice",
        OPEN_UNLOCK => "FAIL open unlock",
        OPEN_CONFIRM => "FAIL open confirm",
        OPEN_FACTS => "FAIL open facts",
        OPEN_SWAP => "FAIL open swap",
        OPEN_COUNTER => "FAIL open counter",
        SAVE_EDIT => "FAIL save edit",
        SAVE_OVERFLOW => "FAIL save overflow",
        SAVE_PREPARE => "FAIL save prepare",
        SAVE_CHANGED => "FAIL save changed",
        SAVE_MISMATCH => "FAIL save mismatch",
        SAVE_WRITE => "FAIL save write",
        SAVE_FINISH => "FAIL save finish",
        SAVE_TIMEOUT => "FAIL save timeout",
        SAVE_PENDING => "FAIL save pending",
        SAVE_RETRY => "FAIL save retry",
        BACKUP_LIST => "FAIL backup list",
        BACKUP_EXTRA => "FAIL backup extra",
        BACKUP_MISSING => "FAIL backup missing",
        BACKUP_READ => "FAIL backup read",
        BACKUP_NAME => "FAIL backup name",
        BACKUP_OPEN => "FAIL backup open",
        BACKUP_STALE => "FAIL backup stale",
    }
    const ACK: Self = Self::Unknown("UNVERIFIED saved-log");
    const RESULTS: Self = Self::Unknown("UNVERIFIED results-log");
    const CLOCK: Self = Self::Unknown("UNVERIFIED boot-time");
    const TARGET: Self = Self::Unknown("UNVERIFIED target");
    const MARK: Self = Self::Unknown("UNVERIFIED stop-record");

    fn record(self) -> String {
        match self {
            Self::Fail(s) | Self::Unknown(s) => s.to_owned(),
            Self::Mismatch {
                actual,
                reported,
                sabotage,
            } => {
                format!(
                    "FAIL count-mismatch actual={actual} reported={reported} sabotage={sabotage}"
                )
            }
        }
    }

    fn load(path: &Path) -> Self {
        let Ok(text) = read_plain(path, 128) else {
            return Self::MARK;
        };
        if let Ok(row) = std::str::from_utf8(&text)
            && let ["FAIL", "count-mismatch", a, r, s] =
                row.trim_end().split(' ').collect::<Vec<_>>().as_slice()
            && let Some(actual) = a.strip_prefix("actual=").and_then(|n| n.parse().ok())
            && let Some(reported) = r.strip_prefix("reported=").and_then(|n| n.parse().ok())
            && let Some(sabotage) = s.strip_prefix("sabotage=").and_then(|n| n.parse().ok())
        {
            let error = Self::Mismatch {
                actual,
                reported,
                sabotage,
            };
            if row == format!("{}\n", error.record()) {
                return error;
            }
        }
        Self::FAILURES
            .iter()
            .copied()
            .chain([Self::ACK, Self::RESULTS, Self::CLOCK, Self::TARGET])
            .find(|s| text == format!("{}\n", s.record()).as_bytes())
            .unwrap_or(Self::MARK)
    }

    /// A restart can interrupt the stop marker after the failure was
    /// already written. The loop and status must agree in that case.
    fn persisted(places: &Places) -> Result<Option<Self>, String> {
        let path = places.dir.join("stopped");
        if !path.try_exists().map_err(kind)? {
            return Ok(None);
        }
        let stop = Self::load(&path);
        if matches!(stop, Self::Unknown(_))
            && let Ok(results) = read_segments(&places.results(), false)
            && observed_failure(&results.parts)
        {
            return Ok(Some(Self::PRIOR));
        }
        Ok(Some(stop))
    }

    fn report(self, report: &mut Report) {
        let outcome = match self {
            Self::Unknown(_) => Outcome::Unverified,
            _ => Outcome::Fail,
        };
        report.check(outcome, "斷電測試已停止", self.record());
    }

    fn exit(self) -> i32 {
        println!("{}，保留現場核對", self.record());
        match self {
            Self::Fail(_) | Self::Mismatch { .. } => 1,
            Self::Unknown(_) => UNVERIFIED,
        }
    }
}

fn verify_and_save(args: &Args, places: &Places) -> Result<(), Stop> {
    places.target().map_err(|_| Stop::TARGET)?;
    let boot = now().checked_sub(ticks() / 1000).ok_or(Stop::CLOCK)?;
    let results_log = read_segments(&places.results(), false).map_err(|_| Stop::RESULTS)?;
    if observed_failure(&results_log.parts) {
        return Err(Stop::PRIOR);
    }
    let ack_log = read_segments(&places.acks(), false).map_err(|_| Stop::ACK)?;
    let saved = saved_logs(&ack_log.parts).map_err(|_| Stop::ACK)?;
    let history = boot_logs(&results_log.parts, Some(&saved)).map_err(|_| Stop::RESULTS)?;
    if saved.interrupted() && history.total == 0
        || ack_log.next.is_some() && results_log.next.is_some()
    {
        return Err(Stop::ACK);
    }
    let seen = history.same_boot(boot).ok_or(Stop::CLOCK)?;
    let cut = match seen {
        true => "same-boot",
        // The event log starts a little after us.
        false => {
            if args.get("seconds").is_none() {
                pause(30_000);
            }
            was_cut(boot)
        }
    };
    let results = resume(&results_log).map_err(|_| Stop::RESULTS)?;
    let root = places.vault();
    let disk = WinDisk::new(root.clone());
    let mut desk = Desk::new(Store::new(&disk, layout(&root)));
    let mut step = || -> Result<(), Stop> {
        let (mut session, count) = open(&mut desk)?;
        let catch_up = saved.catch_up(count, args.sabotage).ok_or(Stop::Mismatch {
            actual: count,
            reported: saved.last,
            sabotage: args.sabotage,
        })?;
        let acks = resume(&ack_log).map_err(|_| Stop::ACK)?;
        let note = |n: u64| append_log(acks, &n.to_string()).map_err(|_| Stop::ACK);
        if catch_up {
            note(count)?;
        }
        let vault = next(&session, count)?;
        let done = wait(60, || {
            desk.settled() || desk.retry().is_ok() && desk.settled()
        });
        if !done {
            return Err(Stop::SAVE_TIMEOUT);
        }
        if !save(&mut desk, &mut session, &vault)? {
            return Err(Stop::SAVE_PENDING);
        }
        let mut count = count + 1;
        note(count)?;
        let backups = tidy(&root)?;
        append_log(
            results,
            &format!("boot={boot} cut={cut} PASS count={count} backups={backups}"),
        )
        .map_err(|_| Stop::RESULTS)?;
        println!("開機後檢查通過，繼續存檔直到斷電。");
        let seconds = args
            .get("seconds")
            .map(positive)
            .transpose()
            .map_err(|_| Stop::TARGET)?;
        let start = Instant::now();
        while seconds.is_none_or(|s| start.elapsed().as_secs() < s) {
            let vault = next(&session, count)?;
            if save(&mut desk, &mut session, &vault)? {
                count += 1;
                note(count)?;
            } else {
                pause(1000);
                desk.retry().map_err(|_| Stop::SAVE_RETRY)?;
                // What is waiting is the newest content.
                if desk.settled() {
                    count += 1;
                    note(count)?;
                }
            }
        }
        Ok(())
    };
    let done = step();
    if let Err(Stop::Fail(_) | Stop::Mismatch { .. }) = done {
        // A log write error must never downgrade an observed failure.
        let _ = append_log(results, &format!("boot={boot} cut={cut} FAIL"));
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

/// Until the marker is durable, roll back only a still-empty folder we
/// just made and can identify. Never recursively remove an unknown tree.
struct NewFolder {
    path: PathBuf,
    id: (u32, u64),
    recorded: bool,
}

impl NewFolder {
    fn create(path: PathBuf) -> Result<Self, String> {
        // Refuse a volume without stable IDs before reserving a name.
        let parent = hold_dir(path.parent().ok_or("缺少上層資料夾")?)
            .map_err(|_| "請先建立測試目錄的上層資料夾，並確認它可讀且不是轉接點")?;
        directory_id(&parent)?;
        std::fs::create_dir(&path).map_err(kind)?;
        let id = hold_dir(&path)
            .and_then(|dir| directory_id(&dir))
            .map_err(|_| MANUAL)?;
        Ok(Self {
            path,
            id,
            recorded: false,
        })
    }
}

impl Drop for NewFolder {
    fn drop(&mut self) {
        if !self.recorded
            && hold_dir(&self.path).and_then(|d| directory_id(&d)).ok() == Some(self.id)
        {
            let _ = std::fs::remove_dir(&self.path);
        }
    }
}

/// Only publish a complete, flushed marker, and never replace an existing
/// one. A staged file is not evidence that a task was registered.
fn publish_marker(dir: &Path, name: &str, bytes: &[u8]) -> Result<(), String> {
    let staged = dir.join(format!("{name}.new"));
    let mut file = std::fs::File::create_new(&staged).map_err(kind)?;
    file.write_all(bytes)
        .and_then(|()| file.sync_all())
        .map_err(kind)?;
    drop(file);
    if read_plain(&staged, 1 << 20)? != bytes {
        return Err(MANUAL.into());
    }
    WinDisk::new(dir.to_owned())
        .rename(&staged, &dir.join(name))
        .map_err(|_| MANUAL.into())
}

/// On explicit removal only, accept a fully written staging marker if
/// both directory identifiers in it can be checked. Never infer ownership
/// from an empty folder, a filename alone, or conflicting markers.
fn removal_marker(args: &Args) -> Result<(Places, &'static str), String> {
    let dir = Places::dir(args)?;
    let entries = names(&dir).map_err(|_| MANUAL)?;
    let mut candidates = [MARKER, CREATING, REMOVING, FINISHING]
        .into_iter()
        .filter(|name| entries.iter().any(|entry| entry == name));
    let marker = candidates.next().ok_or(MANUAL)?;
    if candidates.next().is_some() {
        return Err(MANUAL.into());
    }
    Ok((Places::local(args, marker).map_err(|_| MANUAL)?, marker))
}

fn create(args: &Args) -> Result<Places, String> {
    let dir = Places::dir(args)?;
    let target = args
        .get("target")
        .map(positive)
        .transpose()?
        .unwrap_or(RELEASE_CUTS);
    if dir.try_exists().map_err(kind)? {
        return Err(if removal_marker(args).is_ok() {
            format!("測試目錄已存在。{RETRY}")
        } else {
            MANUAL.into()
        });
    }
    let acks = match args.get("ack-dir") {
        Some(a) => std::path::absolute(a).map_err(kind)?,
        None => dir.clone(),
    };
    if acks != dir && acks.starts_with(&dir) {
        return Err("請將紀錄位置設在測試資料夾以外".into());
    }
    let mut local = NewFolder::create(dir.clone())?;
    let mut external = if acks == dir {
        None
    } else {
        std::fs::create_dir_all(&acks).map_err(kind)?;
        Some(NewFolder::create(acks.join(made_up("FastVaultCheck")))?)
    };
    let id = local.id;
    let log = external.as_ref().unwrap_or(&local);
    let (acks, aid) = (log.path.clone(), log.id);
    let path = acks
        .to_str()
        .filter(|s| !s.contains(['\r', '\n']))
        .ok_or("資料夾名稱無法記錄")?;
    let here = hold_dir(&dir)?;
    let there = hold_dir(&acks)?;
    if directory_id(&here)? != id || directory_id(&there)? != aid {
        return Err("無法確認新建立的測試資料夾".into());
    }
    let data = format!("{}\n{}\n{path}\n{}\n{}\n", id.0, id.1, aid.0, aid.1);
    // Keep the external folder as well if staging leaves evidence behind.
    local.recorded = true;
    if let Some(folder) = &mut external {
        folder.recorded = true;
    }
    publish_marker(&dir, MARKER, data.as_bytes()).map_err(|_| {
        if removal_marker(args).is_ok() {
            format!("建立測試標記未完成。{RETRY}")
        } else {
            MANUAL.into()
        }
    })?;
    append(&dir.join("target"), &target.to_string())
        .map_err(|_| format!("寫入目標未完成。{RETRY}"))?;
    std::fs::File::create_new(dir.join("results.log"))
        .map_err(|_| format!("建立紀錄未完成。{RETRY}"))?;
    Ok(Places {
        dir,
        id,
        acks,
        ack_id: aid,
    })
}

fn copy_program(exe: &Path) -> Result<(), String> {
    let mut source = std::fs::File::open(std::env::current_exe().map_err(kind)?).map_err(kind)?;
    let mut dest = std::fs::File::create_new(exe).map_err(kind)?;
    std::io::copy(&mut source, &mut dest).map_err(kind)?;
    dest.sync_all().map_err(kind)
}

/// Registration is the only step that can create a task. Even when it
/// reports failure, removal must query the live action before touching it.
fn install_at(
    places: &Places,
    initialize: impl FnOnce(&Places) -> Result<(), String>,
    copy: impl FnOnce(&Path) -> Result<(), String>,
    register: impl FnOnce(&str) -> bool,
) -> Result<(), String> {
    let dir = &places.dir;
    let local = hold_dir(dir).map_err(|_| MANUAL)?;
    if directory_id(&local)? != places.id {
        return Err(MANUAL.into());
    }
    let _acks = places
        .check_acks()
        .map_err(|_| format!("紀錄位置無法核對。{RETRY}"))?;
    initialize(places).map_err(|_| format!("初始化未完成。{RETRY}"))?;
    let exe = dir.join("machine-check.exe");
    copy(&exe).map_err(|_| format!("複製測試程式未完成。{RETRY}"))?;
    publish_marker(dir, INSTALLED, format!("{TASK}\n").as_bytes())
        .map_err(|_| format!("寫入安裝標記未完成。{RETRY}"))?;
    let run = format!(
        "\"{}\" power loop --dir \"{}\"",
        exe.display(),
        dir.display()
    );
    if !register(&run) {
        return Err(format!("無法確認開機工作註冊結果。{RETRY}"));
    }
    Ok(())
}

/// Read only the named task on this computer. Only a confirmed absence is
/// equivalent to no task. Refuse an unrelated action, even under our name.
fn registered_here(dir: &Path) -> Result<bool, String> {
    use windows::Win32::Foundation::{E_INVALIDARG, ERROR_FILE_NOT_FOUND};
    use windows::Win32::System::Com::{
        CLSCTX_INPROC_SERVER, COINIT_APARTMENTTHREADED, CoCreateInstance, CoInitializeEx,
        CoUninitialize,
    };
    use windows::Win32::System::TaskScheduler::{IExecAction, ITaskService, TaskScheduler};
    use windows::Win32::System::Variant::VARIANT;
    use windows::core::{BSTR, Interface};

    // SAFETY: COM is initialized and balanced on this thread.
    unsafe { CoInitializeEx(None, COINIT_APARTMENTTHREADED) }
        .ok()
        .map_err(win)?;
    let query = || -> windows::core::Result<Option<(BSTR, BSTR)>> {
        // SAFETY: COM is active. All interfaces stay in this closure and the
        // output variables remain valid across the calls that fill them.
        unsafe {
            let service: ITaskService =
                CoCreateInstance(&TaskScheduler, None, CLSCTX_INPROC_SERVER)?;
            let empty = VARIANT::default();
            service.Connect(&empty, &empty, &empty, &empty)?;
            let root = service.GetFolder(&BSTR::from("\\"))?;
            let task = match root.GetTask(&BSTR::from(TASK)) {
                Err(e) if e.code() == ERROR_FILE_NOT_FOUND.to_hresult() => return Ok(None),
                result => result?,
            };
            let actions = task.Definition()?.Actions()?;
            let mut count = 0;
            actions.Count(&mut count)?;
            if count != 1 {
                return Err(E_INVALIDARG.into());
            }
            let action: IExecAction = actions.get_Item(1)?.cast()?;
            let (mut exe, mut args) = (BSTR::new(), BSTR::new());
            action.Path(&mut exe)?;
            action.Arguments(&mut args)?;
            Ok(Some((exe, args)))
        }
    };
    let result = query();
    // SAFETY: the initialization above succeeded, including S_FALSE.
    unsafe { CoUninitialize() };
    let Some((exe, args)) = result.map_err(|_| "無法核對開機工作的內容")? else {
        return Ok(false);
    };
    let exe = String::try_from(&exe).map_err(|_| "無法核對程式位置")?;
    let args = String::try_from(&args).map_err(|_| "無法核對開機工作參數")?;
    if !test_task(dir, &exe, &args) {
        return Err("同名工作不屬於這次測試，保留現場".into());
    }
    Ok(true)
}

/// An ended task may still have its image or a log open. Only retry
/// operations inside an identified, held folder.
fn remove_item(mut remove: impl FnMut() -> std::io::Result<()>) -> Result<(), String> {
    let mut last = Ok(());
    wait(10, || match remove() {
        Ok(()) => {
            last = Ok(());
            true
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            last = Ok(());
            true
        }
        Err(e) => {
            let busy = matches!(e.raw_os_error(), Some(5 | 32 | 33 | 145));
            last = Err(kind(e));
            !busy
        }
    });
    last
}

/// Remove the youngest segment first, so a retry can still verify every
/// remaining link. A missing base file is normal during a resumed cleanup.
fn cleanup_paths(base: PathBuf) -> Result<Vec<PathBuf>, String> {
    if !base.try_exists().map_err(kind)? {
        let parent = base.parent().ok_or("無法核對紀錄位置")?;
        let name = base
            .file_name()
            .and_then(|s| s.to_str())
            .ok_or("無法核對紀錄名稱")?;
        let prefix = format!("{name}.resume-");
        if names(parent)?
            .iter()
            .any(|n| n.to_ascii_lowercase().starts_with(&prefix))
        {
            return Err("缺少續測前的紀錄，保留現場".into());
        }
        return Ok(Vec::new());
    }
    let log = read_segments(&base, false)?;
    Ok(log.paths.into_iter().rev().collect())
}

const UNEXPECTED: &str = "測試或紀錄資料夾有未辨識的項目，保留兩端資料，請先核對。";

fn plain_file(path: &Path) -> Result<(), String> {
    let info = std::fs::symlink_metadata(path).map_err(kind)?;
    let reparse = windows::Win32::Storage::FileSystem::FILE_ATTRIBUTE_REPARSE_POINT.0;
    if !info.is_file() || info.file_attributes() & reparse != 0 {
        return Err(UNEXPECTED.into());
    }
    Ok(())
}

fn expected_file(path: &Path, allowed: &[PathBuf]) -> Result<(), String> {
    if !allowed.iter().any(|p| p == path) {
        return Err(UNEXPECTED.into());
    }
    plain_file(path)
}

fn hex_name(s: &str, len: usize) -> bool {
    s.len() == len && s.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

// A power loss may leave any of the store's in-flight files in this
// synthetic vault. Other files, including recovery files, are not ours.
fn vault_file(name: &str) -> bool {
    if matches!(name, "state" | "vault.kdbx") {
        return true;
    }
    if let Some(id) = name
        .strip_prefix("vault.tmp-")
        .or_else(|| name.strip_prefix("state.tmp-"))
    {
        return hex_name(id, 16);
    }
    name.strip_prefix("vault.pending-")
        .or_else(|| name.strip_prefix("vault.previous-"))
        .and_then(|tail| tail.strip_suffix(".kdbx"))
        .and_then(|tail| tail.split_once('-'))
        .is_some_and(|(rev, id)| {
            hex_name(id, 16) && rev.parse::<u64>().is_ok_and(|n| n.to_string() == rev)
        })
}

fn backup_file(name: &str) -> bool {
    let Some(partial) = name.strip_suffix(".partial") else {
        return parse_backup(name).is_some();
    };
    partial
        .rsplit_once('.')
        .is_some_and(|(base, id)| hex_name(id, 16) && parse_backup(base).is_some())
}

/// Build the entire deletion list before retiring the first file. Keep
/// every directory open until its children are gone, then remove only
/// empty directories. An unexpected arrival is never recursively removed.
#[derive(Default)]
struct VaultFiles {
    files: Vec<PathBuf>,
    dirs: Vec<(PathBuf, std::fs::File)>,
}

impl VaultFiles {
    fn inspect(&mut self, dir: &Path, depth: u8) -> Result<(), String> {
        self.dirs.push((dir.to_owned(), hold_dir(dir)?));
        for name in names(dir)? {
            let path = dir.join(&name);
            match depth {
                0 if name == "backups" => self.inspect(&path, 1)?,
                1 if hex_name(&name, 8) => self.inspect(&path, 2)?,
                _ if (depth == 0 && vault_file(&name)) || (depth == 2 && backup_file(&name)) => {
                    plain_file(&path)?;
                    self.files.push(path);
                }
                _ => return Err(UNEXPECTED.into()),
            }
        }
        Ok(())
    }

    fn remove(self) -> Result<(), String> {
        for path in self.files {
            remove_item(|| std::fs::remove_file(&path))?;
        }
        for (path, held) in self.dirs.into_iter().rev() {
            drop(held);
            remove_item(|| std::fs::remove_dir(&path))?;
        }
        Ok(())
    }
}

/// Called only after checking that the task is gone. Keep proof of both
/// directory identities until the last operation, even on a second run.
fn clean_files(places: &Places, local: std::fs::File, marker: &str) -> Result<(), String> {
    let id = directory_id(&local)?;
    if id != places.id {
        return Err(MANUAL.into());
    }
    let resuming = matches!(marker, REMOVING | FINISHING);
    let dir = &places.dir;
    let removing = dir.join(REMOVING);
    let external = places.acks != *dir;
    let offline = "本機開機工作已移除或不存在。無法確認紀錄位置，請接回原磁碟後再執行 power remove";
    let ack_dir = if external {
        if places.acks.starts_with(dir) {
            return Err("紀錄位置與測試資料夾重疊，保留現場".into());
        }
        if resuming && !places.acks.try_exists().map_err(kind)? {
            // The previous run may already have removed the dedicated folder.
            // A disconnected volume must never be mistaken for that case.
            let parent = hold_dir(places.acks.parent().ok_or(offline)?).map_err(|_| offline)?;
            if directory_id(&parent)?.0 != places.ack_id.0 {
                return Err(offline.into());
            }
            None
        } else {
            Some(places.check_acks().map_err(|_| offline)?)
        }
    } else {
        None
    };
    let entries = names(dir)?;
    let staged = matches!(marker, CREATING | FINISHING);
    if !entries.iter().any(|name| name == marker) || staged && entries.len() != 1 {
        return Err(MANUAL.into());
    }
    let mut files: Vec<_> = entries
        .iter()
        .filter(|name| {
            matches!(
                name.as_str(),
                "machine-check.exe" | INSTALLED | INSTALLING | "target" | "stopped"
            )
        })
        .map(|name| dir.join(name))
        .collect();
    files.extend(cleanup_paths(places.results())?);
    let mut acknowledgements = if !external || ack_dir.is_some() {
        cleanup_paths(places.acks())?
    } else {
        Vec::new()
    };
    if !external {
        files.append(&mut acknowledgements);
    } else if ack_dir.is_some() {
        for name in names(&places.acks)? {
            if staged {
                return Err(MANUAL.into());
            }
            expected_file(&places.acks.join(name), &acknowledgements)?;
        }
    }
    let mut vault = VaultFiles::default();
    for name in entries {
        if name == "vault" {
            vault.inspect(&places.vault(), 0)?;
        } else if name != marker {
            expected_file(&dir.join(name), &files)?;
        }
    }
    if marker != REMOVING {
        WinDisk::new(dir.clone())
            .rename(&dir.join(marker), &removing)
            .map_err(|_| "無法保留清理標記")?;
    }
    for file in files {
        remove_item(|| std::fs::remove_file(&file))?;
    }
    vault.remove()?;
    if let Some(ack_dir) = ack_dir {
        for file in acknowledgements {
            remove_item(|| std::fs::remove_file(&file))?;
        }
        drop(ack_dir);
        std::fs::remove_dir(&places.acks).map_err(kind)?;
    }
    if names(dir)? != [REMOVING] {
        return Err("測試資料夾仍有檔案，請核對後再執行 power remove".into());
    }
    let proof = read_plain(&removing, 1 << 20)?;
    remove_item(|| std::fs::remove_file(&removing))?;
    drop(local);
    if let Err(e) = std::fs::remove_dir(dir) {
        let held = hold_dir(dir).map_err(|_| MANUAL)?;
        if directory_id(&held).map_err(|_| MANUAL)? == id {
            publish_marker(dir, REMOVING, &proof).map_err(|_| MANUAL)?;
        } else {
            return Err(MANUAL.into());
        }
        return Err(kind(e));
    }
    Ok(())
}

/// An interrupted legacy append (or a staged write) is only a removable
/// remnant when no task exists. It never authorizes ending a live task.
fn check_installation(dir: &Path, managed: bool, registered: bool) -> Result<(), String> {
    let installed = dir.join(INSTALLED);
    let staging = dir.join(INSTALLING);
    let complete = installed.try_exists().map_err(kind)?;
    let staged = staging.try_exists().map_err(kind)?;
    if !complete && !staged && !registered {
        return Ok(());
    }
    if !managed || complete == staged || registered && !complete {
        return Err(MANUAL.into());
    }
    let expected = format!("{TASK}\n");
    let path = if complete { installed } else { staging };
    let bytes = read_plain(&path, expected.len() as u64).map_err(|_| MANUAL)?;
    if !expected.as_bytes().starts_with(&bytes) || registered && bytes != expected.as_bytes() {
        return Err(MANUAL.into());
    }
    Ok(())
}

fn remove(args: &Args) -> Result<(), String> {
    let dir = Places::dir(args)?;
    let local = hold_dir(&dir).map_err(|_| MANUAL)?;
    let (places, marker) = removal_marker(args)?;
    let managed = places.dir == managed()?;
    let registered = managed && registered_here(&places.dir)?;
    check_installation(&dir, managed, registered)?;
    if registered {
        if marker != MARKER {
            return Err(MANUAL.into());
        }
        let _ = schtasks(&["/End", "/TN", TASK]);
        if !schtasks(&["/Delete", "/TN", TASK, "/F"]) || registered_here(&places.dir)? {
            return Err("無法移除開機工作，保留測試資料".into());
        }
    }
    clean_files(&places, local, marker)
}

fn status(args: &Args) -> Result<i32, String> {
    let local = hold_dir(&Places::dir(args)?)?;
    let places = Places::local(args, MARKER)?;
    let mut report = Report::new("power");
    let location = if places.dir == places.acks {
        "同目錄"
    } else if directory_id(&local)?.0 == places.ack_id.0 {
        "同磁碟區"
    } else {
        "不同磁碟區"
    };
    report.fact("成功紀錄與測試資料夾的安裝位置", location);
    if let Some(stop) = Stop::persisted(&places)? {
        stop.report(&mut report);
        return report.finish(&args.out()?);
    }
    // A successful boot is logged after its save. Read in reverse order so
    // a boot that just finished cannot outrun the count being checked.
    let results = read_segments(&places.results(), true)?;
    if observed_failure(&results.parts) {
        report.check(Outcome::Fail, "開機檢查曾失敗", Stop::PRIOR.record());
        return report.finish(&args.out()?);
    }
    let skipped = "紀錄磁碟未就緒而略過的開機檢查";
    let _acks = match places.check_acks() {
        Err(e) => {
            let missed = boot_logs(&results.parts, None)?.missed;
            if missed == 0 {
                return Err(e);
            }
            report.fact(skipped, missed);
            report.check(Outcome::Unverified, "原紀錄磁碟未就緒", "接回後再確認");
            return report.finish(&args.out()?);
        }
        Ok(dir) => dir,
    };
    let saved = saved_logs(&read_segments(&places.acks(), true)?.parts)?;
    let history = boot_logs(&results.parts, Some(&saved))?;
    report.fact(skipped, history.missed);
    report.fact("保留原檔後續測的次數", history.recovered);
    let target = places.target()?;
    let cuts = history.cuts;
    report.fact("開機後檢查次數", history.total);
    report.fact("其中 Windows 記為非正常關機且通過", cuts);
    report.fact("非正常關機與否不明", history.unknown);
    report.fact("最後回報存好的次數", saved.last);
    report.check(Outcome::Pass, "沒有任何一次檢查失敗", "0 次失敗");
    if target < RELEASE_CUTS {
        report.fact("試跑進度（不代表正式驗收）", format!("{cuts}／{target}"));
    }
    if history.pending {
        report.check(Outcome::Unverified, "開機檢查基準", "尚待建立或重建");
    }
    let required = target.max(RELEASE_CUTS);
    report.check(
        if history.passed(target) {
            Outcome::Pass
        } else {
            Outcome::Unverified
        },
        "正式驗收斷電次數達到目標",
        format!("{cuts}／{required}"),
    );
    // A failure may have been recorded while the two logs were being read.
    if let Some(stop) = Stop::persisted(&places)? {
        stop.report(&mut report);
    }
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
            init(&create(args)?).map_err(|_| format!("初始化未完成。{RETRY}"))?;
            Ok(0)
        }
        "install" => {
            if Places::dir(args)? != managed()? || !elevated() {
                return Err("開機工作必須由管理員安裝在指定的 Program Files 測試資料夾".into());
            }
            if registered_here(&managed()?)? {
                return Err(format!("開機工作已經存在。{RETRY}"));
            }
            let places = create(args)?;
            install_at(&places, init, copy_program, |run| {
                schtasks(&[
                    "/Create", "/TN", TASK, "/TR", run, "/SC", "ONSTART", "/RU", "SYSTEM",
                ])
            })?;
            println!("已安裝開機工作。重新開機一次即開始；之後反覆斷電，用 power status 看結果。");
            Ok(0)
        }
        "loop" => {
            let _local = hold_dir(&Places::dir(args)?)?;
            let places = Places::local(args, MARKER)?;
            if let Some(stop) = Stop::persisted(&places)? {
                return Ok(stop.exit());
            }
            let _acks = places.startup_acks(60)?;
            match verify_and_save(args, &places) {
                Ok(()) => Ok(0),
                Err(why) => {
                    if append(&places.dir.join("stopped"), &why.record()).is_err() {
                        println!("無法寫入停止記錄，請保留現場核對");
                    }
                    Ok(why.exit())
                }
            }
        }
        "status" => status(args),
        _ => {
            remove(args)?;
            println!("已完成本輪測試清理。");
            Ok(0)
        }
    }
}

#[test]
fn interrupted_setup_requires_proof_before_removal_and_can_be_retried() {
    let root = std::env::current_exe()
        .unwrap()
        .with_file_name(made_up("setup-proof"));
    let dir = root.join("local");
    let args = Args::parse(
        ["power", "init", "--dir", dir.to_str().unwrap()]
            .into_iter()
            .map(str::to_owned),
    )
    .unwrap();
    assert!(create(&args).err().unwrap().contains("上層資料夾"));
    assert!(!root.exists());
    std::fs::create_dir_all(&dir).unwrap();
    assert!(removal_marker(&args).is_err());
    assert_eq!(create(&args).err().as_deref(), Some(MANUAL));
    assert!(dir.is_dir());
    std::fs::write(dir.join(CREATING), "1\n").unwrap();
    assert!(removal_marker(&args).is_err());
    assert_eq!(read_log(&dir.join(CREATING)).unwrap(), "1\n");
    std::fs::remove_file(dir.join(CREATING)).unwrap();
    std::fs::remove_dir(&dir).unwrap();

    // Each stage fails in a different way. No executable, task or vault is
    // used. A later removal must not require an installation to have worked.
    for stage in ["初始化", "複製", "安裝標記", "註冊"] {
        let places = create(&args).unwrap();
        if stage == "安裝標記" {
            std::fs::write(dir.join(INSTALLING), "FastV").unwrap();
        }
        let failed = install_at(
            &places,
            |_| {
                if stage == "初始化" {
                    Err("private".into())
                } else {
                    Ok(())
                }
            },
            |dest| {
                std::fs::write(dest, "partial").unwrap();
                if stage == "複製" {
                    Err("private".into())
                } else {
                    Ok(())
                }
            },
            |_| {
                assert_eq!(stage, "註冊");
                assert_eq!(read_log(&dir.join(INSTALLED)).unwrap(), format!("{TASK}\n"));
                false
            },
        )
        .unwrap_err();
        assert!(failed.contains(stage) && failed.contains("power remove"));
        assert!(!failed.contains("private"));
        assert!(create(&args).is_err());
        let (ours, marker) = removal_marker(&args).unwrap();
        assert_eq!(marker, MARKER);
        assert_eq!(
            check_installation(&dir, true, true).is_ok(),
            stage == "註冊"
        );
        check_installation(&dir, true, false).unwrap();
        clean_files(&ours, hold_dir(&dir).unwrap(), marker).unwrap();
        assert!(!dir.exists());
    }
    let places = create(&args).unwrap();
    let marker = dir.join(INSTALLED);
    std::fs::write(&marker, "FastV").unwrap();
    assert!(check_installation(&dir, true, false).is_ok());
    assert!(check_installation(&dir, true, true).is_err());
    std::fs::write(&marker, "unrelated").unwrap();
    assert!(check_installation(&dir, true, false).is_err());
    assert_eq!(read_log(&marker).unwrap(), "unrelated");
    std::fs::remove_file(marker).unwrap();
    std::fs::rename(dir.join(MARKER), dir.join(CREATING)).unwrap();
    assert_eq!(removal_marker(&args).unwrap().1, CREATING);
    // The staging file can only be the first or last item of the run.
    assert!(clean_files(&places, hold_dir(&dir).unwrap(), CREATING).is_err());
    assert_eq!(places.target().unwrap(), 10);
    assert!(places.results().is_file());
    std::fs::remove_file(dir.join("target")).unwrap();
    std::fs::remove_file(places.results()).unwrap();
    std::fs::copy(dir.join(CREATING), dir.join(MARKER)).unwrap();
    assert!(removal_marker(&args).is_err());
    std::fs::remove_file(dir.join(MARKER)).unwrap();
    clean_files(&places, hold_dir(&dir).unwrap(), CREATING).unwrap();
    let places = create(&args).unwrap();
    std::fs::remove_file(dir.join("target")).unwrap();
    std::fs::remove_file(places.results()).unwrap();
    std::fs::rename(dir.join(MARKER), dir.join(FINISHING)).unwrap();
    let (ours, marker) = removal_marker(&args).unwrap();
    assert_eq!(marker, FINISHING);
    clean_files(&ours, hold_dir(&dir).unwrap(), marker).unwrap();
    std::fs::remove_dir(root).unwrap();
}

#[test]
fn cleanup_recognizes_only_expected_store_files() {
    for name in [
        "vault.tmp-0123456789abcdef",
        "state.tmp-0123456789abcdef",
        "vault.pending-12-0123456789abcdef.kdbx",
        "vault.previous-12-0123456789abcdef.kdbx",
    ] {
        assert!(vault_file(name));
        assert!(!vault_file(&format!("{name}.other")));
    }
    assert!(!vault_file("vault.tmp-unknown"));
    assert!(!vault_file("vault.pending-12x-0123456789abcdef.kdbx"));
    let backup = "vault-20240229-235959-12-0123456789abcdef.kdbx";
    assert!(backup_file(backup));
    assert!(backup_file(&format!("{backup}.0123456789abcdef.partial")));
    assert!(!backup_file(&format!("{backup}.other.partial")));
    assert!(!backup_file(
        "recovery-20240229-235959-0123456789abcdef.kdbx"
    ));
}

#[test]
fn setup_preserves_a_bad_log_location_and_can_retry_after_it_is_corrected() {
    let root = std::env::current_exe()
        .unwrap()
        .with_file_name(made_up("setup-test"));
    std::fs::create_dir(&root).unwrap();
    let local = root.join("local");
    let log = root.join("log");
    let args = Args::parse(
        [
            "power",
            "init",
            "--dir",
            local.to_str().unwrap(),
            "--ack-dir",
            log.to_str().unwrap(),
        ]
        .into_iter()
        .map(str::to_owned),
    )
    .unwrap();
    std::fs::write(&log, b"existing").unwrap();
    assert!(create(&args).is_err());
    assert!(!local.exists());
    assert_eq!(std::fs::read(&log).unwrap(), b"existing");
    std::fs::remove_file(&log).unwrap();
    let places = create(&args).unwrap();
    assert_eq!(places.target().unwrap(), 10);
    assert_eq!(read_log(&places.results()).unwrap(), "");
    assert!(places.startup_acks(0).is_ok());
    // Simulate a cut after creating the continuation but before its first
    // write, then another one in the next row. No task or vault is needed.
    let old = "0\n1\n2";
    std::fs::write(places.acks(), old).unwrap();
    let logs = || read_segments(&places.acks(), false).unwrap();
    let initial = logs();
    let first = resume(&initial).unwrap();
    assert!(resume(&initial).is_err());
    let again = logs();
    assert_eq!(resume(&again).unwrap(), first);
    assert_eq!(
        saved_logs(&again.parts).unwrap().catch_up(2, false),
        Some(true)
    );
    std::fs::write(first, "2\n3").unwrap();
    let interrupted = logs();
    let second = resume(&interrupted).unwrap();
    append_log(second, "3").unwrap();
    assert_eq!(logs().parts, [old, "2\n3", "3\n"]);
    assert_eq!(
        cleanup_paths(places.acks()).unwrap(),
        [second, first, &places.acks()]
    );
    let unknown = places.acks.join("saved.log.resume-unknown");
    std::fs::write(&unknown, "not a continuation").unwrap();
    assert!(clean_files(&places, hold_dir(&local).unwrap(), MARKER).is_err());
    assert_eq!(read_log(&places.acks()).unwrap(), old);
    assert_eq!(read_log(first).unwrap(), "2\n3");
    assert_eq!(read_log(second).unwrap(), "3\n");
    assert_eq!(read_log(&unknown).unwrap(), "not a continuation");
    std::fs::remove_file(unknown).unwrap();
    clean_files(&places, hold_dir(&local).unwrap(), MARKER).unwrap();
    assert!(!local.exists());
    assert!(log.is_dir());
    let scratch = root.join("scratch");
    drop(NewFolder::create(scratch.clone()).unwrap());
    assert!(!scratch.exists());
    let pending = NewFolder::create(scratch.clone()).unwrap();
    std::fs::write(scratch.join("keep"), b"leave").unwrap();
    drop(pending);
    assert_eq!(std::fs::read(scratch.join("keep")).unwrap(), b"leave");
    std::fs::remove_dir_all(root).unwrap();
}

#[test]
fn the_local_marker_survives_a_missing_or_replaced_ack_directory() {
    // Use fresh sibling directories only. No task is created or queried.
    let root = std::env::current_exe()
        .unwrap()
        .with_file_name(made_up("power-test"));
    std::fs::create_dir(&root).unwrap();
    let dir = root.join("local");
    let other = root.join("other");
    let out = root.join("out");
    let args = Args::parse(
        [
            "power",
            "init",
            "--dir",
            dir.to_str().unwrap(),
            "--ack-dir",
            other.to_str().unwrap(),
            "--out",
            out.to_str().unwrap(),
        ]
        .into_iter()
        .map(str::to_owned),
    )
    .unwrap();
    let places = create(&args).unwrap();
    let check = || Places::local(&args, MARKER)?.check_acks();
    assert!(check().is_ok());
    let moved = other.join("away");
    std::fs::rename(&places.acks, &moved).unwrap();
    assert!(check().is_err());
    assert_eq!(Places::local(&args, MARKER).unwrap().dir, dir);
    assert!(status(&args).is_err());
    assert!(places.startup_acks(0).is_err());
    assert_eq!(read_log(&places.results()).unwrap(), "SKIP ack-dir\n");
    assert!(!dir.join("stopped").exists());
    assert_eq!(status(&args).unwrap(), UNVERIFIED);
    for (reason, code) in [
        (Stop::ACK, UNVERIFIED),
        (Stop::COUNT, 1),
        (Stop::BACKUP_EXTRA, 1),
    ] {
        let stopped = dir.join("stopped");
        append(&stopped, &reason.record()).unwrap();
        assert_eq!(status(&args).unwrap(), code);
        assert!(std::fs::read_dir(&out).unwrap().any(|item| {
            read_log(&item.unwrap().path())
                .unwrap()
                .contains(&reason.record())
        }));
        std::fs::remove_file(stopped).unwrap();
    }
    std::fs::create_dir(&places.acks).unwrap();
    assert!(Places::local(&args, MARKER).unwrap().check_acks().is_err());
    let partial = "SKIP ack-dir\nSKIP ack";
    std::fs::write(places.results(), partial).unwrap();
    assert!(places.startup_acks(0).is_err());
    assert_eq!(read_log(&places.results()).unwrap(), partial);
    std::fs::remove_dir(&places.acks).unwrap();
    std::fs::rename(moved, &places.acks).unwrap();
    assert!(check().is_ok());
    assert!(places.startup_acks(0).is_ok());
    append(&places.acks(), "0").unwrap();
    assert_eq!(verify_and_save(&args, &places), Err(Stop::RESULTS));
    assert_eq!(read_log(&places.results()).unwrap(), partial);
    assert_eq!(read_log(&places.acks()).unwrap(), "0\n");
    assert!(!places.vault().exists());
    let clean = || {
        let (ours, marker) = removal_marker(&args)?;
        clean_files(&ours, hold_dir(&dir)?, marker)
    };
    // Neither side may lose any evidence before the complete inventory
    // has been checked, including after an interrupted removal.
    let vault = places.vault();
    let period = vault.join("backups").join("01234567");
    std::fs::create_dir_all(&period).unwrap();
    let backup = period.join("vault-20240229-235959-12-0123456789abcdef.kdbx");
    std::fs::write(&backup, "backup").unwrap();
    std::fs::write(vault.join("vault.kdbx"), "vault").unwrap();
    std::fs::write(dir.join("stopped"), "FAIL open\n").unwrap();
    let all_present = || {
        assert_eq!(read_log(&places.acks()).unwrap(), "0\n");
        assert_eq!(read_log(&places.results()).unwrap(), partial);
        assert_eq!(read_log(&dir.join("target")).unwrap(), "10\n");
        assert_eq!(read_log(&dir.join("stopped")).unwrap(), "FAIL open\n");
        assert_eq!(read_log(&vault.join("vault.kdbx")).unwrap(), "vault");
        assert_eq!(read_log(&backup).unwrap(), "backup");
    };
    let other_file = places.acks.join("keep");
    std::fs::write(&other_file, b"keep").unwrap();
    assert!(clean().is_err());
    all_present();
    assert!(check().is_ok());
    std::fs::rename(dir.join(MARKER), dir.join(REMOVING)).unwrap();
    assert!(clean().is_err());
    all_present();
    assert_eq!(std::fs::read(&other_file).unwrap(), b"keep");
    std::fs::remove_file(other_file).unwrap();
    std::fs::write(period.join("unexpected"), "keep").unwrap();
    assert!(clean().is_err());
    all_present();
    std::fs::remove_file(period.join("unexpected")).unwrap();
    std::fs::remove_file(places.acks()).unwrap();
    std::fs::remove_dir(&places.acks).unwrap();
    // Simulate interruption after the last external operation.
    clean().unwrap();
    assert!(!dir.exists());
    assert!(other.is_dir());
    std::fs::remove_dir_all(root).unwrap();
}

#[test]
fn cleanup_retries_a_sharing_error_but_not_an_unrelated_error() {
    let mut tries = 0;
    remove_item(|| {
        tries += 1;
        if tries == 1 {
            Err(std::io::Error::from_raw_os_error(32))
        } else {
            Ok(())
        }
    })
    .unwrap();
    assert_eq!(tries, 2);
    assert!(remove_item(|| Err(std::io::ErrorKind::InvalidInput.into())).is_err());
}

#[test]
fn incomplete_evidence_stops_before_opening_and_never_reports_a_vault_failure() {
    let root = std::env::current_exe()
        .unwrap()
        .with_file_name(made_up("log-test"));
    std::fs::create_dir(&root).unwrap();
    let dir = root.join("local");
    let out = root.join("out");
    let args = Args::parse(
        [
            "power",
            "loop",
            "--seconds",
            "1",
            "--dir",
            dir.to_str().unwrap(),
            "--out",
            out.to_str().unwrap(),
        ]
        .into_iter()
        .map(str::to_owned),
    )
    .unwrap();
    let places = create(&args).unwrap();
    let stopped = dir.join("stopped");
    for (ack, results, reason) in [
        ("0\n1\n2", "", Stop::ACK),
        ("0\n1\n\0\n", "", Stop::ACK),
        ("0\n", "SKIP ack-dir", Stop::RESULTS),
        (
            "0\n1\n",
            "boot=1 cut=no PASS count=1 backups=1",
            Stop::RESULTS,
        ),
    ] {
        std::fs::write(places.acks(), ack).unwrap();
        std::fs::write(places.results(), results).unwrap();
        assert_eq!(verify_and_save(&args, &places), Err(reason));
        assert!(!places.vault().exists());
        assert_eq!(read_log(&places.acks()).unwrap(), ack);
        assert_eq!(read_log(&places.results()).unwrap(), results);
        std::fs::write(&stopped, format!("{}\n", reason.record())).unwrap();
        assert_eq!(Stop::load(&stopped), reason);
        assert_eq!(status(&args).unwrap(), UNVERIFIED);
    }
    for reason in Stop::FAILURES.iter().copied().chain([
        Stop::Mismatch {
            actual: u64::MAX,
            reported: u64::MAX - 1,
            sabotage: true,
        },
        Stop::Mismatch {
            actual: 8,
            reported: 10,
            sabotage: false,
        },
    ]) {
        std::fs::write(&stopped, format!("{}\n", reason.record())).unwrap();
        assert_eq!(Stop::load(&stopped), reason);
        assert_eq!(status(&args).unwrap(), 1);
    }
    std::fs::write(&stopped, "FAIL unexpected\n").unwrap();
    assert_eq!(Stop::load(&stopped), Stop::MARK);
    assert_eq!(status(&args).unwrap(), UNVERIFIED);
    std::fs::write(&stopped, "FAIL backup unexpected-content\n").unwrap();
    assert_eq!(Stop::load(&stopped), Stop::MARK);
    let vault = places.vault();
    std::fs::create_dir(&vault).unwrap();
    assert_eq!(tidy(&vault), Err(Stop::BACKUP_MISSING));
    std::fs::write(vault.join("private-name"), "private-content").unwrap();
    let why = tidy(&vault).unwrap_err();
    assert_eq!(why, Stop::BACKUP_EXTRA);
    assert_eq!(why.record(), "FAIL backup extra");
    std::fs::remove_file(vault.join("private-name")).unwrap();
    std::fs::remove_dir(vault).unwrap();
    let old = "boot=100 cut=no PASS count=1 backups=1\nSKIP ack";
    std::fs::write(places.results(), old).unwrap();
    let log = read_segments(&places.results(), false).unwrap();
    let continuation = resume(&log).unwrap();
    append_log(continuation, "boot=300 cut=yes FAIL").unwrap();
    assert_eq!(Stop::persisted(&places).unwrap(), Some(Stop::PRIOR));
    assert_eq!(status(&args).unwrap(), 1);
    assert_eq!(verify_and_save(&args, &places), Err(Stop::PRIOR));
    assert_eq!(read_log(&places.results()).unwrap(), old);
    assert!(!places.vault().exists());
    let unrelated = dir.join("keep");
    std::fs::write(&unrelated, b"not ours").unwrap();
    assert!(clean_files(&places, hold_dir(&dir).unwrap(), MARKER).is_err());
    assert_eq!(std::fs::read(&unrelated).unwrap(), b"not ours");
    assert_eq!(read_log(&places.results()).unwrap(), old);
    assert_eq!(read_log(continuation).unwrap(), "boot=300 cut=yes FAIL\n");
    assert!(Places::local(&args, MARKER).unwrap().check_acks().is_ok());
    std::fs::remove_file(unrelated).unwrap();
    clean_files(&places, hold_dir(&dir).unwrap(), MARKER).unwrap();
    assert!(!dir.exists());
    std::fs::remove_dir_all(root).unwrap();
}
