//! Searches all committed memory of FastVault for the made-up secrets, while
//! the vault is open and after it has locked (design 12).

use std::collections::BTreeMap;
use std::sync::atomic::Ordering;

use sha2::{Digest, Sha256};
use windows::Win32::Foundation::{CloseHandle, HANDLE};
use windows::Win32::System::Diagnostics::Debug::ReadProcessMemory;
use windows::Win32::System::Memory::*;
use windows::Win32::System::ProcessStatus::K32GetMappedFileNameW;
use windows::Win32::System::Threading::*;
use windows::Win32::UI::Input::KeyboardAndMouse::{VK_SPACE, VK_TAB};

use crate::driver::*;
use crate::report::{Outcome, Report};

/// A secret, under the name it is printed with, in one encoding.
struct Needle {
    code: &'static str,
    encoding: &'static str,
    bytes: Vec<u8>,
}

fn needles(of: &[(&'static str, &str)], raw: &[(&'static str, Vec<u8>)]) -> Vec<Needle> {
    let mut all = Vec::new();
    for (code, text) in of {
        all.push(Needle {
            code,
            encoding: "UTF-8",
            bytes: text.as_bytes().to_vec(),
        });
        all.push(Needle {
            code,
            encoding: "UTF-16LE",
            bytes: text.encode_utf16().flat_map(u16::to_le_bytes).collect(),
        });
    }
    for (code, bytes) in raw {
        all.push(Needle {
            code,
            encoding: "位元組",
            bytes: bytes.clone(),
        });
    }
    all
}

#[derive(Default)]
struct Scan {
    /// By needle and kind of memory.
    hits: BTreeMap<(usize, String), u32>,
    read: usize,
    unread: usize,
}

impl Scan {
    fn count(&self, needles: &[Needle], wanted: impl Fn(&Needle) -> bool) -> u32 {
        let hits = self.hits.iter().filter(|((n, _), _)| wanted(&needles[*n]));
        hits.map(|(_, count)| count).sum()
    }
}

fn kind_of(process: HANDLE, region: &MEMORY_BASIC_INFORMATION) -> String {
    let kind = match region.Type {
        MEM_IMAGE => "image",
        MEM_MAPPED => "mapped",
        _ => return "private".into(),
    };
    let mut units = [0u16; 512];
    // SAFETY: the buffer outlives the call.
    let n = unsafe { K32GetMappedFileNameW(process, region.BaseAddress, &mut units) };
    let path = String::from_utf16_lossy(&units[..n as usize]);
    // The name of the file only: the folders may tell who the user is.
    match path.rsplit('\\').next() {
        Some(name) if !name.is_empty() => format!("{kind}:{name}"),
        _ => kind.into(),
    }
}

fn scan(pid: u32, needles: &[Needle]) -> Result<Scan, String> {
    let mut first: Vec<Vec<usize>> = vec![Vec::new(); 256];
    for (n, needle) in needles.iter().enumerate() {
        first[usize::from(needle.bytes[0])].push(n);
    }
    let longest = needles.iter().map(|n| n.bytes.len()).max().unwrap_or(1);
    // SAFETY: the handle is closed below.
    let process = unsafe { OpenProcess(PROCESS_VM_READ | PROCESS_QUERY_INFORMATION, false, pid) }
        .map_err(|e| format!("讀不了 FastVault 的記憶體，{}", win(e)))?;
    let mut scan = Scan::default();
    let mut at = 0usize;
    // The end of what was read last, for a secret that lies across two reads.
    let (mut buffer, mut end) = (Vec::new(), 0usize);
    loop {
        let mut region = MEMORY_BASIC_INFORMATION::default();
        let size = size_of::<MEMORY_BASIC_INFORMATION>();
        // SAFETY: a structure of the stated size.
        let got = unsafe { VirtualQueryEx(process, Some(at as *const _), &mut region, size) };
        if got == 0 {
            break;
        }
        let base = region.BaseAddress as usize;
        at = base.saturating_add(region.RegionSize);
        let closed = region.Protect.0 & (PAGE_NOACCESS.0 | PAGE_GUARD.0) != 0;
        if region.State != MEM_COMMIT || closed {
            continue;
        }
        let kind = kind_of(process, &region);
        let mut from = base;
        while from < at {
            let want = (at - from).min(8 << 20);
            if from != end {
                buffer.clear();
            }
            let kept = buffer.len();
            buffer.resize(kept + want, 0);
            let mut read = 0;
            // SAFETY: the buffer has room for `want` bytes after `kept`.
            let done = unsafe {
                let to = buffer[kept..].as_mut_ptr().cast();
                ReadProcessMemory(process, from as *const _, to, want, Some(&mut read))
            };
            if done.is_err() {
                scan.unread += want - read;
            }
            buffer.truncate(kept + read);
            scan.read += read;
            for (i, byte) in buffer.iter().enumerate() {
                for &n in &first[usize::from(*byte)] {
                    let bytes = &needles[n].bytes;
                    // Not one that the last read has counted already.
                    if i + bytes.len() > kept && buffer[i..].starts_with(bytes) {
                        *scan.hits.entry((n, kind.clone())).or_default() += 1;
                    }
                }
            }
            from += want;
            end = from;
            let tail = buffer.len().min(longest - 1);
            buffer.drain(..buffer.len() - tail);
        }
    }
    // SAFETY: opened above.
    let _ = unsafe { CloseHandle(process) };
    Ok(scan)
}

fn table(report: &mut Report, phase: &str, needles: &[Needle], scan: &Scan) {
    report.fact(
        &format!("{phase}：讀取量"),
        format!("{} KB，讀不到 {} KB", scan.read >> 10, scan.unread >> 10),
    );
    for (n, needle) in needles.iter().enumerate() {
        let places: Vec<String> = scan
            .hits
            .iter()
            .filter(|((m, _), _)| *m == n)
            .map(|((_, kind), count)| format!("{kind}×{count}"))
            .collect();
        let found = match places.is_empty() {
            true => "0".into(),
            false => places.join("，"),
        };
        report.fact(
            &format!("{phase}　{}　{}", needle.code, needle.encoding),
            found,
        );
    }
}

fn must_be_absent(
    report: &mut Report,
    phase: &str,
    needles: &[Needle],
    scan: &Scan,
    codes: &[&str],
) {
    for code in codes {
        let count = scan.count(needles, |n| n.code == *code);
        report.check(
            Outcome::of(count == 0),
            &format!("{phase}找不到{code}"),
            format!("{count} 處"),
        );
    }
}

pub fn run(args: &Args) -> Result<i32, String> {
    let exe = args.exe()?;
    if !elevated() {
        return Err("要以系統管理員執行，才讀得到 FastVault 的記憶體".into());
    }
    debug_privilege()?;
    let mut report = Report::new("memory");
    report.fact("FastVault.exe SHA-256", program(&exe));
    let trial = new_vault(&exe)?;
    let (raised, elevation) = trial.app.rights()?;
    report.fact(
        "FastVault 的權限",
        format!("提高權限={raised}，類型={elevation}"),
    );
    report.check(
        // Type 2 is what UAC raises, for which there is no log.
        if raised || AS_IS.load(Ordering::Relaxed) {
            Outcome::Unverified
        } else {
            Outcome::Pass
        },
        "以一般權限啟動",
        "",
    );
    let entries = [Entry::made_up(), Entry::made_up(), Entry::made_up()];
    for entry in &entries {
        trial.add(entry)?;
    }
    let stored = trial.stored()?;
    let all = entries
        .iter()
        .all(|e| stored.contains(&(e.title.clone(), e.password.clone())));
    report.check(Outcome::of(all), "三筆項目用鍵盤存進保險箱", "");

    // Once through the gate, as on any later day.
    trial.app.ctrl('L')?;
    pause(2000);
    trial.app.unlock(&trial.master)?;
    // The first: shown and copied. The others are never on the screen.
    let shown = &entries[0];
    trial.app.select(&shown.title)?;
    trial.app.key(VK_TAB)?;
    trial.app.key(VK_TAB)?;
    for _ in 0..5 {
        trial.app.key(VK_TAB)?;
    }
    // 顯示, then the button after it, which copies.
    trial.app.key(VK_SPACE)?;
    pause(1000);
    trial.app.key(VK_TAB)?;
    trial.app.key(VK_SPACE)?;
    let copied = clipboard_text().as_deref() == Some(&shown.password);
    report.check(
        if copied {
            Outcome::Pass
        } else {
            Outcome::Unverified
        },
        "顯示並複製第一筆密碼",
        "以剪貼簿內容確認按到的是密碼旁的按鈕",
    );

    let once = |t: &str| Sha256::digest(t.as_bytes()).to_vec();
    let bare = trial.code.replace('-', "");
    let needles = needles(
        &[
            ("主密碼", &trial.master),
            ("密碼A（顯示並複製過）", &entries[0].password),
            ("密碼B", &entries[1].password),
            ("密碼C", &entries[2].password),
            ("復原碼", &trial.code),
            ("復原碼（無連字號）", &bare),
            ("標題A", &entries[0].title),
            ("標題B", &entries[1].title),
            ("帳號A", &entries[0].user),
            ("帳號B", &entries[1].user),
        ],
        &[
            ("SHA256(主密碼)", once(&trial.master)),
            (
                "SHA256(SHA256(主密碼))",
                Sha256::digest(once(&trial.master)).to_vec(),
            ),
        ],
    );
    let open = scan(trial.app.pid, &needles)?;
    table(&mut report, "解鎖中", &needles, &open);
    let found = |code: &str, encoding: &str| {
        open.count(&needles, |n| n.code == code && n.encoding == encoding) > 0
    };
    let works = found("標題A", "UTF-8")
        && found("標題A", "UTF-16LE")
        && (found("密碼A（顯示並複製過）", "UTF-8") || found("密碼A（顯示並複製過）", "UTF-16LE"));
    report.check(
        if works {
            Outcome::Pass
        } else {
            Outcome::Unverified
        },
        "搜尋確實找得到畫面上的字",
        "標題兩種編碼，以及顯示過的密碼",
    );
    let mut hidden = vec!["密碼B", "密碼C"];
    if args.sabotage {
        // Certainly there: it is on the screen.
        hidden.push("標題A");
    }
    must_be_absent(&mut report, "解鎖中", &needles, &open, &hidden);

    trial.app.ctrl('L')?;
    pause(5000);
    if trial.app.try_search()? {
        report.check(Outcome::Fail, "Ctrl+L 之後已鎖定", "搜尋框仍然出現");
    } else {
        report.check(Outcome::Pass, "Ctrl+L 之後已鎖定", "");
    }
    let locked = scan(trial.app.pid, &needles)?;
    table(&mut report, "鎖定後", &needles, &locked);
    must_be_absent(
        &mut report,
        "鎖定後",
        &needles,
        &locked,
        &[
            "主密碼",
            "密碼B",
            "密碼C",
            "SHA256(主密碼)",
            "SHA256(SHA256(主密碼))",
        ],
    );
    report.fact(
        "判讀",
        "其餘字串（顯示過的密碼、復原碼、標題、帳號）的殘留依設計 12 節由人查明",
    );
    let (running, errors) = log_of(&trial.root);
    report.check(
        if running {
            Outcome::Pass
        } else {
            Outcome::Unverified
        },
        "一般權限下日誌有啟用",
        "",
    );
    report.check(
        Outcome::of(errors.is_empty()),
        "日誌沒有錯誤",
        errors.join("；"),
    );
    trial.app.close()?;
    report.finish(&args.out()?)
}
