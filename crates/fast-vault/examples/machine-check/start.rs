//! Starting again and again, after the computer was switched on and while it
//! is busy: the vault opens and nothing tells of protection that is missing.

use std::path::Path;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Instant;

use windows::Win32::UI::Input::KeyboardAndMouse::VK_ESCAPE;

use crate::driver::*;
use crate::report::{Outcome, Report};

const TIMES: usize = 10;

fn prepare(exe: &Path) -> Result<(), String> {
    let trial = new_vault(exe)?;
    trial.add(&Entry::made_up())?;
    trial.app.key(VK_ESCAPE)?;
    let master = trial.master.clone();
    trial.app.close()?;
    keep_folder(&master)
}

/// Work on every processor, on memory and on the disk, until dropped.
struct Busy(Arc<AtomicBool>, Vec<std::thread::JoinHandle<()>>);

impl Busy {
    fn new(folder: &Path) -> Self {
        let stop = Arc::new(AtomicBool::new(false));
        let cores = std::thread::available_parallelism().map_or(2, usize::from);
        let mut threads: Vec<_> = (0..cores)
            .map(|_| {
                let stop = stop.clone();
                std::thread::spawn(move || {
                    let mut memory = vec![0u8; 64 << 20];
                    let mut n = 0u8;
                    while !stop.load(Ordering::Relaxed) {
                        n = n.wrapping_add(1);
                        memory.iter_mut().step_by(64).for_each(|b| *b = n);
                    }
                })
            })
            .collect();
        let (stopped, file) = (stop.clone(), folder.join(made_up("busy")));
        threads.push(std::thread::spawn(move || {
            let block = vec![7u8; 64 << 20];
            while !stopped.load(Ordering::Relaxed) {
                let written = std::fs::write(&file, &block);
                let synced = std::fs::File::options()
                    .write(true)
                    .open(&file)
                    .and_then(|f| f.sync_all());
                if written.and(synced).is_err() {
                    std::thread::sleep(std::time::Duration::from_secs(1));
                }
            }
            let _ = std::fs::remove_file(&file);
        }));
        Self(stop, threads)
    }
}

impl Drop for Busy {
    fn drop(&mut self) {
        self.0.store(true, Ordering::Relaxed);
        self.1.drain(..).for_each(|t| {
            let _ = t.join();
        });
    }
}

fn starts(
    args: &Args,
    report: &mut Report,
    exe: &Path,
    root: &Path,
    master: &str,
    when: &str,
) -> Result<(), String> {
    let (mut shown, mut open, mut wrong) = (Vec::new(), Vec::new(), Vec::new());
    let mut unknown = 0;
    for turn in 1..=TIMES {
        let started = Instant::now();
        let app = launch(exe)?;
        shown.push(app.ready.as_secs_f32());
        app.unlock(master)?;
        open.push(started.elapsed().as_secs_f32());
        match affinity(app.hwnd) {
            Some(EXCLUDED_FROM_CAPTURE) => {}
            Some(other) => wrong.push(format!("第 {turn} 次：畫面擷取保護={other:#x}")),
            None => unknown += 1,
        }
        app.close()?;
        if args.sabotage && turn == 1 {
            let log = root.join("Logs").join("errors.log");
            std::fs::create_dir_all(root.join("Logs")).map_err(|e| e.kind().to_string())?;
            let mut text = std::fs::read_to_string(&log).unwrap_or_default();
            text.push_str("0 kind=error stage=Protect cause=Sabotage\n");
            std::fs::write(&log, text).map_err(|e| e.kind().to_string())?;
        }
    }
    let spread = |times: &[f32]| {
        let mut sorted = times.to_vec();
        sorted.sort_by(f32::total_cmp);
        let all: Vec<String> = times.iter().map(|t| format!("{t:.2}")).collect();
        format!(
            "中位數 {:.2}，最久 {:.2}；各次 {}",
            sorted[sorted.len() / 2],
            sorted[sorted.len() - 1],
            all.join(" ")
        )
    };
    report.fact(&format!("{when}　視窗可回應（秒）"), spread(&shown));
    report.fact(
        &format!("{when}　解鎖完成（秒，含等閘門與輸入）"),
        spread(&open),
    );
    // A start that fails to open the vault has ended this check above.
    report.check(Outcome::Pass, &format!("{when}啟動 {TIMES} 次都能打開"), "");
    let outcome = match () {
        () if !wrong.is_empty() => Outcome::Fail,
        () if unknown > 0 => Outcome::Unverified,
        () => Outcome::Pass,
    };
    report.check(
        outcome,
        &format!("{when}畫面擷取保護有設定"),
        match unknown {
            0 => wrong.join("；"),
            n => format!("{n} 次問不到"),
        },
    );
    Ok(())
}

pub fn run(args: &Args, what: &str) -> Result<i32, String> {
    match what {
        "prepare" => {
            prepare(&args.exe()?)?;
            println!("已建立測試用保險箱。重新開機後執行 start run，最後執行 start clean。");
            Ok(0)
        }
        "clean" => {
            let (root, _, _) = kept_folder()?;
            drop_folder(root.clone())?;
            clean_up();
            if root.try_exists().map_err(|e| e.kind().to_string())? {
                return Err("未清除測試資料".into());
            }
            println!("已刪除測試用保險箱。");
            Ok(0)
        }
        "run" | "all" => {
            let exe = args.exe()?;
            if what == "all" {
                prepare(&exe)?;
            }
            let (root, master, prepared) = kept_folder()?;
            if what == "all" {
                drop_folder(root.clone())?;
            }
            let mut report = Report::new("start");
            report.fact("FastVault.exe SHA-256", program(&exe));
            let up = ticks();
            report.fact("開始時距開機（秒）", up / 1000);
            let cold = crate::checks::cold_start(what, prepared, time_ms()?, up);
            if !cold {
                report.check(
                    Outcome::Unverified,
                    "冷開機後啟動",
                    "未確認準備後重新開機且在 15 分鐘內執行",
                );
            }
            let when = if cold { "冷開機後" } else { "平常" };
            if let Err(why) = starts(args, &mut report, &exe, &root, &master, when) {
                report.check(Outcome::Fail, &format!("{when}啟動失敗"), why);
                return report.finish(&args.out()?);
            }
            {
                let out = args.out()?;
                std::fs::create_dir_all(&out).map_err(|e| e.kind().to_string())?;
                let _busy = Busy::new(&out);
                pause(5000);
                if let Err(why) = starts(args, &mut report, &exe, &root, &master, "忙碌時") {
                    report.check(Outcome::Fail, "忙碌時啟動失敗", why);
                    return report.finish(&args.out()?);
                }
            }
            let (running, errors) = log_of(&root);
            report.check(
                if running {
                    Outcome::Pass
                } else {
                    Outcome::Unverified
                },
                "日誌有啟用",
                "",
            );
            report.check(
                Outcome::of(errors.is_empty()),
                "日誌沒有錯誤",
                errors.join("；"),
            );
            report.finish(&args.out()?)
        }
        _ => Err("start 後面要接 all、prepare、run 或 clean".into()),
    }
}
