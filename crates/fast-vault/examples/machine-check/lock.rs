//! The vault locks when Windows locks, when the remote desktop is closed and
//! when nobody is there (design 6.1). Locked is what can be seen from outside:
//! the search box that was on show is gone.

use windows::Win32::System::RemoteDesktop::*;
use windows::Win32::System::Shutdown::LockWorkStation;
use windows::core::PWSTR;

use crate::driver::*;
use crate::report::{Outcome, Report};

/// What Windows says of this session: connected or not, locked or not.
fn session() -> Option<(bool, bool)> {
    let (mut text, mut size) = (PWSTR::null(), 0);
    // SAFETY: Windows allocates the structure, which is freed after reading.
    unsafe {
        WTSQuerySessionInformationW(
            Some(WTS_CURRENT_SERVER_HANDLE),
            WTS_CURRENT_SESSION,
            WTSSessionInfoEx,
            &mut text,
            &mut size,
        )
        .ok()?;
        if text.is_null() {
            return None;
        }
        let info = text.0.cast::<WTSINFOEXW>();
        let level = (size as usize >= size_of::<WTSINFOEXW>() && (*info).Level == 1)
            .then(|| (*info).Data.WTSInfoExLevel1);
        WTSFreeMemory(text.0.cast());
        // WTS_SESSIONSTATE_LOCK is 0.
        level
            .filter(|l| {
                matches!(l.SessionFlags, 0 | 1)
                    && (l.SessionState == WTSActive || l.SessionState == WTSDisconnected)
            })
            .map(|l| (l.SessionState != WTSDisconnected, l.SessionFlags == 0))
    }
}

pub fn run(args: &Args, how: &str) -> Result<i32, String> {
    if !matches!(how, "screen" | "disconnect" | "idle") {
        return Err("lock 後面要接 screen、disconnect 或 idle".into());
    }
    let exe = args.exe()?;
    let mut report = Report::new(&format!("lock {how}"));
    report.fact("FastVault.exe SHA-256", program(&exe));
    // So that nothing but what is tried can lock it in the meantime.
    let idle = if how == "idle" { 1 } else { 30 };
    let trial = new_vault(&exe)?.restart(&exe, &format!("idle={idle}\nunused=60\n"))?;
    let app = &trial.app;
    if app.edit().is_none() || session() != Some((true, false)) {
        return Err("解鎖後沒有看到搜尋框".into());
    }
    let since = ticks();
    let after = |from: u64| (ticks() - from) as f32 / 1000.0;
    match how {
        "screen" => {
            println!("三秒後鎖定 Windows。之後請重新登入，回來看結果。");
            pause(3000);
            let from = ticks();
            if !args.sabotage {
                // SAFETY: no arguments.
                unsafe { LockWorkStation() }.map_err(win)?;
            }
            let mut event = false;
            let locked = wait(15, || {
                crate::checks::screen_locked(
                    &mut event,
                    || session() == Some((true, true)),
                    || app.edit().is_none(),
                )
            });
            let took = after(from);
            report.fact(
                "Windows 回報已鎖定",
                format!("{:?}", session().map(|s| s.1)),
            );
            report.check(
                if !event && !args.sabotage || !answers(app.hwnd) {
                    Outcome::Unverified
                } else {
                    Outcome::of(locked && !args.sabotage)
                },
                "鎖定 Windows 後保險箱鎖定",
                format!("{took:.1} 秒"),
            );
        }
        "disconnect" => {
            println!(
                "請在 10 分鐘內中斷遠端連線（關掉遠端桌面視窗，不要登出），半分鐘後再連回來。"
            );
            println!("期間請不要動 FastVault。");
            let (mut left, mut locked) = (None, None);
            wait(600, || {
                if left.is_none() && session().is_some_and(|s| !s.0) {
                    left = Some(ticks());
                }
                if locked.is_none() && (app.edit().is_none() || args.sabotage && left.is_some()) {
                    locked = Some(ticks());
                }
                left.is_some_and(|at| locked.is_some() || ticks() - at > 20_000)
            });
            if args.sabotage {
                locked = None;
            }
            match (left, locked) {
                (None, _) => report.check(
                    Outcome::Unverified,
                    "遠端連線中斷後保險箱鎖定",
                    format!("沒有偵測到中斷；保險箱已鎖定={}", locked.is_some()),
                ),
                (Some(left), locked) => {
                    let delay = crate::checks::lock_delay(Some(left), locked);
                    let took = delay.map(|ms| ms as f32 / 1000.0);
                    report.check(
                        if locked.is_some() && delay.is_none() || !answers(app.hwnd) {
                            Outcome::Unverified
                        } else {
                            Outcome::of(delay.is_some_and(|ms| ms <= 10_000))
                        },
                        "遠端連線中斷後保險箱鎖定",
                        match took {
                            Some(s) => format!("中斷後 {s:.1} 秒"),
                            None if locked.is_some() => "中斷前已鎖定".into(),
                            None => "中斷後未觀察到鎖定".into(),
                        },
                    );
                }
            }
        }
        _ => {
            println!("閒置測試：約 75 秒內請不要碰鍵盤與滑鼠。");
            let locked = !args.sabotage && wait(90, || app.edit().is_none());
            let took = after(since);
            let quiet = vault_win::idle::without_input().is_some_and(|i| i >= 55_000);
            let outcome = match () {
                // Somebody touched something, so the wait tells nothing.
                () if !args.sabotage
                    && (!quiet || !answers(app.hwnd) || session() != Some((true, false))) =>
                {
                    Outcome::Unverified
                }
                // Sooner than a minute, something else locked it.
                () => Outcome::of(locked && (55.0..=75.0).contains(&took)),
            };
            report.check(
                outcome,
                "閒置 1 分鐘後保險箱鎖定",
                format!("鎖定={locked}，{took:.1} 秒"),
            );
            if locked {
                report.check(Outcome::of(!app.try_search()?), "鎖定後搜尋鍵沒有作用", "");
            }
        }
    }
    let (running, errors) = log_of(&trial.root);
    report.check(
        if running {
            Outcome::of(errors.is_empty())
        } else {
            Outcome::Unverified
        },
        "日誌沒有錯誤",
        errors.join("；"),
    );
    trial.app.close()?;
    report.finish(&args.out()?)
}
