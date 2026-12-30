//! The vault locks when Windows locks, when the remote desktop is closed and
//! when nobody is there (design 6.1). Locked is what can be seen from outside:
//! the search box that was on show is gone.

use windows::Win32::System::RemoteDesktop::*;
use windows::Win32::System::Shutdown::LockWorkStation;
use windows::core::PWSTR;

use crate::driver::*;
use crate::observations;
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
    let (name, observed, detail) = match observations::lock_start(app.edit().is_some(), session()) {
        Err(why) => ("鎖定測試前的狀態", None, why.into()),
        Ok(()) => observe(app, how, args.sabotage, &mut report),
    };
    let log = observations::log(read_log(&trial.root));
    let mut exited = false;
    let (verdict, detail) = observations::lock_result(
        || {
            let state = app.exit_status();
            exited |= state == Some(true);
            state
        },
        || answers(app.hwnd),
        observed,
        detail,
    );
    let closed = if exited { Ok(()) } else { trial.app.close() };
    report.check(
        verdict.map_or(Outcome::Unverified, Outcome::of),
        name,
        detail,
    );
    report.check(
        log.0.map_or(Outcome::Unverified, Outcome::of),
        "日誌沒有錯誤",
        log.1,
    );
    if let Err(why) = closed {
        report.check(Outcome::Unverified, "結束程式", why);
    }
    report.finish(&args.out()?)
}

fn observe(
    app: &Vaulted,
    how: &str,
    sabotage: bool,
    report: &mut Report,
) -> (&'static str, Option<bool>, String) {
    let since = ticks();
    let after = |from: u64| (ticks() - from) as f32 / 1000.0;
    match how {
        "screen" => {
            println!("三秒後鎖定 Windows。之後請重新登入，回來看結果。");
            pause(3000);
            let from = ticks();
            let name = "鎖定 Windows 後保險箱鎖定";
            if !sabotage {
                if app.exit_status() != Some(false) {
                    return (name, None, "鎖定前無法確認 FastVault 正在執行".into());
                }
                // SAFETY: no arguments.
                if let Err(e) = unsafe { LockWorkStation() } {
                    return (name, None, win(e));
                }
            }
            let mut event = false;
            let locked = wait(15, || {
                app.exited()
                    || crate::checks::screen_locked(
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
            let verdict = (event || sabotage).then_some(locked && !sabotage);
            (name, verdict, format!("{took:.1} 秒"))
        }
        "disconnect" => {
            println!(
                "請在 10 分鐘內中斷遠端連線（關掉遠端桌面視窗，不要登出），半分鐘後再連回來。"
            );
            println!("期間請不要動 FastVault。");
            let (mut left, mut locked) = (None, None);
            wait(600, || {
                if app.exited() {
                    return true;
                }
                if left.is_none() && session().is_some_and(|s| !s.0) {
                    left = Some(ticks());
                }
                if locked.is_none() && (app.edit().is_none() || sabotage && left.is_some()) {
                    locked = Some(ticks());
                }
                left.is_some_and(|at| locked.is_some() || ticks() - at > 20_000)
            });
            if sabotage {
                locked = None;
            }
            let name = "遠端連線中斷後保險箱鎖定";
            match (left, locked) {
                (None, _) => (
                    name,
                    None,
                    format!("沒有偵測到中斷；保險箱已鎖定={}", locked.is_some()),
                ),
                (Some(left), locked) => {
                    let delay = crate::checks::lock_delay(Some(left), locked);
                    let took = delay.map(|ms| ms as f32 / 1000.0);
                    (
                        name,
                        (locked.is_none() || delay.is_some())
                            .then_some(delay.is_some_and(|ms| ms <= 10_000)),
                        match took {
                            Some(s) => format!("中斷後 {s:.1} 秒"),
                            None if locked.is_some() => "中斷前已鎖定".into(),
                            None => "中斷後未觀察到鎖定".into(),
                        },
                    )
                }
            }
        }
        _ => {
            println!("閒置測試：測試結束前請不要碰鍵盤與滑鼠，最長約 90 秒。");
            let (verdict, locked, elapsed) = observations::idle(sabotage, || {
                let locked = wait(90, || app.exited() || app.edit().is_none());
                (ticks() - since, vault_win::idle::without_input(), locked)
            });
            let took = elapsed as f32 / 1000.0;
            let source = if sabotage {
                "反向測試模擬："
            } else {
                ""
            };
            let name = "閒置 1 分鐘後保險箱鎖定";
            if let Err(why) = observations::active_session(session()) {
                return (name, None, why.into());
            }
            if locked {
                if app.exit_status() != Some(false) || !answers(app.hwnd) {
                    return (name, None, "無法核對鎖定後的搜尋鍵".into());
                }
                let check = "鎖定後搜尋鍵沒有作用";
                match app.try_search() {
                    Ok(found) => report.check(Outcome::of(!found), check, ""),
                    Err(why) => report.check(Outcome::Unverified, check, why),
                }
            }
            (
                name,
                verdict,
                format!("{source}鎖定={locked}，{took:.1} 秒"),
            )
        }
    }
}
