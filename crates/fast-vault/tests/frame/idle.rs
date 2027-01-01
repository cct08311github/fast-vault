//! Measure the normal WM_TIMER path. No injected lock, simulated time,
//! lock-screen operation or remote desktop operation.

use vault_win::idle::now;
use windows::Win32::System::RemoteDesktop::*;
use windows::core::PWSTR;

use super::*;

pub(super) fn session(hwnd: HWND) -> Option<u32> {
    // SAFETY: the handle belongs to this test thread.
    unsafe {
        if GetForegroundWindow() != hwnd
            || IsIconic(hwnd).as_bool()
            || !IsWindowVisible(hwnd).as_bool()
        {
            return None;
        }
    }
    let (id, locked) = active_session()?;
    (!locked).then_some(id)
}

/// This session's ID and Windows lock state. Reject session 0, disconnected
/// sessions and unknown flags. Do not inspect other sessions.
pub(super) fn active_session() -> Option<(u32, bool)> {
    let (mut text, mut bytes) = (PWSTR::null(), 0);
    // SAFETY: query only this session. Check length and level before using
    // the union and release the Windows allocation on every successful call.
    unsafe {
        WTSQuerySessionInformationW(
            Some(WTS_CURRENT_SERVER_HANDLE),
            WTS_CURRENT_SESSION,
            WTSSessionInfoEx,
            &mut text,
            &mut bytes,
        )
        .ok()?;
        if text.is_null() {
            return None;
        }
        let info = text.0.cast::<WTSINFOEXW>();
        let active = if bytes as usize >= size_of::<WTSINFOEXW>() && (*info).Level == 1 {
            let current = &(*info).Data.WTSInfoExLevel1;
            // Session 0 is not an interactive desktop. Unlocked is 1.
            (current.SessionId != 0
                && current.SessionState == WTSActive
                && matches!(current.SessionFlags, 0 | 1))
            .then_some((current.SessionId, current.SessionFlags == 0))
        } else {
            None
        };
        WTSFreeMemory(text.0.cast());
        active
    }
}

fn last_input() -> Result<u32, &'static str> {
    let mut last = LASTINPUTINFO {
        cbSize: size_of::<LASTINPUTINFO>() as u32,
        dwTime: 0,
    };
    // SAFETY: initialized storage of the indicated size.
    unsafe { GetLastInputInfo(&mut last) }
        .as_bool()
        .then_some(last.dwTime)
        .ok_or("Windows did not report the last input")
}

fn observe(hwnd: HWND) -> Observation {
    let previous = last_input()?;
    let active =
        session(hwnd).ok_or("active unlocked desktop and foreground window not confirmed")?;
    if focused() != hwnd {
        return Err("vault window lost focus");
    }
    // The same zero-distance move as the picture test, once, on the
    // designated runner with this window foreground. No input while waiting.
    let before = now();
    let start = Instant::now();
    if !touch() {
        return Err("input baseline unavailable");
    }
    let last = last_input()?;
    if last == previous || (last.wrapping_sub(before as u32) as i32).unsigned_abs() > 100 {
        return Err("fresh Windows input timestamp not confirmed");
    }
    report(
        "idle-one-minute",
        "START",
        "active unlocked foreground, fresh OS input timestamp",
    );
    // Posted messages do not count as system input. Establish the baseline
    // before unlocking so even a runner previously idle for over a minute
    // can open the vault. Include setup in the measured OS idle interval.
    unlock(hwnd);
    let edit = search(hwnd);
    if look(|a| a.session.is_some() && a.settings.idle == 1 && a.settings.unused == 60)
        != Some(true)
    {
        return Err("one-minute idle setup unavailable");
    }
    let mut prior = before;
    loop {
        pump();
        if session(hwnd) != Some(active) {
            return Err("foreground window or active unlocked desktop changed");
        }
        if last_input()? != last {
            return Err("input detected during measurement");
        }
        let (is_locked, pulse) =
            look(|a| (a.session.is_none(), a.now.ms)).ok_or("window unavailable")?;
        let ticks = now();
        let elapsed = start.elapsed().as_millis() as u64;
        let idle = u64::from((ticks as u32).wrapping_sub(last));
        if ticks.saturating_sub(prior) > 5_000 || ticks.saturating_sub(pulse) > 5_000 {
            return Err("message loop or system paused");
        }
        if elapsed.abs_diff(idle) > 100 {
            return Err("monotonic and Windows idle clocks disagreed");
        }
        if is_locked {
            assert!(
                (55_000..=75_000).contains(&elapsed) && (55_000..=75_000).contains(&idle),
                "idle lock outside range, elapsed={elapsed} ms, Windows idle={idle} ms"
            );
            locked(hwnd, edit);
            return Ok(format!("elapsed={elapsed} ms, Windows idle={idle} ms"));
        }
        assert!(
            elapsed < 75_000 && idle < 75_000,
            "vault remained unlocked after 75 seconds"
        );
        prior = ticks;
        std::thread::sleep(Duration::from_millis(100));
    }
}

pub(super) fn measure(root: &Path, source: &Path) -> Observation {
    fixture(
        root,
        &source.join("vault.kdbx"),
        &source.join("state"),
        false,
    );
    fs::write(root.join("settings.txt"), "idle=1\nunused=60\n").unwrap();
    let hwnd = show(root);
    let result = observe(hwnd);
    close(hwnd);
    result
}
