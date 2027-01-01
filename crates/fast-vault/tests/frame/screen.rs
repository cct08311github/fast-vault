//! Last check on the disposable, window-only job of this PR. No desktop
//! input after asking Windows to lock. Never reconnect or unlock a session.

use windows::Win32::System::RemoteDesktop::*;
use windows::Win32::System::Shutdown::LockWorkStation;
use windows::core::PWSTR;

use super::*;

// ONLY_WINDOW is set by check.yml only for the check-window label. The
// PR number fixes the source repository as well as the branch being tested.
const WINDOW_JOB: &[(&str, &str)] = &[
    ("GITHUB_EVENT_NAME", "pull_request"),
    ("GITHUB_REF", "refs/pull/29/merge"),
    ("GITHUB_HEAD_REF", BRANCH),
    ("GITHUB_BASE_REF", "main"),
    ("GITHUB_WORKFLOW", "Check"),
    ("ONLY_WINDOW", "true"),
    ("BUILT_FROM", "branch"),
    ("RELEASE", "false"),
];

fn designated(read: impl Fn(&str) -> Option<String>) -> bool {
    WINDOW_JOB
        .iter()
        .all(|&(key, expected)| read(key).as_deref() == Some(expected))
}

#[test]
fn the_screen_check_requires_every_window_job_condition() {
    let expected = |key: &str| {
        WINDOW_JOB
            .iter()
            .find(|pair| pair.0 == key)
            .map(|pair| pair.1.to_string())
    };
    assert!(designated(expected));
    for &(missing, _) in WINDOW_JOB {
        assert!(!designated(|key| if key == missing {
            None
        } else {
            expected(key)
        }));
        assert!(!designated(|key| if key == missing {
            Some("other".into())
        } else {
            expected(key)
        }));
    }
}

/// Require the active local console and a local protocol on our own session.
fn console(id: u32) -> bool {
    let (mut data, mut bytes) = (PWSTR::null(), 0);
    // SAFETY: no session is changed. Check the returned buffer before
    // reading the protocol number and release it on every successful query.
    unsafe {
        if id == 0
            || id == u32::MAX
            || WTSGetActiveConsoleSessionId() != id
            || GetSystemMetrics(SM_REMOTESESSION) != 0
            || WTSQuerySessionInformationW(
                Some(WTS_CURRENT_SERVER_HANDLE),
                WTS_CURRENT_SESSION,
                WTSClientProtocolType,
                &mut data,
                &mut bytes,
            )
            .is_err()
            || data.is_null()
        {
            return false;
        }
        let local = bytes as usize >= size_of::<u16>() && data.0.read_unaligned() == 0;
        WTSFreeMemory(data.0.cast());
        local
    }
}

fn observe(hwnd: HWND) -> Observation {
    let Some(id) = idle::session(hwnd).filter(|&id| console(id)) else {
        return Err("unlocked local console not confirmed");
    };
    let edit = edit_entry(hwnd);
    if look(|a| a.session.is_some() && a.settings.idle == 30) != Some(true)
        || focused() != edit
        || idle::session(hwnd) != Some(id)
        || !console(id)
    {
        return Err("active local window or unlocked vault not confirmed");
    }
    let start = Instant::now();
    // SAFETY: this runs only on the dedicated GitHub-hosted window job
    // checked in measure. No pointers. This call merely starts the request.
    if unsafe { LockWorkStation() }.is_err() {
        return Err("Windows declined the screen lock request");
    }
    let mut confirmed = false;
    while start.elapsed() < Duration::from_secs(15) {
        // Pump only our program's messages. No synthetic lock notification.
        pump();
        match idle::active_session() {
            Some((current, true)) if current == id => {
                confirmed = true;
                if look(|a| a.session.is_none()) == Some(true) {
                    cleared();
                    hidden(hwnd, edit);
                    assert!(look(|a| a.editing().is_none() && a.session.is_none()) == Some(true));
                    if idle::active_session() != Some((id, true)) {
                        return Err("session changed during verification");
                    }
                    return Ok(format!(
                        "local console locked, vault and native edit cleared in {} ms",
                        start.elapsed().as_millis()
                    ));
                }
            }
            Some((current, _)) if current != id || confirmed => {
                return Err("session changed during verification");
            }
            _ => {}
        }
        std::thread::sleep(Duration::from_millis(25));
    }
    assert!(
        !confirmed,
        "vault did not lock on the verified Windows lock"
    );
    Err("no Windows lock transition confirmed")
}

pub(super) fn measure(root: &Path, source: &Path) -> Observation {
    if !hosted() || !designated(|key| std::env::var(key).ok()) {
        return Err("requires the dedicated window-only job of PR 29");
    }
    let hwnd = start(root, source, "idle=30\n");
    let result = observe(hwnd);
    close(hwnd);
    result
}
