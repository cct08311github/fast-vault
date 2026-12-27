//! The thin layer over Windows.

mod asks;
mod edit;
pub mod frame;
mod lanes;

use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};

use fast_ui::d2d::system_theme;
use fast_ui::theme::{DARK, LIGHT, Theme};
use windows::Win32::Foundation::{ERROR_ALREADY_EXISTS, GetLastError, HWND};
use windows::Win32::System::Com::{
    COINIT_APARTMENTTHREADED, COINIT_DISABLE_OLE1DDE, CoInitializeEx, CoTaskMemFree,
};
use windows::Win32::System::Registry::{HKEY_CURRENT_USER, RRF_RT_REG_DWORD, RegGetValueW};
use windows::Win32::System::SystemInformation::{GlobalMemoryStatusEx, MEMORYSTATUSEX};
use windows::Win32::System::Threading::CreateMutexW;
use windows::Win32::System::Time::{GetTimeZoneInformation, TIME_ZONE_INFORMATION};
use windows::Win32::UI::Shell::{FOLDERID_LocalAppData, KF_FLAG_DEFAULT, SHGetKnownFolderPath};
use windows::Win32::UI::WindowsAndMessaging::{
    FindWindowW, GetMessageW, IsIconic, MB_ICONERROR, MB_OK, MSG, MessageBoxW, SW_RESTORE,
    SW_SHOWDEFAULT, SetForegroundWindow, ShowWindow,
};
use windows::core::{HSTRING, w};

use crate::app::Now;

/// A step of protecting this program failed.
static EXPOSED: AtomicBool = AtomicBool::new(false);

fn expose() {
    EXPOSED.store(true, Ordering::Relaxed);
}

/// Runs until the window is closed.
pub fn run() {
    // Lessens accidental reading only, so a step an old Windows does not
    // know is no reason not to start.
    let protected = vault_win::process::protect();
    // The hooks for crashes are set by now and need no more than this.
    if let Ok(root) = folder() {
        vault_win::process::start_log(&root.join("FastVault"), env!("FASTVAULT_BUILD"));
    }
    if let Err(e) = protected {
        fast_log::error("Protect", &e);
        expose();
    }
    window();
    fast_log::end();
    // Windows ends the thread that limits the time of a note once `main` returns.
    vault_win::process::no_more_notes();
}

fn window() {
    if !vault_core::guard::keep_keys_with(vault_win::memory::keep) {
        fast_log::error("Protect", "Keys");
        return failed("無法保護記憶體中的金鑰。");
    }
    if already_running() {
        return;
    }
    // SAFETY: once, on the thread that asks for files.
    let _ = unsafe { CoInitializeEx(None, COINIT_APARTMENTTHREADED | COINIT_DISABLE_OLE1DDE) };
    let started = folder().and_then(|root| frame::create(root.join("FastVault")));
    match started {
        Ok(hwnd) => {
            // SAFETY: a window of this thread, and `message` outlives the
            // calls.
            unsafe {
                let _ = ShowWindow(hwnd, SW_SHOWDEFAULT);
                let mut message = MSG::default();
                while GetMessageW(&mut message, None, 0, 0).0 > 0 {
                    frame::dispatch(&message);
                }
            }
            frame::end();
        }
        Err(e) => {
            fast_log::error("Window", e.code().0);
            failed(&e.to_string());
        }
    }
}

fn failed(why: &str) {
    let words = HSTRING::from(format!("FastVault 無法啟動。\n{why}"));
    // SAFETY: both texts outlive the call.
    unsafe { MessageBoxW(None, &words, w!("FastVault"), MB_OK | MB_ICONERROR) };
}

/// Shows the window there is, if there is one.
fn already_running() -> bool {
    // SAFETY: static names. The mutex is kept until the program ends.
    unsafe {
        let made = CreateMutexW(None, false, w!("Local\\FastVault.Running"));
        // It cannot be opened if the other one runs as administrator.
        if made.is_ok() && GetLastError() != ERROR_ALREADY_EXISTS {
            return false;
        }
        let Ok(hwnd) = FindWindowW(frame::CLASS, None) else {
            failed("另一個 FastVault 正在啟動或結束，請稍候再試。");
            return true;
        };
        if IsIconic(hwnd).as_bool() {
            let _ = ShowWindow(hwnd, SW_RESTORE);
        }
        let _ = SetForegroundWindow(hwnd);
        // Windows lets nobody move the window of a program with more rights.
        if IsIconic(hwnd).as_bool() {
            failed("FastVault 已經以系統管理員身分執行，請從工作列開啟它的視窗。");
        }
        true
    }
}

fn folder() -> windows::core::Result<PathBuf> {
    // SAFETY: the text is freed after it has been copied.
    unsafe {
        let text = SHGetKnownFolderPath(&FOLDERID_LocalAppData, KF_FLAG_DEFAULT, None)?;
        let path = text.to_hstring().to_os_string();
        CoTaskMemFree(Some(text.0.cast()));
        Ok(path.into())
    }
}

/// The colours the system asks for.
fn theme() -> Theme {
    if let Some(theme) = system_theme() {
        return theme;
    }
    let (mut light, mut size) = (1u32, 4u32);
    // SAFETY: the value is one 32 bit number, written to a local of that size.
    let _ = unsafe {
        RegGetValueW(
            HKEY_CURRENT_USER,
            w!("Software\\Microsoft\\Windows\\CurrentVersion\\Themes\\Personalize"),
            w!("AppsUseLightTheme"),
            RRF_RT_REG_DWORD,
            None,
            Some((&raw mut light).cast()),
            Some(&mut size),
        )
    };
    if light == 0 { DARK } else { LIGHT }
}

/// Bytes of memory of this computer.
fn memory() -> u64 {
    let mut status = MEMORYSTATUSEX {
        dwLength: size_of::<MEMORYSTATUSEX>() as u32,
        ..Default::default()
    };
    // SAFETY: the structure knows its size and outlives the call.
    let known = unsafe { GlobalMemoryStatusEx(&mut status) };
    known.map_or(0, |()| status.ullTotalPhys)
}

fn seconds() -> i64 {
    let since = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH);
    since.map_or(0, |d| d.as_secs() as i64)
}

fn now() -> Now {
    /// `TIME_ZONE_ID_STANDARD` and the other, which the bindings leave out.
    const STANDARD: u32 = 1;
    const DAYLIGHT: u32 = 2;
    let mut zone = TIME_ZONE_INFORMATION::default();
    // SAFETY: `zone` outlives the call.
    let kind = unsafe { GetTimeZoneInformation(&mut zone) };
    let extra = match kind {
        DAYLIGHT => zone.DaylightBias,
        STANDARD => zone.StandardBias,
        _ => 0,
    };
    Now {
        ms: vault_win::idle::now(),
        idle: vault_win::idle::without_input(),
        secs: seconds(),
        zone: -i64::from(zone.Bias + extra) * 60,
        exposed: EXPOSED.load(Ordering::Relaxed) || vault_win::memory::exposed(),
    }
}

/// For `vault_win`, which has bindings of its own.
fn raw(hwnd: HWND) -> *mut core::ffi::c_void {
    hwnd.0
}
