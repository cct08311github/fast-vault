//! Changes the whole process, so it is alone in its file.
#![cfg(windows)]
use windows_sys::Win32::Foundation::CloseHandle;
use windows_sys::Win32::Security::{AdjustTokenPrivileges, TOKEN_ADJUST_PRIVILEGES, TOKEN_QUERY};
use windows_sys::Win32::System::Threading::{
    GetCurrentProcess, OpenProcess, OpenProcessToken, PROCESS_DUP_HANDLE,
    PROCESS_QUERY_LIMITED_INFORMATION, PROCESS_VM_READ, PROCESS_VM_WRITE,
};

/// The build machine works as an administrator who may debug everything,
/// which no rights on a process stand against.
fn become_an_ordinary_user() {
    let mut token = std::ptr::null_mut();
    // SAFETY: asks for nothing but to give up every privilege; the handle is
    // closed again.
    unsafe {
        let rights = TOKEN_ADJUST_PRIVILEGES | TOKEN_QUERY;
        assert!(OpenProcessToken(GetCurrentProcess(), rights, &mut token) != 0);
        let (none, unused) = (std::ptr::null(), std::ptr::null_mut());
        assert!(AdjustTokenPrivileges(token, 1, none, 0, unused, unused.cast()) != 0);
        CloseHandle(token);
    }
}

fn opens(rights: u32) -> bool {
    // SAFETY: the handle is closed right away.
    unsafe {
        let handle = OpenProcess(rights, 0, std::process::id());
        !handle.is_null() && CloseHandle(handle) != 0
    }
}

#[test]
fn others_cannot_read_our_memory() {
    become_an_ordinary_user();
    const WRITE_DAC: u32 = 0x40000;
    assert!(opens(PROCESS_VM_READ) && opens(WRITE_DAC));
    vault_win::process::protect().unwrap();
    // Still needed to tell who we are.
    assert!(opens(PROCESS_QUERY_LIMITED_INFORMATION));
    for rights in [
        PROCESS_VM_READ,
        PROCESS_VM_WRITE,
        PROCESS_DUP_HANDLE,
        WRITE_DAC,
    ] {
        assert!(!opens(rights), "{rights:#x}");
    }
}
