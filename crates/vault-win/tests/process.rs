//! Changes the whole process, so it is alone in its file.
#![cfg(windows)]
use windows_sys::Win32::Foundation::CloseHandle;
use windows_sys::Win32::System::Threading::{
    OpenProcess, PROCESS_DUP_HANDLE, PROCESS_QUERY_LIMITED_INFORMATION, PROCESS_VM_READ,
    PROCESS_VM_WRITE,
};

fn opens(rights: u32) -> bool {
    // SAFETY: the handle is closed right away.
    unsafe {
        let handle = OpenProcess(rights, 0, std::process::id());
        !handle.is_null() && CloseHandle(handle) != 0
    }
}

#[test]
fn others_cannot_read_our_memory() {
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
