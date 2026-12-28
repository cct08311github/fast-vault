#![cfg(windows)]
use std::ptr::{null, null_mut};

use vault_win::clipboard;
use windows_sys::Win32::Foundation::HWND;
use windows_sys::Win32::System::DataExchange::{
    CloseClipboard, EmptyClipboard, IsClipboardFormatAvailable, OpenClipboard,
    RegisterClipboardFormatW, SetClipboardData,
};
use windows_sys::Win32::System::Memory::{GMEM_MOVEABLE, GMEM_ZEROINIT, GlobalAlloc};
use windows_sys::Win32::UI::WindowsAndMessaging::{CreateWindowExW, HWND_MESSAGE};

const TEXT: u32 = 13;

fn window() -> HWND {
    let class: Vec<u16> = "STATIC\0".encode_utf16().collect();
    // SAFETY: a class Windows brings along; the text ends in zero.
    let window = unsafe {
        CreateWindowExW(
            0,
            class.as_ptr(),
            null(),
            0,
            0,
            0,
            0,
            0,
            HWND_MESSAGE,
            null_mut(),
            null_mut(),
            null(),
        )
    };
    assert!(!window.is_null());
    window
}

fn has(format: u32) -> bool {
    // SAFETY: a number.
    unsafe { IsClipboardFormatAvailable(format) != 0 }
}

/// There is one clipboard, so this is one test.
#[test]
fn a_password_is_marked_and_only_ours_is_cleared() {
    let window = window();
    let copied = clipboard::copy(window, "test-Password-1 中").unwrap();
    assert!(has(TEXT));
    for name in [
        "ExcludeClipboardContentFromMonitorProcessing",
        "CanIncludeInClipboardHistory",
        "CanUploadToCloudClipboard",
    ] {
        let name: Vec<u16> = name.encode_utf16().chain([0]).collect();
        // SAFETY: the text ends in zero.
        assert!(has(unsafe { RegisterClipboardFormatW(name.as_ptr()) }));
    }
    clipboard::clear(window, &copied).unwrap();
    assert!(!has(TEXT));

    // Something else was copied since: it stays.
    let copied = clipboard::copy(window, "test-Password-1").unwrap();
    // SAFETY: a window of this thread, and a block that the clipboard takes.
    unsafe {
        assert_ne!(OpenClipboard(window), 0);
        EmptyClipboard();
        let block = GlobalAlloc(GMEM_MOVEABLE | GMEM_ZEROINIT, 4);
        assert!(!SetClipboardData(TEXT, block).is_null());
        CloseClipboard();
    }
    clipboard::clear(window, &copied).unwrap();
    assert!(has(TEXT));
}
