//! Inspect only copies owned by the current window or its own EDIT child.
//! No clipboard history, settings, or data from a different owner.

use vault_win::clipboard::{clear, copy};
use windows::Win32::Foundation::{ERROR_SUCCESS, GetLastError, HGLOBAL, SetLastError};
use windows::Win32::System::DataExchange::*;
use windows::Win32::System::Memory::{GlobalLock, GlobalSize, GlobalUnlock};
use windows::Win32::System::Ole::CF_UNICODETEXT;

use super::*;

struct Clipboard;

impl Drop for Clipboard {
    fn drop(&mut self) {
        // SAFETY: the guard is created only after opening on this thread.
        unsafe { CloseClipboard() }.unwrap();
    }
}

impl Clipboard {
    fn open(hwnd: HWND) -> Self {
        let start = Instant::now();
        // SAFETY: this is one of the test's own live windows.
        while unsafe { OpenClipboard(Some(hwnd)) }.is_err() {
            assert!(
                start.elapsed() < Duration::from_secs(1),
                "clipboard unavailable"
            );
            std::thread::sleep(Duration::from_millis(20));
        }
        Self
    }

    fn empty(&self) -> bool {
        // SAFETY: the clipboard is open on this thread. Distinguish a
        // successful count of zero from an error with the same return value.
        unsafe {
            SetLastError(ERROR_SUCCESS);
            let formats = CountClipboardFormats();
            if formats == 0 {
                assert!(GetLastError() == ERROR_SUCCESS);
            }
            formats == 0
        }
    }

    fn matches(&self, format: u32, expected: &[u8]) -> bool {
        // SAFETY: only called after verifying the owner under this same
        // open clipboard. These formats hold global memory. Bound the read
        // by the actual allocation, release before closing, never print it.
        unsafe {
            let block = HGLOBAL(GetClipboardData(format).unwrap().0);
            assert!(GlobalSize(block) >= expected.len());
            let ptr = GlobalLock(block).cast::<u8>();
            assert!(!ptr.is_null());
            let same = std::slice::from_raw_parts(ptr, expected.len()) == expected;
            let _ = GlobalUnlock(block);
            same
        }
    }

    fn check(&self, owner: HWND, text: &str) {
        // SAFETY: querying ownership reads no content.
        assert!(unsafe { GetClipboardOwner() }.is_ok_and(|actual| actual == owner));
        let bytes: Vec<_> = text
            .encode_utf16()
            .chain([0])
            .flat_map(u16::to_le_bytes)
            .collect();
        assert!(self.matches(CF_UNICODETEXT.0.into(), &bytes));
        for name in [
            w!("ExcludeClipboardContentFromMonitorProcessing"),
            w!("CanIncludeInClipboardHistory"),
            w!("CanUploadToCloudClipboard"),
        ] {
            // SAFETY: the static names are terminated by zero.
            let format = unsafe { RegisterClipboardFormatW(name) };
            assert!(format != 0 && self.matches(format, &[0; 4]));
        }
    }
}

fn copy_title(hwnd: HWND, edit: HWND) {
    assert!(Clipboard::open(hwnd).empty());
    key(VK_A, true);
    // SAFETY: a verified edit control of this test; no pointers.
    unsafe { SendMessageW(edit, WM_COPY, None, None) };
    Clipboard::open(hwnd).check(edit, TITLE);
}

fn lock_and_clear(hwnd: HWND, edit: HWND) {
    let start = Instant::now();
    key(VK_L, true);
    assert!(look(|a| a.session.is_none()) == Some(true));
    // Give a temporarily busy clipboard the same three seconds as the
    // machine check. Do not wait for the normal expiry timer.
    while !Clipboard::open(hwnd).empty() {
        assert!(start.elapsed() <= Duration::from_secs(3));
        pump();
        std::thread::sleep(Duration::from_millis(20));
    }
    assert!(start.elapsed() <= Duration::from_secs(3));
    locked(hwnd, edit);
}

pub(super) fn lock(root: &Path, source: &Path) -> Observation {
    let hwnd = start(root, source, "idle=30\n");
    let edit = edit_entry(hwnd);
    copy_title(hwnd, edit);
    lock_and_clear(hwnd, edit);
    close(hwnd);
    Ok("native edit, Ctrl+L, cleared session and clipboard".into())
}

pub(super) fn timeout(root: &Path, source: &Path) -> Observation {
    let hwnd = start(root, source, "idle=30\nclip=5\n");
    let edit = edit_entry(hwnd);
    copy_title(hwnd, edit);
    // Give the two deadlines room to differ. Clearing the second copy at
    // the first deadline must fail this check, even on a one-second timer.
    wait(|a| a.clip_until().is_some());
    let first = look(App::clip_until).flatten().unwrap();
    let delay = Instant::now();
    wait(|_| delay.elapsed() >= Duration::from_millis(1500));
    Clipboard::open(hwnd).check(edit, TITLE);
    // Title, account, password, reveal, copy. Use both buttons via Space.
    for _ in 0..3 {
        key(VK_TAB, false);
    }
    key(VK_SPACE, false);
    assert!(look(|a| a.reveal().is_some()) == Some(true));
    key(VK_TAB, false);
    let start = Instant::now();
    key(VK_SPACE, false);
    Clipboard::open(hwnd).check(hwnd, SECRET);
    assert!(
        look(|a| a.settings.clip == 5 && a.clip_until().is_some_and(|until| until > first + 1000))
            == Some(true)
    );
    let mut last_seen = Duration::ZERO;
    loop {
        pump();
        let current = Clipboard::open(hwnd);
        let elapsed = start.elapsed();
        assert!(
            elapsed <= Duration::from_secs(8),
            "timed copy was not cleared"
        );
        if current.empty() {
            break;
        }
        current.check(hwnd, SECRET);
        last_seen = elapsed;
        drop(current);
        std::thread::sleep(Duration::from_millis(50));
    }
    assert!(
        last_seen >= Duration::from_millis(4800),
        "timed copy cleared early"
    );
    assert!(look(|a| a.session.is_some() && a.clip_until().is_none()) == Some(true));
    let elapsed = start.elapsed().as_millis();
    // A second click followed by a lock must clear the copied password
    // immediately and hide what the editor had been showing in the clear.
    key(VK_SPACE, false);
    Clipboard::open(hwnd).check(hwnd, SECRET);
    assert!(look(|a| a.reveal().is_some() && a.clip_until().is_some()) == Some(true));
    lock_and_clear(hwnd, edit);
    close(hwnd);
    Ok(format!("button cleared after {elapsed} ms and on lock"))
}

pub(super) fn replacement(root: &Path, source: &Path) -> Observation {
    let hwnd = start(root, source, "idle=30\n");
    let edit = search(hwnd);
    key(VK_DOWN, false);
    assert!(Clipboard::open(hwnd).empty());
    key(VK_C, true);
    Clipboard::open(hwnd).check(hwnd, SECRET);
    assert!(look(|a| a.clip_until().is_some()) == Some(true));
    // Another copy with a different mark, made independently of the frame.
    // Lock must leave it alone. Only the holder of the new mark cleans up.
    let later = "independent test copy";
    let token = copy(hwnd.0, later).unwrap();
    Clipboard::open(hwnd).check(hwnd, later);
    key(VK_L, true);
    locked(hwnd, edit);
    Clipboard::open(hwnd).check(hwnd, later);
    clear(hwnd.0, &token).unwrap();
    assert!(Clipboard::open(hwnd).empty());
    close(hwnd);
    Ok("newer independent copy retained after lock".into())
}
