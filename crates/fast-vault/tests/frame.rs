//! The real window with its threads and a real disk, driven with messages.
//! The pictures it takes of itself go to `target/pictures`.
#![cfg(windows)]

use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use fast_vault::app::{App, Page, Screen, Slot};
use fast_vault::win::frame::{create, dispatch, end, look};
use windows::Win32::Foundation::{HWND, LPARAM, RECT, WPARAM};
use windows::Win32::Graphics::Gdi::*;
use windows::Win32::Storage::Xps::{PRINT_WINDOW_FLAGS, PrintWindow};
use windows::Win32::UI::Input::KeyboardAndMouse::*;
use windows::Win32::UI::WindowsAndMessaging::*;

const ONE: &str = "tulip7 Kanban glacier ox";

struct Window {
    hwnd: HWND,
    pictures: PathBuf,
}

/// Moves the mouse by nothing, as posted messages are no input to Windows: a
/// computer nobody has touched for five minutes locks the vault at once.
fn touch() {
    let input = INPUT {
        r#type: INPUT_MOUSE,
        Anonymous: INPUT_0 {
            mi: MOUSEINPUT {
                dwFlags: MOUSEEVENTF_MOVE,
                ..Default::default()
            },
        },
    };
    // SAFETY: a structure of the stated size.
    let sent = unsafe { SendInput(&[input], size_of::<INPUT>() as i32) };
    assert_eq!(sent, 1);
    std::thread::sleep(Duration::from_millis(50));
    assert!(vault_win::idle::without_input().is_some_and(|idle| idle < 10_000));
}

/// Handles messages until something is so.
fn until(what: &str, so: impl Fn(&App) -> bool) {
    let start = Instant::now();
    while look(&so) != Some(true) {
        if start.elapsed() > Duration::from_secs(60) {
            let state = look(|a| {
                let screen = match a.screen {
                    Screen::Looking => "looking",
                    Screen::Stuck(_) => "stuck",
                    Screen::New => "new",
                    Screen::Gate { .. } => "gate",
                    Screen::Main => "main",
                };
                let typed = [Slot::New, Slot::Again].map(|s| a.typed(s).chars().count());
                format!(
                    "{screen}, busy {:?}, problem {:?}, typed {typed:?}, at {:?} or {:?}, title {:?}",
                    a.busy,
                    a.problem,
                    a.secret_slot(),
                    a.editing(),
                    a.typed(Slot::Title),
                )
            });
            panic!("{what}: {state:?}");
        }
        pump();
        std::thread::sleep(Duration::from_millis(5));
    }
    pump();
}

fn pump() {
    let mut message = MSG::default();
    // SAFETY: `message` outlives the calls.
    while unsafe { PeekMessageW(&mut message, None, 0, 0, PM_REMOVE) }.as_bool() {
        dispatch(&message);
    }
}

fn focused() -> HWND {
    // SAFETY: no pointers.
    unsafe { GetFocus() }
}

fn post(message: u32, w: usize) {
    // To wherever the keyboard is, as Windows does.
    // SAFETY: no pointers are passed.
    unsafe { PostMessageW(Some(focused()), message, WPARAM(w), LPARAM(0)) }.unwrap();
    pump();
}

fn key(key: VIRTUAL_KEY, ctrl: bool) {
    let mut keys = [0u8; 256];
    keys[usize::from(VK_CONTROL.0)] = if ctrl { 0x80 } else { 0 };
    let message = MSG {
        hwnd: focused(),
        message: WM_KEYDOWN,
        wParam: WPARAM(usize::from(key.0)),
        ..Default::default()
    };
    // SAFETY: the arrays outlive the calls.
    unsafe { SetKeyboardState(&keys) }.unwrap();
    dispatch(&message);
    // SAFETY: as above.
    unsafe { SetKeyboardState(&[0; 256]) }.unwrap();
    pump();
    // Without the bit that says so, it would count as pressed once more.
    let up = LPARAM(0xc000_0001);
    // SAFETY: no pointers are passed.
    unsafe { PostMessageW(Some(focused()), WM_KEYUP, message.wParam, up) }.unwrap();
    pump();
}

fn write(text: &str) {
    for unit in text.encode_utf16() {
        post(WM_CHAR, usize::from(unit));
    }
}

impl Window {
    fn text(&self) -> String {
        let mut units = [0u16; 300];
        // SAFETY: the buffer outlives the call.
        let n = unsafe { GetWindowTextW(focused(), &mut units) };
        String::from_utf16(&units[..n as usize]).unwrap()
    }

    /// As it is on the screen, edit controls included.
    fn picture(&self, name: &str) {
        // SAFETY: handles of this function, given back at its end; the
        // buffer is as large as the header says.
        unsafe {
            let _ = SetWindowDisplayAffinity(self.hwnd, WDA_NONE);
            let _ = RedrawWindow(Some(self.hwnd), None, None, RDW_UPDATENOW | RDW_ALLCHILDREN);
            pump();
            std::thread::sleep(Duration::from_millis(100));
            let mut r = RECT::default();
            GetWindowRect(self.hwnd, &mut r).unwrap();
            let (w, h) = (r.right - r.left, r.bottom - r.top);
            let screen = GetDC(None);
            let dc = CreateCompatibleDC(Some(screen));
            let bitmap = CreateCompatibleBitmap(screen, w, h);
            let before = SelectObject(dc, bitmap.into());
            // PW_RENDERFULLCONTENT
            let _ = PrintWindow(self.hwnd, dc, PRINT_WINDOW_FLAGS(2));
            let mut info = BITMAPINFO {
                bmiHeader: BITMAPINFOHEADER {
                    biSize: size_of::<BITMAPINFOHEADER>() as u32,
                    biWidth: w,
                    biHeight: h,
                    biPlanes: 1,
                    biBitCount: 32,
                    ..Default::default()
                },
                ..Default::default()
            };
            let mut pixels = vec![0u8; (w * h * 4) as usize];
            let at = Some(pixels.as_mut_ptr().cast());
            GetDIBits(dc, bitmap, 0, h as u32, at, &mut info, DIB_RGB_COLORS);
            SelectObject(dc, before);
            let _ = DeleteObject(bitmap.into());
            let _ = DeleteDC(dc);
            ReleaseDC(None, screen);
            save(&self.pictures.join(format!("{name}.bmp")), w, h, &pixels);
        }
    }
}

fn save(path: &Path, w: i32, h: i32, pixels: &[u8]) {
    let mut file = b"BM".to_vec();
    file.extend((54 + pixels.len() as u32).to_le_bytes());
    file.extend([0, 0, 0, 0, 54, 0, 0, 0, 40, 0, 0, 0]);
    file.extend(w.to_le_bytes());
    file.extend(h.to_le_bytes());
    file.extend([1, 0, 32, 0]);
    file.extend([0; 24]);
    file.extend(pixels);
    std::fs::write(path, file).unwrap();
}

/// One after the other, as there is one window to a process here.
#[test]
fn a_vault_from_its_making_to_the_next_start() {
    let base = PathBuf::from(env!("CARGO_TARGET_TMPDIR"));
    let root = base.join("frame");
    let _ = std::fs::remove_dir_all(&root);
    let pictures = base.with_file_name("pictures");
    std::fs::create_dir_all(&pictures).unwrap();
    let hwnd = create(root.clone()).unwrap();
    let w = Window { hwnd, pictures };
    // SAFETY: a window of this thread.
    unsafe {
        let _ = ShowWindow(hwnd, SW_SHOW);
        let _ = SetFocus(Some(hwnd));
    }
    touch();
    until("the first look", |a| matches!(a.screen, Screen::New));

    // Secrets go to the window itself.
    assert_eq!(focused(), hwnd);
    write("wrong");
    key(VK_BACK, false);
    post(WM_CHAR, 0x7f);
    write(ONE);
    assert_eq!(
        look(|a| a.typed(Slot::New).to_owned()).as_deref(),
        Some(ONE)
    );
    w.picture("1-new");
    for _ in 0..3 {
        key(VK_TAB, false);
    }
    write(ONE);
    key(VK_RETURN, false);
    until("the code", |a| matches!(a.page, Page::Code(Some(_))));
    w.picture("2-code");
    let end_of_code = look(|a| match &a.page {
        Page::Code(Some(code)) => code.code[code.code.len() - 9..].to_owned(),
        _ => String::new(),
    });
    write(&end_of_code.unwrap());
    key(VK_RETURN, false);
    until("the code to count", |a| {
        a.code_ok == Some(true) && a.busy.is_none()
    });

    // Other text goes through the edit control, and back again.
    key(VK_N, true);
    assert_ne!(focused(), hwnd);
    write("檔案伺服器");
    until("the name", |a| a.typed(Slot::Title) == "檔案伺服器");
    key(VK_TAB, false);
    write("svc_backup");
    key(VK_TAB, false);
    assert_eq!(focused(), hwnd);
    write("Pw-1-abc");
    w.picture("3-edit");
    key(VK_S, true);
    until("the entry", |a| {
        matches!(a.page, Page::Entry) && a.busy.is_none()
    });
    assert_eq!(look(|a| a.lines.0.len()), Some(1));
    w.picture("4-entry");

    // Searching, with the keys of the list still at hand.
    key(VK_F, true);
    write("伺服");
    until("the search", |a| a.typed(Slot::Search) == "伺服");
    assert_eq!(w.text(), "伺服");
    key(VK_ESCAPE, false);
    assert_eq!(w.text(), "");

    key(VK_DOWN, false);
    look(|a| assert!(a.selected().is_some()));
    key(VK_E, true);
    w.picture("5-edit");
    write("改");
    until("the change", |a| a.typed(Slot::Title) == "改");

    // What is copied out of the control has its time as well.
    assert_eq!(look(App::clip_until), Some(None));
    key(VK_A, true);
    // SAFETY: a window of this thread, and no pointers.
    unsafe { SendMessageW(focused(), WM_COPY, None, None) };
    until("the time of the copy", |a| a.clip_until().is_some());

    // Locked by Windows in the middle of an edit: nothing stays in sight.
    // SAFETY: no pointers are passed.
    unsafe {
        let locked = Some(WPARAM(WTS_SESSION_LOCK as usize));
        SendMessageW(hwnd, WM_WTSSESSION_CHANGE, locked, None);
    }
    assert_eq!(look(|a| a.session.is_none()), Some(true));
    until("the way back in", |a| {
        matches!(a.screen, Screen::Gate { .. })
    });
    assert_eq!(focused(), hwnd);
    w.picture("6-locked");
    write(ONE);
    key(VK_RETURN, false);
    until("the draft", |a| matches!(a.page, Page::Drafts));
    w.picture("7-draft");

    // Closing waits for what is under way.
    // SAFETY: no pointers are passed.
    unsafe { PostMessageW(Some(hwnd), WM_CLOSE, WPARAM(0), LPARAM(0)) }.unwrap();
    let start = Instant::now();
    // SAFETY: a handle that is no window any more is what is waited for.
    while unsafe { IsWindow(Some(hwnd)) }.as_bool() {
        assert!(start.elapsed() < Duration::from_secs(30));
        let mut message = MSG::default();
        // SAFETY: `message` outlives the calls.
        if unsafe { PeekMessageW(&mut message, None, 0, 0, PM_REMOVE) }.as_bool() {
            dispatch(&message);
        }
    }
    end();
    assert!(root.join("drafts").read_dir().unwrap().next().is_some());
}
