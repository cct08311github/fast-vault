//! The system's edit controls, which bring input methods with them. One for
//! a line and one for notes are moved to whichever box is being typed in.
//! Secrets are never typed in them.

use std::cell::Cell;

use fast_ui::paint::Rect;
use vault_win::clipboard::Copied;
use windows::Win32::Foundation::{HINSTANCE, HWND, LPARAM, LRESULT, WPARAM};
use windows::Win32::UI::Controls::{EM_GETSEL, EM_LIMITTEXT, EM_REPLACESEL, EM_SETSEL};
use windows::Win32::UI::Shell::{DefSubclassProc, SetWindowSubclass};
use windows::Win32::UI::WindowsAndMessaging::*;
use windows::core::{PCWSTR, Result, w};
use zeroize::Zeroizing;

/// In UTF-16 units. A note of this length fits its box in every encoding.
const LINE: usize = 4000;
const NOTE: usize = 64 << 10;
/// Forgets what Ctrl+Z would bring back. The bindings leave it out.
const EM_EMPTYUNDOBUFFER: u32 = 0x00CD;

#[derive(Clone, Copy, PartialEq, Eq)]
pub struct Edit(pub HWND);

thread_local! {
    /// What was last copied from one of the controls. Apart from the state,
    /// which may be busy.
    static COPIED: Cell<Option<Copied>> = const { Cell::new(None) };
    /// Whether the last try worked, until that has been told.
    static DONE: Cell<Option<bool>> = const { Cell::new(None) };
}

/// To be taken off the clipboard in time, or by the next lock.
pub fn take_copied() -> Option<Copied> {
    COPIED.take()
}

/// Whether something was copied, or could not be, since this was last asked.
pub fn take_done() -> Option<bool> {
    DONE.take()
}

/// Copying goes the way of all our copies: marked, so that clipboard
/// histories leave it alone.
extern "system" fn copies(
    hwnd: HWND,
    message: u32,
    wparam: WPARAM,
    lparam: LPARAM,
    _: usize,
    _: usize,
) -> LRESULT {
    if matches!(message, WM_COPY | WM_CUT) {
        let edit = Edit(hwnd);
        let text = edit.selected();
        let copied = match text.is_empty() {
            true => None,
            false => vault_win::clipboard::copy(super::raw(hwnd), &text).ok(),
        };
        let done = copied.is_some();
        if done {
            COPIED.set(copied);
        }
        if !text.is_empty() {
            DONE.set(Some(done));
        }
        if message == WM_CUT && done {
            let nothing = [0u16];
            // SAFETY: an empty text that ends in zero.
            unsafe {
                let at = LPARAM(nothing.as_ptr() as isize);
                SendMessageW(hwnd, EM_REPLACESEL, Some(WPARAM(1)), Some(at));
            }
        }
        return LRESULT(0);
    }
    // SAFETY: the arguments are the ones received.
    unsafe { DefSubclassProc(hwnd, message, wparam, lparam) }
}

impl Edit {
    /// Makes a hidden control.
    pub fn new(parent: HWND, instance: HINSTANCE, lines: bool) -> Result<Self> {
        let kind = match lines {
            true => ES_MULTILINE | ES_AUTOVSCROLL | ES_WANTRETURN,
            false => ES_AUTOHSCROLL,
        };
        let style = WS_CHILD | WINDOW_STYLE(kind as u32);
        // SAFETY: the class name is static and the parent a window of this
        // thread. The procedure has the right signature and needs no data.
        let hwnd = unsafe {
            let hwnd = CreateWindowExW(
                WINDOW_EX_STYLE::default(),
                w!("EDIT"),
                None,
                style,
                0,
                0,
                0,
                0,
                Some(parent),
                None,
                Some(instance),
                None,
            )?;
            SetWindowSubclass(hwnd, Some(copies), 1, 0).ok()?;
            hwnd
        };
        let edit = Self(hwnd);
        edit.send(EM_LIMITTEXT, if lines { NOTE } else { LINE }, 0);
        Ok(edit)
    }

    fn send(&self, message: u32, w: usize, l: isize) -> isize {
        // SAFETY: a window of this thread, and none of the messages takes a
        // pointer.
        unsafe { SendMessageW(self.0, message, Some(WPARAM(w)), Some(LPARAM(l))) }.0
    }

    /// At a place given in DIPs.
    pub fn place(&self, r: Rect, scale: f32) {
        let px = |v: f32| (v * scale).round() as i32;
        let flags = SWP_NOZORDER | SWP_NOACTIVATE | SWP_SHOWWINDOW;
        let (w, h) = (px(r.w).max(1), px(r.h).max(1));
        // SAFETY: a window of this thread.
        let _ = unsafe { SetWindowPos(self.0, None, px(r.x), px(r.y), w, h, flags) };
    }

    pub fn hide(&self) {
        // SAFETY: a window of this thread.
        let _ = unsafe { ShowWindow(self.0, SW_HIDE) };
        self.wipe();
    }

    /// Empties it, writing over the text first: Windows gives the memory of
    /// the control back as it is.
    pub fn wipe(&self) {
        // SAFETY: a window of this thread.
        let length = unsafe { GetWindowTextLengthW(self.0) };
        if length > 0 {
            self.set(&" ".repeat(usize::try_from(length).unwrap_or(0)));
        }
        self.set("");
    }

    pub fn select_all(&self) {
        self.send(EM_SETSEL, 0, -1);
    }

    pub fn caret_last(&self) {
        self.send(EM_SETSEL, i32::MAX as usize, i32::MAX as isize);
    }

    fn units(&self) -> Zeroizing<Vec<u16>> {
        // SAFETY: a window of this thread, and the length goes with the
        // buffer.
        unsafe {
            let length = usize::try_from(GetWindowTextLengthW(self.0)).unwrap_or(0);
            let mut units = Zeroizing::new(vec![0u16; length + 1]);
            let got = usize::try_from(GetWindowTextW(self.0, &mut units)).unwrap_or(0);
            units.truncate(got);
            units
        }
    }

    /// With line ends of one character, as KeePassXC writes them.
    pub fn text(&self) -> Zeroizing<String> {
        decode(&self.units())
    }

    fn selected(&self) -> Zeroizing<String> {
        let (mut from, mut to) = (0u32, 0u32);
        // SAFETY: two locals that outlive the call.
        unsafe {
            let (from, to) = (&raw mut from, &raw mut to);
            let (w, l) = (WPARAM(from as usize), LPARAM(to as isize));
            SendMessageW(self.0, EM_GETSEL, Some(w), Some(l));
        }
        let units = self.units();
        decode(units.get(from as usize..to as usize).unwrap_or_default())
    }

    /// Sets the text, with nothing to undo.
    pub fn set(&self, text: &str) {
        let mut units = Zeroizing::new(Vec::with_capacity(text.len() * 2 + 1));
        for c in text.chars() {
            match c {
                // A zero would end it here.
                '\r' | '\0' => {}
                '\n' => units.extend([13, 10]),
                c => units.extend_from_slice(c.encode_utf16(&mut [0; 2])),
            }
        }
        units.push(0);
        // SAFETY: the text ends with a zero and is copied during the call.
        let _ = unsafe { SetWindowTextW(self.0, PCWSTR(units.as_ptr())) };
        self.send(EM_EMPTYUNDOBUFFER, 0, 0);
    }
}

fn decode(units: &[u16]) -> Zeroizing<String> {
    // Of its full size at once, as growing would leave copies behind.
    let mut text = Zeroizing::new(String::with_capacity(units.len() * 3));
    for c in char::decode_utf16(units.iter().copied()) {
        match c.unwrap_or(char::REPLACEMENT_CHARACTER) {
            '\r' => {}
            c => text.push(c),
        }
    }
    text
}

/// Whether the control shows this text, line ends apart.
pub fn same(shown: &str, text: &str) -> bool {
    shown
        .chars()
        .eq(text.chars().filter(|c| !matches!(c, '\r' | '\0')))
}
