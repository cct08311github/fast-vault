//! What Windows asks the user for us: files, folders and printers. All of it
//! handles messages while it waits, so the state must not be borrowed.

use std::path::PathBuf;

use windows::Win32::Foundation::{ERROR_CANCELLED, GlobalFree, HGLOBAL, HWND, RECT};
use windows::Win32::Graphics::Gdi::*;
use windows::Win32::Storage::Xps::{AbortDoc, DOCINFOW, EndDoc, EndPage, StartDocW, StartPage};
use windows::Win32::System::Com::{CLSCTX_INPROC_SERVER, CoCreateInstance, CoTaskMemFree};
use windows::Win32::System::DataExchange::{CloseClipboard, GetClipboardData, OpenClipboard};
use windows::Win32::System::Memory::{GlobalLock, GlobalSize, GlobalUnlock};
use windows::Win32::UI::Controls::Dialogs::*;
use windows::Win32::UI::Shell::Common::COMDLG_FILTERSPEC;
use windows::Win32::UI::Shell::*;
use windows::Win32::UI::WindowsAndMessaging::SW_SHOWNORMAL;
use windows::core::{HSTRING, Interface, Result, w};
use zeroize::Zeroizing;

use crate::app::Browse;
use crate::lent::Lent;

fn path(dialog: &IFileDialog, owner: HWND) -> Result<Option<PathBuf>> {
    // SAFETY: plain COM calls; the text is freed after it has been copied.
    unsafe {
        match dialog.Show(Some(owner)) {
            Err(e) if e.code() == ERROR_CANCELLED.to_hresult() => return Ok(None),
            shown => shown?,
        }
        let text = dialog.GetResult()?.GetDisplayName(SIGDN_FILESYSPATH)?;
        let path = PathBuf::from(text.to_hstring().to_os_string());
        CoTaskMemFree(Some(text.0.cast()));
        Ok(Some(path))
    }
}

/// A file to read, or a folder.
pub fn open(owner: HWND, what: Browse) -> Result<Option<PathBuf>> {
    let all = COMDLG_FILTERSPEC {
        pszName: w!("所有檔案"),
        pszSpec: w!("*.*"),
    };
    let vaults = COMDLG_FILTERSPEC {
        pszName: w!("KDBX 檔案"),
        pszSpec: w!("*.kdbx"),
    };
    let tables = COMDLG_FILTERSPEC {
        pszName: w!("KDBX 或 CSV"),
        pszSpec: w!("*.kdbx;*.csv;*.txt"),
    };
    let (title, kinds) = match what {
        Browse::Recovery => (w!("選擇復原檔"), vec![vaults, all]),
        Browse::Import => (w!("選擇要匯入的檔案"), vec![tables, all]),
        Browse::Attachment(_) => (w!("選擇附件"), vec![all]),
        Browse::Second => (w!("選擇第二個備份位置"), Vec::new()),
    };
    // SAFETY: plain COM calls; every text is static.
    unsafe {
        let dialog: IFileOpenDialog =
            CoCreateInstance(&FileOpenDialog, None, CLSCTX_INPROC_SERVER)?;
        // What is opened here is nobody else's business.
        let mut options = dialog.GetOptions()? | FOS_FORCEFILESYSTEM | FOS_DONTADDTORECENT;
        if what == Browse::Second {
            options |= FOS_PICKFOLDERS;
        } else {
            options |= FOS_FILEMUSTEXIST;
            dialog.SetFileTypes(&kinds)?;
        }
        dialog.SetOptions(options)?;
        dialog.SetTitle(title)?;
        path(&dialog.cast()?, owner)
    }
}

/// Short enough for any file system, with its ending.
fn shorter(name: &str) -> String {
    const MOST: usize = 120;
    let (stem, end) = match name.rfind('.') {
        Some(at) if name.len() - at <= 12 => name.split_at(at),
        _ => (name, ""),
    };
    stem.chars().take(MOST).chain(end.chars()).collect()
}

/// Where to write an attachment.
pub fn save(owner: HWND, name: &str) -> Result<Option<PathBuf>> {
    // Names come from files that anyone may have made.
    let odd = |c: char| {
        c.is_control()
            || matches!(c, '\u{061c}' | '\u{200e}' | '\u{200f}' | '\u{202a}'..='\u{202e}' | '\u{2066}'..='\u{2069}')
            || r#"\/:*?"<>|"#.contains(c)
    };
    let name = shorter(&name.replace(odd, "_"));
    let name = HSTRING::from(name.trim_end_matches(['.', ' ']));
    // SAFETY: plain COM calls; the texts outlive them.
    unsafe {
        let dialog: IFileSaveDialog =
            CoCreateInstance(&FileSaveDialog, None, CLSCTX_INPROC_SERVER)?;
        let options = dialog.GetOptions()?;
        dialog.SetOptions(
            options | FOS_FORCEFILESYSTEM | FOS_DONTADDTORECENT | FOS_OVERWRITEPROMPT,
        )?;
        dialog.SetTitle(w!("另存附件"))?;
        // Without it, the user types one.
        let _ = dialog.SetFileName(&name);
        path(&dialog.cast()?, owner)
    }
}

/// Hands a web address, checked before, to the browser.
pub fn browse(owner: HWND, url: &str) -> bool {
    let url = HSTRING::from(url);
    // SAFETY: the texts outlive the call.
    let answer = unsafe { ShellExecuteW(Some(owner), w!("open"), &url, None, None, SW_SHOWNORMAL) };
    // Below 32 is an error.
    answer.0 as usize > 32
}

/// The clipboard, closed again in any case.
struct Open;

impl Drop for Open {
    fn drop(&mut self) {
        // SAFETY: opened before by this thread.
        let _ = unsafe { CloseClipboard() };
    }
}

/// The text on the clipboard. No box takes what is longer than `MOST`, and
/// so much of it is enough to find that out.
pub fn pasted(owner: HWND) -> Option<Zeroizing<String>> {
    const CF_UNICODETEXT: u32 = 13;
    const MOST: usize = 64 << 10;
    // SAFETY: the block belongs to the clipboard, which stays open until it
    // has been read, and no more is read than it holds.
    unsafe {
        OpenClipboard(Some(owner)).ok()?;
        let _open = Open;
        let block = HGLOBAL(GetClipboardData(CF_UNICODETEXT).ok()?.0);
        let place = GlobalLock(block).cast::<u16>();
        if place.is_null() {
            return None;
        }
        let all = std::slice::from_raw_parts(place, (GlobalSize(block) / 2).min(MOST));
        let units = all.split(|u| *u == 0).next().unwrap_or_default();
        let mut text = Zeroizing::new(String::with_capacity(units.len() * 3));
        let chars = char::decode_utf16(units.iter().copied());
        text.extend(chars.map(|c| c.unwrap_or(char::REPLACEMENT_CHARACTER)));
        let _ = GlobalUnlock(block);
        Some(text)
    }
}

/// A printer the user picked; `None` if none was.
pub struct Printer(HDC);

// SAFETY: a printer, unlike a window, may be drawn on by any thread, and this
// value is used by one at a time.
unsafe impl Send for Printer {}

impl Drop for Printer {
    fn drop(&mut self) {
        // SAFETY: made for this value alone.
        let _ = unsafe { DeleteDC(self.0) };
    }
}

pub fn printer(owner: HWND) -> Option<Printer> {
    let mut ask = PRINTDLGW {
        lStructSize: size_of::<PRINTDLGW>() as u32,
        hwndOwner: owner,
        Flags: PD_RETURNDC | PD_NOPAGENUMS | PD_NOSELECTION | PD_USEDEVMODECOPIESANDCOLLATE,
        ..Default::default()
    };
    // SAFETY: the structure knows its size and outlives the call; the two
    // blocks are ours to free.
    unsafe {
        let picked = PrintDlgW(&mut ask).as_bool();
        for block in [ask.hDevMode, ask.hDevNames] {
            if !block.is_invalid() {
                let _ = GlobalFree(Some(block));
            }
        }
        (picked && !ask.hDC.is_invalid()).then_some(Printer(ask.hDC))
    }
}

impl Printer {
    /// One page with the code between the lines about it. False as well if a
    /// lock came first.
    pub fn print(&self, about: &[String], code: &Lent<Zeroizing<String>>) -> bool {
        let name = DOCINFOW {
            cbSize: size_of::<DOCINFOW>() as i32,
            lpszDocName: w!("FastVault"),
            ..Default::default()
        };
        // SAFETY: a printer of ours; the texts and fonts outlive their use.
        unsafe {
            if StartDocW(self.0, &name) <= 0 {
                return false;
            }
            let drawn = StartPage(self.0) > 0 && {
                let whole = code.with(|code| self.page(about, code));
                whole == Some(true) && EndPage(self.0) > 0
            };
            if drawn {
                return EndDoc(self.0) > 0;
            }
            AbortDoc(self.0);
            false
        }
    }

    /// False if not all of it is on the page.
    ///
    /// # Safety
    /// Only between `StartPage` and `EndPage`.
    unsafe fn page(&self, about: &[String], code: &str) -> bool {
        let dc = self.0;
        // SAFETY: as promised by the caller; every text is as long as its
        // slice, and fonts are put back before they are deleted.
        unsafe {
            let dpi = GetDeviceCaps(Some(dc), LOGPIXELSY);
            let (width, height) = (
                GetDeviceCaps(Some(dc), HORZRES),
                GetDeviceCaps(Some(dc), VERTRES),
            );
            // Three quarters of an inch at the sides.
            let edge = dpi * 3 / 4;
            let mut y = edge;
            let mut whole = true;
            let mut write = |text: &str, points: i32, face: windows::core::PCWSTR| {
                let font = CreateFontW(
                    -points * dpi / 72,
                    0,
                    0,
                    0,
                    400,
                    0,
                    0,
                    0,
                    DEFAULT_CHARSET,
                    OUT_DEFAULT_PRECIS,
                    CLIP_DEFAULT_PRECIS,
                    DEFAULT_QUALITY,
                    0,
                    face,
                );
                let before = SelectObject(dc, font.into());
                let mut units = Zeroizing::new(Vec::with_capacity(text.len() + 1));
                units.extend(text.encode_utf16());
                let mut at = RECT {
                    left: edge,
                    top: y,
                    right: width - edge,
                    bottom: height,
                };
                let format = DT_LEFT | DT_TOP | DT_WORDBREAK | DT_NOPREFIX;
                let mut needs = at;
                DrawTextW(dc, &mut units, &mut needs, format | DT_CALCRECT);
                let high = DrawTextW(dc, &mut units, &mut at, format);
                whole &= high > 0 && needs.right <= at.right && y + high <= height;
                y += high + points * dpi / 72;
                SelectObject(dc, before);
                let _ = DeleteObject(font.into());
            };
            let (head, rest) = about.split_first().unzip();
            if let Some(head) = head {
                write(head, 18, w!("Microsoft JhengHei"));
            }
            for line in crate::words::code_lines(code, "-") {
                write(&line, 24, w!("Consolas"));
            }
            for line in rest.into_iter().flatten() {
                write(line, 11, w!("Microsoft JhengHei"));
            }
            whole
        }
    }
}
