//! Copying a password and taking it back (design 8).

use std::io;
use std::ptr::copy_nonoverlapping;
use std::time::Duration;

use windows_sys::Win32::Foundation::{GlobalFree, HGLOBAL, HWND};
use windows_sys::Win32::System::DataExchange::{
    CloseClipboard, EmptyClipboard, GetClipboardData, IsClipboardFormatAvailable, OpenClipboard,
    RegisterClipboardFormatW, SetClipboardData,
};
use windows_sys::Win32::System::Memory::{
    GMEM_MOVEABLE, GlobalAlloc, GlobalLock, GlobalSize, GlobalUnlock,
};
use zeroize::{Zeroize, Zeroizing};

use crate::{ok, wide};

const CF_UNICODETEXT: u32 = 13;
/// Programs that respect these keep the text out of their records, out of
/// the clipboard history and off other devices.
const EXCLUDE: &str = "ExcludeClipboardContentFromMonitorProcessing";
const NOT_FOR: [&str; 2] = ["CanIncludeInClipboardHistory", "CanUploadToCloudClipboard"];
/// Holds a number of our own, so that we never clear what someone else put
/// there. The sequence number of Windows will not do: it also changes when
/// Windows itself adds a format to our text.
const OURS: &str = "FastVaultCopy";

/// The clipboard, open until this drops.
struct Open;

impl Open {
    /// `owner` must be a window of this thread.
    fn new(owner: HWND) -> io::Result<Self> {
        let mut tries = 0;
        loop {
            // SAFETY: a stale window only makes this fail.
            let opened = ok(unsafe { OpenClipboard(owner) });
            tries += 1;
            match opened {
                Ok(()) => return Ok(Self),
                Err(e) if tries == 10 => return Err(e),
                Err(_) => std::thread::sleep(Duration::from_millis(20)),
            }
        }
    }
}

impl Drop for Open {
    fn drop(&mut self) {
        // SAFETY: opened by this thread.
        unsafe { CloseClipboard() };
    }
}

fn format(name: &str) -> io::Result<u32> {
    let name = wide(name);
    // SAFETY: the text ends in zero.
    match unsafe { RegisterClipboardFormatW(name.as_ptr()) } {
        0 => Err(io::Error::last_os_error()),
        format => Ok(format),
    }
}

/// Hands the open clipboard a copy of `bytes`.
fn give(_open: &Open, format: u32, bytes: &[u8]) -> io::Result<()> {
    // SAFETY: allocates; checked below.
    let block: HGLOBAL = unsafe { GlobalAlloc(GMEM_MOVEABLE, bytes.len()) };
    if block.is_null() {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: the block is ours until the clipboard takes it, and at least as
    // long as what is written to it. If the clipboard does not take it, it is
    // wiped and freed here.
    unsafe {
        let place = GlobalLock(block).cast::<u8>();
        if place.is_null() {
            let error = io::Error::last_os_error();
            GlobalFree(block);
            return Err(error);
        }
        copy_nonoverlapping(bytes.as_ptr(), place, bytes.len());
        GlobalUnlock(block);
        if SetClipboardData(format, block).is_null() {
            let error = io::Error::last_os_error();
            let place = GlobalLock(block).cast::<u8>();
            if !place.is_null() {
                std::slice::from_raw_parts_mut(place, bytes.len()).zeroize();
                GlobalUnlock(block);
            }
            GlobalFree(block);
            return Err(error);
        }
    }
    Ok(())
}

/// A text of ours that may still be on the clipboard.
#[derive(Debug)]
pub struct Copied([u8; 16]);

/// Puts a secret text on the clipboard. The marks go first: if one cannot be
/// set, the text is not put there at all.
pub fn copy(owner: HWND, text: &str) -> io::Result<Copied> {
    let mut mark = [0; 16];
    getrandom::fill(&mut mark).map_err(|_| io::ErrorKind::Other)?;
    // Sized beforehand: growing would leave a copy behind.
    let mut bytes = Zeroizing::new(Vec::with_capacity(text.len() * 2 + 2));
    for unit in text.encode_utf16().chain([0]) {
        bytes.extend_from_slice(&unit.to_ne_bytes());
    }
    // Before anything is thrown away.
    let exclude = format(EXCLUDE)?;
    let not_for = [format(NOT_FOR[0])?, format(NOT_FOR[1])?];
    let ours = format(OURS)?;
    let open = Open::new(owner)?;
    // SAFETY: the clipboard is open.
    ok(unsafe { EmptyClipboard() })?;
    let given = (|| {
        give(&open, exclude, &[0; 4])?;
        for format in not_for {
            give(&open, format, &0u32.to_ne_bytes())?;
        }
        give(&open, ours, &mark)?;
        give(&open, CF_UNICODETEXT, &bytes)
    })();
    if given.is_err() {
        // SAFETY: the clipboard is open.
        unsafe { EmptyClipboard() };
    }
    given.map(|()| Copied(mark))
}

/// Empties the clipboard if it still holds that text. Another program keeping
/// the clipboard open is an error: try again shortly.
pub fn clear(owner: HWND, copied: &Copied) -> io::Result<()> {
    let ours = format(OURS)?;
    let _open = Open::new(owner)?;
    if mark(ours)? == Some(copied.0) {
        // SAFETY: the clipboard is open.
        ok(unsafe { EmptyClipboard() })?;
    }
    Ok(())
}

/// The clipboard must be open.
fn mark(format: u32) -> io::Result<Option<[u8; 16]>> {
    let mut mark = [0; 16];
    // SAFETY: the block belongs to the clipboard, which stays open; no more is
    // read than it holds.
    unsafe {
        if IsClipboardFormatAvailable(format) == 0 {
            return Ok(None);
        }
        let block = GetClipboardData(format);
        if block.is_null() {
            return Err(io::Error::last_os_error());
        }
        if GlobalSize(block) < mark.len() {
            return Err(io::ErrorKind::InvalidData.into());
        }
        let place = GlobalLock(block).cast::<u8>();
        if place.is_null() {
            return Err(io::Error::last_os_error());
        }
        copy_nonoverlapping(place, mark.as_mut_ptr(), mark.len());
        GlobalUnlock(block);
    }
    Ok(Some(mark))
}
