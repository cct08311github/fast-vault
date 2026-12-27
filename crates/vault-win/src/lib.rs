//! What FastVault needs from Windows. The only crate with unsafe code; every
//! use says why it is sound. Empty on other systems, so that the workspace
//! still builds there.
#![cfg(windows)]

pub mod clipboard;
pub mod disk;
pub mod idle;
pub mod memory;
pub mod process;
mod rights;

use std::ffi::OsStr;
use std::os::windows::ffi::OsStrExt;

/// Text as Windows takes it. An inner zero cannot come from a real path; it
/// would only shorten the text.
fn wide(text: impl AsRef<OsStr>) -> Vec<u16> {
    text.as_ref().encode_wide().chain([0]).collect()
}

fn ok(result: i32) -> std::io::Result<()> {
    match result {
        0 => Err(std::io::Error::last_os_error()),
        _ => Ok(()),
    }
}
