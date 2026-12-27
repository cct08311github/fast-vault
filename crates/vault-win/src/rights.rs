//! Who may touch what we create.

use std::ffi::c_void;
use std::io;
use std::ptr::null_mut;

use windows_sys::Win32::Foundation::{CloseHandle, HANDLE, LocalFree};
use windows_sys::Win32::Security::Authorization::{
    ConvertSidToStringSidW, ConvertStringSecurityDescriptorToSecurityDescriptorW, SDDL_REVISION_1,
};
use windows_sys::Win32::Security::{
    GetTokenInformation, PSECURITY_DESCRIPTOR, SECURITY_ATTRIBUTES, TOKEN_QUERY, TOKEN_USER,
    TokenUser,
};
use windows_sys::Win32::System::Threading::{GetCurrentProcess, OpenProcessToken};

use crate::{ok, wide};

/// Memory Windows allocated for us.
struct Local(*mut c_void);

impl Drop for Local {
    fn drop(&mut self) {
        // SAFETY: from a function that says to free it this way, and freed
        // nowhere else.
        unsafe { LocalFree(self.0) };
    }
}

struct Handle(HANDLE);

impl Drop for Handle {
    fn drop(&mut self) {
        // SAFETY: opened by us and closed nowhere else.
        unsafe { CloseHandle(self.0) };
    }
}

/// The SID of the user this program runs as, in text form.
pub fn user() -> io::Result<String> {
    let mut token = null_mut();
    // SAFETY: Windows fills in the handle.
    ok(unsafe { OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut token) })?;
    let token = Handle(token);
    // A TOKEN_USER with the longest SID takes 84 bytes. As u64 for alignment.
    let mut buffer = [0u64; 32];
    let mut length = 0;
    let room = size_of_val(&buffer) as u32;
    // SAFETY: the buffer is as long as stated.
    ok(unsafe {
        let buffer = buffer.as_mut_ptr().cast();
        GetTokenInformation(token.0, TokenUser, buffer, room, &mut length)
    })?;
    let mut text = null_mut();
    // SAFETY: Windows answered with this structure, whose SID points into the
    // same buffer.
    ok(unsafe {
        let user = buffer.as_ptr().cast::<TOKEN_USER>();
        ConvertSidToStringSidW((*user).User.Sid, &mut text)
    })?;
    let _free = Local(text.cast());
    // SAFETY: a zero-terminated text from Windows, alive until `_free` drops.
    let units = unsafe {
        let length = (0..).take_while(|&i| *text.add(i) != 0).count();
        std::slice::from_raw_parts(text, length)
    };
    Ok(String::from_utf16_lossy(units))
}

pub struct Descriptor(Local);

impl Descriptor {
    pub fn parse(sddl: &str) -> io::Result<Self> {
        let text = wide(sddl);
        let mut descriptor = null_mut();
        // SAFETY: the text ends in zero, and Windows fills in the pointer.
        ok(unsafe {
            ConvertStringSecurityDescriptorToSecurityDescriptorW(
                text.as_ptr(),
                SDDL_REVISION_1,
                &mut descriptor,
                null_mut(),
            )
        })?;
        Ok(Self(Local(descriptor)))
    }

    /// Full access for this user, the system and administrators, and nothing
    /// taken over from the folder above. In a folder, new files get the same.
    pub fn private(folder: bool) -> io::Result<Self> {
        let flags = if folder { "OICI" } else { "" };
        let user = user()?;
        let entry = |who: &str| format!("(A;{flags};FA;;;{who})");
        let entries = ["SY", "BA", &user].map(entry).concat();
        Self::parse(&format!("D:P{entries}"))
    }

    pub fn as_ptr(&self) -> PSECURITY_DESCRIPTOR {
        self.0.0
    }

    /// Valid for as long as this descriptor lives.
    pub fn attributes(&self) -> SECURITY_ATTRIBUTES {
        SECURITY_ATTRIBUTES {
            nLength: size_of::<SECURITY_ATTRIBUTES>() as u32,
            lpSecurityDescriptor: self.as_ptr(),
            bInheritHandle: 0,
        }
    }
}
