//! Protection of the running program (design 6.3). It lessens accidental
//! reading; it is no boundary against a program with the same rights that
//! sets out to get in.

use std::io;
use std::ptr::{null, null_mut};

use windows_sys::Win32::Security::Authorization::{SE_KERNEL_OBJECT, SetSecurityInfo};
use windows_sys::Win32::Security::{
    DACL_SECURITY_INFORMATION, GetSecurityDescriptorDacl, PROTECTED_DACL_SECURITY_INFORMATION,
};
use windows_sys::Win32::System::Diagnostics::Debug::{
    SEM_FAILCRITICALERRORS, SEM_NOGPFAULTERRORBOX, SetErrorMode,
};
use windows_sys::Win32::System::ErrorReporting::{WER_FAULT_REPORTING_FLAG_NOHEAP, WerSetFlags};
use windows_sys::Win32::System::LibraryLoader::{
    LOAD_LIBRARY_SEARCH_APPLICATION_DIR, LOAD_LIBRARY_SEARCH_SYSTEM32, SetDefaultDllDirectories,
    SetDllDirectoryW,
};
use windows_sys::Win32::System::Threading::{
    GetCurrentProcess, ProcessImageLoadPolicy, SetProcessMitigationPolicy,
};

use crate::ok;
use crate::rights::{Descriptor, user};

/// Synchronize, query limited information and terminate.
const FOR_OTHERS: &str = "0x101001";
/// Read the rights but not change them.
const FOR_THE_OWNER: &str = "0x20000";
/// No images from the network or from files of low integrity; System32 first.
static IMAGES: u32 = 0b111;

/// To be called first thing in `main`. Each step is tried even if another one
/// failed; the first failure is returned.
pub fn protect() -> io::Result<()> {
    let steps = [
        load_only_from_safe_places(),
        no_crash_dumps(),
        limit_access(),
    ];
    steps.into_iter().collect()
}

fn load_only_from_safe_places() -> io::Result<()> {
    // SAFETY: flags only.
    ok(unsafe {
        SetDefaultDllDirectories(LOAD_LIBRARY_SEARCH_APPLICATION_DIR | LOAD_LIBRARY_SEARCH_SYSTEM32)
    })?;
    // Takes the current folder out of the older search order as well.
    let nowhere = [0u16];
    // SAFETY: an empty text that ends in zero.
    ok(unsafe { SetDllDirectoryW(nowhere.as_ptr()) })?;
    // SAFETY: this policy is one 32-bit field of flags.
    ok(unsafe {
        SetProcessMitigationPolicy(
            ProcessImageLoadPolicy,
            (&raw const IMAGES).cast(),
            size_of::<u32>(),
        )
    })
}

/// A dump would hold the keys.
fn no_crash_dumps() -> io::Result<()> {
    // SAFETY: flags only.
    unsafe { SetErrorMode(SEM_FAILCRITICALERRORS | SEM_NOGPFAULTERRORBOX) };
    // SAFETY: flags only.
    match unsafe { WerSetFlags(WER_FAULT_REPORTING_FLAG_NOHEAP) } {
        0 => Ok(()),
        error => Err(io::Error::from_raw_os_error(error)),
    }
}

/// Other programs of this user may not read our memory, nor give themselves
/// back the right to.
fn limit_access() -> io::Result<()> {
    let user = user()?;
    let sddl =
        format!("D:P(A;;{FOR_OTHERS};;;{user})(A;;{FOR_OTHERS};;;SY)(A;;{FOR_THE_OWNER};;;OW)");
    let descriptor = Descriptor::parse(&sddl)?;
    let (mut present, mut defaulted, mut list) = (0, 0, null_mut());
    // SAFETY: a valid descriptor; Windows fills in the rest, and the list
    // points into the descriptor.
    ok(unsafe {
        GetSecurityDescriptorDacl(descriptor.as_ptr(), &mut present, &mut list, &mut defaulted)
    })?;
    if present == 0 || list.is_null() {
        // Setting no list at all would allow everything.
        return Err(io::ErrorKind::InvalidData.into());
    }
    // SAFETY: the list lives as long as the descriptor.
    let error = unsafe {
        SetSecurityInfo(
            GetCurrentProcess(),
            SE_KERNEL_OBJECT,
            DACL_SECURITY_INFORMATION | PROTECTED_DACL_SECURITY_INFORMATION,
            null_mut(),
            null_mut(),
            list,
            null(),
        )
    };
    match error {
        0 => Ok(()),
        error => Err(io::Error::from_raw_os_error(error as i32)),
    }
}
