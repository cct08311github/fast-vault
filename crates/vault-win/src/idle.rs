//! Clocks for locking by itself (design 6.1).

use windows_sys::Win32::System::SystemInformation::{GetTickCount, GetTickCount64};
use windows_sys::Win32::UI::Input::KeyboardAndMouse::{GetLastInputInfo, LASTINPUTINFO};

/// Milliseconds since Windows started, sleep included. Changing the time of
/// day does not affect it.
pub fn now() -> u64 {
    // SAFETY: takes nothing and cannot fail.
    unsafe { GetTickCount64() }
}

/// Milliseconds since anyone used keyboard or mouse. `None` if Windows does
/// not say, which must count as "too long".
pub fn without_input() -> Option<u64> {
    let mut last = LASTINPUTINFO {
        cbSize: size_of::<LASTINPUTINFO>() as u32,
        dwTime: 0,
    };
    // SAFETY: a structure of the stated size.
    let known = unsafe { GetLastInputInfo(&mut last) } != 0;
    // SAFETY: takes nothing and cannot fail.
    let now = unsafe { GetTickCount() };
    // Both are 32 bits wide and start over after 49.7 days.
    known.then(|| u64::from(now.wrapping_sub(last.dwTime)))
}
