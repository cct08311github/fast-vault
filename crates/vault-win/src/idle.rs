//! Clocks for locking by itself (design 6.1).

use windows_sys::Win32::System::SystemInformation::{GetTickCount, GetTickCount64};
use windows_sys::Win32::UI::Input::KeyboardAndMouse::{GetLastInputInfo, LASTINPUTINFO};

/// Milliseconds since Windows started, sleep included. Changing the time of
/// day does not affect it.
pub fn now() -> u64 {
    // SAFETY: takes nothing and cannot fail.
    unsafe { GetTickCount64() }
}

/// The clock of the input may be a few steps ahead of ours, which is no time
/// at all and not 49 days.
fn between(last: u32, now: u32) -> u64 {
    match last.wrapping_sub(now) {
        1..=60_000 => 0,
        _ => u64::from(now.wrapping_sub(last)),
    }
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
    known.then(|| between(last.dwTime, now))
}

#[cfg(test)]
mod tests {
    #[test]
    fn time_without_input() {
        assert_eq!(super::between(5, 1005), 1000);
        assert_eq!(super::between(u32::MAX, 9), 10);
        assert_eq!(super::between(1016, 1000), 0);
        assert_eq!(super::between(10, u32::MAX - 5), 0);
        assert!(super::between(0, 1 << 31) > 1 << 30);
    }
}
