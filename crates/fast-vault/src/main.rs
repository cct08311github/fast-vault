//! FastVault, a password vault that never goes online.
#![cfg_attr(windows, windows_subsystem = "windows")]

/// Memory is wiped when it is given back, so that what growing texts, the
/// parsers and Argon2 leave behind is gone too (design 6.2).
#[global_allocator]
static MEMORY: zeroizing_alloc::ZeroAlloc<std::alloc::System> =
    zeroizing_alloc::ZeroAlloc(std::alloc::System);

#[cfg(windows)]
fn main() {
    fast_vault::win::run();
}

#[cfg(not(windows))]
fn main() {
    eprintln!("FastVault runs on Windows only.");
}
