//! Protection of the running program (design 6.3). It lessens accidental
//! reading; it is no boundary against a program with the same rights that
//! sets out to get in.

use std::ffi::c_void;
use std::io;
use std::path::Path;
use std::ptr::{null, null_mut};
use std::sync::atomic::{AtomicPtr, AtomicU32, Ordering};

use vault_store::disk::Disk;
use windows_sys::Win32::Foundation::{WAIT_OBJECT_0, WAIT_TIMEOUT};
use windows_sys::Win32::Security::Authorization::{SE_KERNEL_OBJECT, SetSecurityInfo};
use windows_sys::Win32::Security::{
    DACL_SECURITY_INFORMATION, GetSecurityDescriptorDacl, PROTECTED_DACL_SECURITY_INFORMATION,
};
use windows_sys::Win32::System::Diagnostics::Debug::{
    AddVectoredExceptionHandler, EXCEPTION_CONTINUE_SEARCH, EXCEPTION_POINTERS,
    SEM_FAILCRITICALERRORS, SEM_NOGPFAULTERRORBOX, SetErrorMode, SetUnhandledExceptionFilter,
};
use windows_sys::Win32::System::ErrorReporting::{
    WER_FAULT_REPORTING_FLAG_NOHEAP, WerAddExcludedApplication, WerSetFlags,
};
use windows_sys::Win32::System::LibraryLoader::{
    LOAD_LIBRARY_SEARCH_APPLICATION_DIR, LOAD_LIBRARY_SEARCH_SYSTEM32, SetDefaultDllDirectories,
    SetDllDirectoryW,
};
use windows_sys::Win32::System::Threading::{
    CreateEventW, CreateThread, GetCurrentProcess, GetCurrentThreadId, INFINITE,
    ProcessImageLoadPolicy, SetEvent, SetProcessMitigationPolicy, SetProcessWorkingSetSize, Sleep,
    TerminateProcess, WaitForSingleObject,
};

use crate::disk::WinDisk;
use crate::rights::{Descriptor, user};
use crate::{ok, wide};

/// Synchronize, query limited information and terminate.
const FOR_OTHERS: &str = "0x101001";
/// Read the rights but not change them.
const FOR_THE_OWNER: &str = "0x20000";
/// No images from the network or from files of low integrity; System32 first.
static IMAGES: u32 = 0b111;
/// The thread that is ending the program because of an error, by the number
/// Windows gave it; 0, which no thread has, while none is.
static ENDING: AtomicU32 = AtomicU32::new(0);
/// The event that tells the thread of `end_in_time` that the program is ending.
/// That thread sets it itself, so that it is null unless the thread runs and
/// will wait. Never closed.
static ENDS: AtomicPtr<c_void> = AtomicPtr::new(null_mut());
/// The event by which that thread says that it runs; `end_in_time` waits for
/// it, though only so long. Never closed.
static BEGAN: AtomicPtr<c_void> = AtomicPtr::new(null_mut());
/// The number of that thread, which cannot keep the time of its own errors;
/// 0 until it runs.
static TIMER: AtomicU32 = AtomicU32::new(0);
/// The handle of that thread, by which others see that it still runs; null
/// until it is made. Never closed.
static KEEPER: AtomicPtr<c_void> = AtomicPtr::new(null_mut());
/// How long the line of an error may take, in milliseconds. A write to the
/// local disk takes far less, and the memory holds an open vault meanwhile.
const TIME_TO_NOTE: u32 = 2000;

/// To be called first thing in `main`. Each step is tried even if another one
/// failed; the first failure is returned.
pub fn protect() -> io::Result<()> {
    let steps = [
        // First, so that the time of every later error has its limit.
        end_in_time(),
        load_only_from_safe_places(),
        no_crash_dumps(),
        no_reports_about_us(),
        limit_access(),
        room_for_locked_pages(),
    ];
    steps.into_iter().collect()
}

fn load_only_from_safe_places() -> io::Result<()> {
    // SAFETY: flags only.
    let folders = ok(unsafe {
        SetDefaultDllDirectories(LOAD_LIBRARY_SEARCH_APPLICATION_DIR | LOAD_LIBRARY_SEARCH_SYSTEM32)
    });
    // Takes the current folder out of the older search order as well.
    let nowhere = [0u16];
    // SAFETY: an empty text that ends in zero.
    let current = ok(unsafe { SetDllDirectoryW(nowhere.as_ptr()) });
    // SAFETY: this policy is one 32-bit field of flags.
    let images = ok(unsafe {
        SetProcessMitigationPolicy(
            ProcessImageLoadPolicy,
            (&raw const IMAGES).cast(),
            size_of::<u32>(),
        )
    });
    folders.and(current).and(images)
}

/// How much may be kept out of the page file goes by the first number. The
/// second leaves room for deriving a key next to a large vault.
fn room_for_locked_pages() -> io::Result<()> {
    // SAFETY: sizes only.
    ok(unsafe { SetProcessWorkingSetSize(GetCurrentProcess(), 8 << 20, 1 << 30) })
}

/// Makes the thread that ends the program if noting an error does not come to
/// an end, and waits until it runs, though not longer than `TIME_TO_NOTE`.
/// Made in advance: at the time of an error there may be no memory. No handle
/// is ever closed: the thread may still use the events after a time out, and
/// its own handle tells whether it runs.
fn end_in_time() -> io::Result<()> {
    let event = new_event()?;
    let began = new_event()?;
    // Before the thread is there, which reads it.
    BEGAN.store(began, Ordering::Relaxed);
    // SAFETY: the function takes the event, which stays as long as it runs.
    let thread = unsafe {
        CreateThread(
            null(),
            // Committed in advance, as at the time of an error there may be no
            // memory for the stack to grow. The reserve is left at its default,
            // as every loaded DLL uses this stack as the thread starts.
            64 << 10,
            Some(end_after_a_while),
            event,
            0,
            null_mut(),
        )
    };
    if thread.is_null() {
        return Err(io::Error::last_os_error());
    }
    KEEPER.store(thread, Ordering::Relaxed);
    wait_to_begin(began, TIME_TO_NOTE)
}

/// Waits up to `limit` milliseconds for the thread of `end_in_time` to say that
/// it runs. A time out is no failure: the thread is made and begins later, and
/// an error before that ends the program without a note, as it should.
fn wait_to_begin(began: *mut c_void, limit: u32) -> io::Result<()> {
    // SAFETY: Windows only looks the handle up.
    match unsafe { WaitForSingleObject(began, limit) } {
        WAIT_OBJECT_0 | WAIT_TIMEOUT => Ok(()),
        _ => Err(io::Error::last_os_error()),
    }
}

/// An event without a name and with no rights of its own, not set, which resets
/// itself and which no other program inherits.
fn new_event() -> io::Result<*mut c_void> {
    // SAFETY: no pointers are handed over.
    let event = unsafe { CreateEventW(null(), 0, 0, null()) };
    match event.is_null() {
        true => Err(io::Error::last_os_error()),
        false => Ok(event),
    }
}

/// Needs no memory and no lock, as any of them may be what is broken.
unsafe extern "system" fn end_after_a_while(event: *mut c_void) -> u32 {
    // Before `ENDS`, as an error of this thread must not count as timed.
    // SAFETY: no arguments, and it cannot fail.
    TIMER.store(unsafe { GetCurrentThreadId() }, Ordering::Relaxed);
    // The event keeps a signal that comes before the wait.
    ENDS.store(event, Ordering::Relaxed);
    let began = BEGAN.load(Ordering::Relaxed);
    if !began.is_null() {
        // SAFETY: never closed. If it fails, `end_in_time` waits out its limit.
        unsafe { SetEvent(began) };
    }
    // SAFETY: the event is never closed. A failed wait ends nothing, but no
    // later error is noted, as nothing keeps its time.
    if unsafe { WaitForSingleObject(event, INFINITE) } == WAIT_OBJECT_0 {
        // SAFETY: a time only.
        unsafe { Sleep(TIME_TO_NOTE) };
        die();
    }
    ENDS.store(null_mut(), Ordering::Relaxed);
    0
}

/// Ends the program at once. The usual ways to give up go through Windows
/// error reporting, which may write part of our memory to disk.
pub fn die() -> ! {
    // SAFETY: ends this very process, so nothing can go wrong after it.
    unsafe { TerminateProcess(GetCurrentProcess(), 1) };
    std::process::abort()
}

/// Windows remembers this for the user. It keeps the name of our program only.
fn no_reports_about_us() -> io::Result<()> {
    let path = std::env::current_exe()?;
    let name = path.file_name().ok_or(io::ErrorKind::NotFound)?;
    let name = wide(Path::new(name));
    // SAFETY: the name ends in zero and lives through the call.
    match unsafe { WerAddExcludedApplication(name.as_ptr(), 0) } {
        0 => Ok(()),
        error => Err(io::Error::from_raw_os_error(error)),
    }
}

/// Starts the log below the folder of the vault. That folder is made private
/// first, as the vault itself would (design 7.1); without it there is no log.
pub fn start_log(root: &Path, version: &'static str) -> bool {
    WinDisk::new(root.into()).create_dir(root).is_ok() && fast_log::start(root, version)
}

/// Notes the error and ends the program. Only the first to come here notes;
/// any later one, in another thread or in the same one, ends the program at
/// once. The end waits for the writing of one line of the log, which may take
/// a walk of the stack and the lock of the log, though not longer than
/// `TIME_TO_NOTE` in all, and other threads go on until then, so an error of
/// theirs that they handle themselves changes nothing. One that nobody handles
/// comes here as well; the line may then be missing as a whole, but it is never
/// half written, as each line is one write; that is on purpose. A panic within
/// the panic hook does not come here: Rust aborts the program itself. The calls
/// made there are ones that do not panic. Nothing is noted unless `is_timed`.
pub(crate) fn end_with(note: impl FnOnce()) -> ! {
    // SAFETY: no arguments, and it cannot fail.
    let own = unsafe { GetCurrentThreadId() };
    // Relaxed: the number is all that is shared.
    let first = ENDING.compare_exchange(0, own, Ordering::Relaxed, Ordering::Relaxed);
    if first.is_ok() && is_timed(own) {
        note();
    }
    die()
}

/// Starts the time limit for the thread `own`, and says whether it runs; only
/// then may an error be noted, as a write that hangs would leave an open vault
/// in memory. It does not run while the thread of `end_in_time` starts, for an
/// error of that thread itself, or if that thread cannot be woken. Nor does it
/// while the process ends, as `main` has returned or another component has
/// called `ExitProcess`: Windows ends that thread first, so a later error ends
/// the program at once and is not noted.
fn is_timed(own: u32) -> bool {
    if own == TIMER.load(Ordering::Relaxed) {
        return false;
    }
    let keeper = KEEPER.load(Ordering::Relaxed);
    let ends = ENDS.load(Ordering::Relaxed);
    !keeper.is_null()
        && !ends.is_null()
        // SAFETY: neither is ever closed. A time out says that the thread runs.
        && unsafe { WaitForSingleObject(keeper, 0) == WAIT_TIMEOUT && SetEvent(ends) != 0 }
}

/// Asked about every error before anything else is, also about those within
/// `end_quietly`, for which Windows does not ask that function again. It ends
/// the program only if the error is in the thread that is ending it: errors of
/// other threads are left to whoever handles them.
unsafe extern "system" fn end_at_once(_: *mut EXCEPTION_POINTERS) -> i32 {
    // SAFETY: no arguments, and it cannot fail.
    if ENDING.load(Ordering::Relaxed) == unsafe { GetCurrentThreadId() } {
        die();
    }
    EXCEPTION_CONTINUE_SEARCH
}

/// For errors that are not Rust's, such as in the extensions a file window
/// loads. It is not asked when Windows itself ends the program at once.
unsafe extern "system" fn end_quietly(about: *const EXCEPTION_POINTERS) -> i32 {
    end_with(|| {
        // SAFETY: Windows hands over valid structures, or none.
        if let Some(record) = unsafe { about.as_ref().and_then(|a| a.ExceptionRecord.as_ref()) } {
            // Its code and place only, nothing from the memory.
            fast_log::faulted(record.ExceptionCode, record.ExceptionAddress as usize);
        }
    })
}

/// A dump would hold what is in use at that moment. This leaves out dumps an
/// administrator has set up for all programs. Rust ends with an abort when it
/// cannot get memory itself, and Windows asks none of these functions then, so
/// there is no line of it; the next start only notes the interruption.
fn no_crash_dumps() -> io::Result<()> {
    let before = std::panic::take_hook();
    std::panic::set_hook(Box::new(move |about| {
        end_with(|| {
            // The place in the source, and the words nowhere: they may quote
            // what was being worked on.
            fast_log::panicked(about.location());
            if cfg!(debug_assertions) {
                before(about);
            }
        });
    }));
    // SAFETY: the function does nothing unless this thread is ending the program.
    let watched =
        ok(unsafe { !AddVectoredExceptionHandler(1, Some(end_at_once)).is_null() }.into());
    // SAFETY: the function notes the error and ends the program.
    unsafe { SetUnhandledExceptionFilter(Some(end_quietly)) };
    // SAFETY: flags only.
    unsafe { SetErrorMode(SEM_FAILCRITICALERRORS | SEM_NOGPFAULTERRORBOX) };
    // SAFETY: flags only.
    match unsafe { WerSetFlags(WER_FAULT_REPORTING_FLAG_NOHEAP) } {
        0 => watched,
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

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::windows::io::IntoRawHandle;
    use std::process::{Command, Output};
    use std::sync::mpsc;
    use std::time::{Duration, Instant};
    use windows_sys::Win32::Storage::FileSystem::WriteFile;
    use windows_sys::Win32::System::Console::{GetStdHandle, STD_OUTPUT_HANDLE};
    use windows_sys::Win32::System::Diagnostics::Debug::{
        EXCEPTION_CONTINUE_EXECUTION, RaiseException,
    };
    use windows_sys::Win32::System::Threading::{
        ExitProcess, FLS_OUT_OF_INDEXES, FlsAlloc, FlsSetValue,
    };

    const CHILD: &str = "FASTVAULT_TEST_NESTED";
    /// Says that the child got as far as its first error.
    const READY: &str = "protected, failing now";
    /// Says that the first error was still being noted after the other one.
    const WENT_ON: &str = "noting went on";
    /// A code of our own, for an error that is handled.
    const HANDLED: u32 = 0xE000_0001;
    /// Says that an error was noted.
    const NOTED: &str = "the note ran";
    /// Says that the second error was about to happen.
    const FAILS_TOO: &str = "the other thread fails now";

    /// Fails while it handles an error, as if the memory were damaged.
    unsafe extern "system" fn fails_again(_: *const EXCEPTION_POINTERS) -> i32 {
        end_with(|| {
            // SAFETY: no arguments are handed over.
            unsafe { RaiseException(0xC000_0005, 0, 0, null()) }
        })
    }

    /// Does nothing unless the test below starts it as a program of its own.
    #[test]
    fn child_that_fails_twice() {
        if std::env::var_os(CHILD).is_none() {
            return;
        }
        protect().unwrap();
        // SAFETY: the function stays for as long as the program runs.
        unsafe { SetUnhandledExceptionFilter(Some(fails_again)) };
        println!("{READY}");
        // SAFETY: none, this is the first error.
        unsafe { std::ptr::without_provenance_mut::<u8>(8).write_volatile(1) };
    }

    /// One of the tests above as a program of its own.
    fn as_program(child: &str) -> Command {
        let mut command = Command::new(std::env::current_exe().unwrap());
        command
            .args(["--exact", &format!("process::tests::{child}")])
            .arg("--nocapture")
            .env(CHILD, "1");
        command
    }

    fn run(child: &str) -> Output {
        as_program(child).output().unwrap()
    }

    #[test]
    fn an_error_while_ending_ends_the_program_too() {
        let out = run("child_that_fails_twice");
        // A child that failed before its error would give the same code.
        let said = String::from_utf8_lossy(&out.stdout);
        assert!(said.contains(READY), "{out:?}");
        // What `die` gives, and not the code of the error.
        assert_eq!(out.status.code(), Some(1), "{out:?}");
    }

    unsafe extern "system" fn handles_ours(about: *mut EXCEPTION_POINTERS) -> i32 {
        // SAFETY: Windows hands over valid structures.
        let code = unsafe { (*(*about).ExceptionRecord).ExceptionCode };
        match code == HANDLED as i32 {
            true => EXCEPTION_CONTINUE_EXECUTION,
            false => EXCEPTION_CONTINUE_SEARCH,
        }
    }

    /// Takes as long to note the first error as another thread needs for one
    /// of its own, which it handles.
    unsafe extern "system" fn waits_for_another(_: *const EXCEPTION_POINTERS) -> i32 {
        end_with(|| {
            let (done, wait) = mpsc::channel();
            std::thread::spawn(move || {
                // SAFETY: no arguments are handed over, and it may go on.
                unsafe { RaiseException(HANDLED, 0, 0, null()) };
                let _ = done.send(());
            });
            // If this takes too long, the time limit ends the program.
            if wait.recv().is_ok() {
                println!("{WENT_ON}");
            }
        })
    }

    /// Does nothing unless the test below starts it as a program of its own.
    #[test]
    fn child_with_an_error_handled_elsewhere() {
        if std::env::var_os(CHILD).is_none() {
            return;
        }
        protect().unwrap();
        // Last in line, so that `end_at_once` is asked before it.
        // SAFETY: the function stays for as long as the program runs.
        assert!(!unsafe { AddVectoredExceptionHandler(0, Some(handles_ours)) }.is_null());
        // SAFETY: as above.
        unsafe { SetUnhandledExceptionFilter(Some(waits_for_another)) };
        println!("{READY}");
        // SAFETY: none, this is the first error.
        unsafe { std::ptr::without_provenance_mut::<u8>(8).write_volatile(1) };
    }

    #[test]
    fn an_error_that_another_thread_handles_does_not_end_the_noting() {
        let out = run("child_with_an_error_handled_elsewhere");
        let said = String::from_utf8_lossy(&out.stdout);
        assert!(said.contains(READY), "{out:?}");
        assert!(said.contains(WENT_ON), "{out:?}");
        assert_eq!(out.status.code(), Some(1), "{out:?}");
    }

    /// Has another thread fail, with nobody to handle it, while the first
    /// error is being noted.
    unsafe extern "system" fn fails_elsewhere(_: *const EXCEPTION_POINTERS) -> i32 {
        end_with(|| {
            println!("{NOTED}");
            std::thread::spawn(|| {
                println!("{FAILS_TOO}");
                // SAFETY: none, this is the second error.
                unsafe { std::ptr::without_provenance_mut::<u8>(8).write_volatile(1) };
            });
            // No time limit runs, so only the other error can end the program
            // before this is over.
            std::thread::sleep(Duration::from_secs(10));
            println!("{WENT_ON}");
        })
    }

    /// Does nothing unless the test below starts it as a program of its own.
    #[test]
    fn child_with_an_error_not_handled_elsewhere() {
        if std::env::var_os(CHILD).is_none() {
            return;
        }
        no_crash_dumps().unwrap();
        // A thread that keeps no time and an event that nobody waits for, so
        // that there is no time limit and only the second error can end the
        // program early.
        keeper_that_runs();
        ENDS.store(new_event().unwrap(), Ordering::Relaxed);
        // SAFETY: the function stays for as long as the program runs.
        unsafe { SetUnhandledExceptionFilter(Some(fails_elsewhere)) };
        println!("{READY}");
        // SAFETY: none, this is the first error.
        unsafe { std::ptr::without_provenance_mut::<u8>(8).write_volatile(1) };
    }

    #[test]
    fn an_error_that_nobody_handles_ends_the_noting() {
        let out = run("child_with_an_error_not_handled_elsewhere");
        let said = String::from_utf8_lossy(&out.stdout);
        assert!(said.contains(READY), "{out:?}");
        assert!(said.contains(NOTED), "{out:?}");
        assert!(said.contains(FAILS_TOO), "{out:?}");
        assert!(!said.contains(WENT_ON), "{out:?}");
        assert_eq!(out.status.code(), Some(1), "{out:?}");
    }

    /// Does nothing unless the test below starts it as a program of its own.
    #[test]
    fn child_whose_note_never_returns() {
        if std::env::var_os(CHILD).is_none() {
            return;
        }
        protect().unwrap();
        end_with(|| {
            println!("{READY}");
            std::thread::sleep(Duration::from_secs(60));
        });
    }

    #[test]
    fn noting_an_error_has_only_so_long() {
        let start = Instant::now();
        let out = run("child_whose_note_never_returns");
        let said = String::from_utf8_lossy(&out.stdout);
        assert!(said.contains(READY), "{out:?}");
        assert_eq!(out.status.code(), Some(1), "{out:?}");
        assert!(start.elapsed() < Duration::from_secs(20), "{out:?}");
    }

    /// Does nothing unless the test below starts it as a program of its own.
    #[test]
    fn child_without_an_error() {
        if std::env::var_os(CHILD).is_none() {
            return;
        }
        protect().unwrap();
        // The thread that keeps the time runs by now.
        assert!(!ENDS.load(Ordering::Relaxed).is_null());
        std::thread::sleep(Duration::from_millis(u64::from(TIME_TO_NOTE) + 1000));
        println!("{READY}");
    }

    #[test]
    fn without_an_error_the_time_does_not_run() {
        let out = run("child_without_an_error");
        let said = String::from_utf8_lossy(&out.stdout);
        assert!(said.contains(READY), "{out:?}");
        assert_eq!(out.status.code(), Some(0), "{out:?}");
    }

    /// Does nothing unless the test below starts it as a program of its own.
    #[test]
    fn child_without_the_time_limit() {
        if std::env::var_os(CHILD).is_none() {
            return;
        }
        // No `protect`, so there is no thread that keeps the time.
        println!("{READY}");
        end_with(|| println!("{NOTED}"));
    }

    #[test]
    fn without_a_time_limit_nothing_is_noted() {
        let out = run("child_without_the_time_limit");
        let said = String::from_utf8_lossy(&out.stdout);
        assert!(said.contains(READY), "{out:?}");
        assert!(!said.contains(NOTED), "{out:?}");
        assert_eq!(out.status.code(), Some(1), "{out:?}");
    }

    /// Stands in for the thread that keeps the time: it runs on for longer
    /// than any child does, and ends nothing.
    fn keeper_that_runs() {
        let thread = std::thread::spawn(|| std::thread::sleep(Duration::from_secs(60)));
        KEEPER.store(thread.into_raw_handle(), Ordering::Relaxed);
    }

    /// Does nothing unless the test below starts it as a program of its own.
    #[test]
    fn child_whose_timer_has_ended() {
        if std::env::var_os(CHILD).is_none() {
            return;
        }
        let thread = std::thread::spawn(|| {}).into_raw_handle();
        // SAFETY: ours, and never closed.
        let ended = unsafe { WaitForSingleObject(thread, INFINITE) };
        assert_eq!(ended, WAIT_OBJECT_0);
        KEEPER.store(thread, Ordering::Relaxed);
        ENDS.store(new_event().unwrap(), Ordering::Relaxed);
        println!("{READY}");
        end_with(|| println!("{NOTED}"));
    }

    #[test]
    fn nothing_is_noted_once_the_timer_has_ended() {
        let out = run("child_whose_timer_has_ended");
        let said = String::from_utf8_lossy(&out.stdout);
        assert!(said.contains(READY), "{out:?}");
        assert!(!said.contains(NOTED), "{out:?}");
        assert_eq!(out.status.code(), Some(1), "{out:?}");
    }

    /// Does nothing unless the test below starts it as a program of its own.
    #[test]
    fn child_that_fails_in_the_timer() {
        if std::env::var_os(CHILD).is_none() {
            return;
        }
        // As if this were the thread that keeps the time.
        // SAFETY: no arguments, and it cannot fail.
        TIMER.store(unsafe { GetCurrentThreadId() }, Ordering::Relaxed);
        keeper_that_runs();
        ENDS.store(new_event().unwrap(), Ordering::Relaxed);
        println!("{READY}");
        end_with(|| println!("{NOTED}"));
    }

    #[test]
    fn an_error_of_the_timer_is_not_noted() {
        let out = run("child_that_fails_in_the_timer");
        let said = String::from_utf8_lossy(&out.stdout);
        assert!(said.contains(READY), "{out:?}");
        assert!(!said.contains(NOTED), "{out:?}");
        assert_eq!(out.status.code(), Some(1), "{out:?}");
    }

    /// Not null, but no handle of anything.
    fn no_event() -> *mut c_void {
        std::ptr::without_provenance_mut(0x7FFF_FFF0)
    }

    /// Does nothing unless the test below starts it as a program of its own.
    #[test]
    fn child_that_cannot_wake_the_timer() {
        if std::env::var_os(CHILD).is_none() {
            return;
        }
        keeper_that_runs();
        ENDS.store(no_event(), Ordering::Relaxed);
        println!("{READY}");
        end_with(|| println!("{NOTED}"));
    }

    #[test]
    fn nothing_is_noted_if_the_timer_cannot_be_woken() {
        let out = run("child_that_cannot_wake_the_timer");
        let said = String::from_utf8_lossy(&out.stdout);
        assert!(said.contains(READY), "{out:?}");
        assert!(!said.contains(NOTED), "{out:?}");
        assert_eq!(out.status.code(), Some(1), "{out:?}");
    }

    /// Does nothing unless the test below starts it as a program of its own.
    #[test]
    fn child_whose_wait_fails() {
        if std::env::var_os(CHILD).is_none() {
            return;
        }
        // SAFETY: Windows refuses a handle of nothing.
        assert_eq!(unsafe { end_after_a_while(no_event()) }, 0);
        assert!(ENDS.load(Ordering::Relaxed).is_null());
        println!("{NOTED}");
    }

    #[test]
    fn a_failed_wait_turns_off_the_noting() {
        let out = run("child_whose_wait_fails");
        let said = String::from_utf8_lossy(&out.stdout);
        assert!(said.contains(NOTED), "{out:?}");
        assert_eq!(out.status.code(), Some(0), "{out:?}");
    }

    #[test]
    fn a_thread_that_is_slow_to_begin_is_no_failure() {
        let began = new_event().unwrap();
        // Not set, so the time runs out.
        assert!(wait_to_begin(began, 10).is_ok());
        // SAFETY: ours, and never closed.
        assert_ne!(unsafe { SetEvent(began) }, 0);
        assert!(wait_to_begin(began, 10).is_ok());
    }

    /// Where the child below keeps its log.
    const LOG_FOLDER: &str = "FASTVAULT_TEST_EXIT_LOG";
    /// Says that the thread that keeps the time had ended before the error.
    const KEEPER_GONE: &str = "the timer has ended";

    /// Called by Windows within `ExitProcess`, after it has ended the other
    /// threads.
    unsafe extern "system" fn fails_as_the_process_ends(_: *const c_void) {
        let keeper = KEEPER.load(Ordering::Relaxed);
        // SAFETY: never closed.
        if unsafe { WaitForSingleObject(keeper, 0) } == WAIT_OBJECT_0 {
            // Not through `println`, whose lock a thread that is gone may hold.
            let mut written = 0;
            // SAFETY: the text and the count live through the call, and the
            // handle is the one of this process.
            unsafe {
                WriteFile(
                    GetStdHandle(STD_OUTPUT_HANDLE),
                    KEEPER_GONE.as_ptr(),
                    KEEPER_GONE.len() as u32,
                    &mut written,
                    null_mut(),
                )
            };
        }
        // SAFETY: none, this is the error.
        unsafe { std::ptr::without_provenance_mut::<u8>(8).write_volatile(1) };
    }

    /// Does nothing unless the test below starts it as a program of its own.
    #[test]
    fn child_that_fails_as_the_process_ends() {
        if std::env::var_os(CHILD).is_none() {
            return;
        }
        let folder = std::env::var_os(LOG_FOLDER).unwrap();
        protect().unwrap();
        assert!(
            start_log(Path::new(&folder), "9.8.7"),
            "the log did not start: is this process elevated, or the folder not on a local disk?"
        );
        // So that only the end of that thread keeps the error from the log.
        assert!(!ENDS.load(Ordering::Relaxed).is_null());
        // SAFETY: the function stays for as long as the program runs.
        let slot = unsafe { FlsAlloc(Some(fails_as_the_process_ends)) };
        assert_ne!(slot, FLS_OUT_OF_INDEXES);
        // Windows calls the function only for a value that is not null.
        // SAFETY: the value is never read through.
        let set = unsafe { FlsSetValue(slot, std::ptr::without_provenance(8)) };
        assert_ne!(set, 0);
        println!("{READY}");
        // SAFETY: ends this program, which is here for that.
        unsafe { ExitProcess(0) };
    }

    #[test]
    fn an_error_while_the_process_ends_is_not_noted() {
        // Next to the test program, so below the folder of the build.
        let folder = std::env::current_exe()
            .unwrap()
            .with_file_name("log-at-exit");
        let _ = std::fs::remove_dir_all(&folder);
        let out = as_program("child_that_fails_as_the_process_ends")
            .env(LOG_FOLDER, &folder)
            .output()
            .unwrap();
        let said = String::from_utf8_lossy(&out.stdout);
        assert!(said.contains(READY), "{out:?}");
        assert!(said.contains(KEEPER_GONE), "{out:?}");
        // What `die` gives, and not the 0 of `ExitProcess`.
        assert_eq!(out.status.code(), Some(1), "{out:?}");
        let log = std::fs::read_to_string(folder.join("Logs/errors.log")).unwrap();
        assert!(!log.contains("kind=crash"), "{log}");
    }
}
