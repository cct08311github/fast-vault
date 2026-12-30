//! Works FastVault.exe as a person would: keyboard input to its window, and a
//! look at what can be seen from outside (its edit controls, the clipboard,
//! its files).

use std::fs::{File, OpenOptions};
use std::io::{Read, Write};
use std::os::windows::fs::{MetadataExt, OpenOptionsExt};
use std::os::windows::io::AsRawHandle;
use std::path::{Path, PathBuf};
use std::sync::Mutex;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant};

use sha2::{Digest, Sha256};
use vault_core::kdf::CompositeKey;
use vault_core::random::{Random, SystemRandom};
use vault_core::vault::Vault;
use windows::Win32::Foundation::*;
use windows::Win32::Security::Authorization::ConvertStringSidToSidW;
use windows::Win32::Security::*;
use windows::Win32::Storage::FileSystem::{
    BY_HANDLE_FILE_INFORMATION, FILE_ATTRIBUTE_REPARSE_POINT, FILE_FLAG_BACKUP_SEMANTICS,
    FILE_FLAG_OPEN_REPARSE_POINT, FILE_SHARE_READ, FILE_SHARE_WRITE, GetFileInformationByHandle,
};
use windows::Win32::System::Console::SetConsoleCtrlHandler;
use windows::Win32::System::DataExchange::*;
use windows::Win32::System::Memory::{GMEM_MOVEABLE, GlobalAlloc, GlobalLock, GlobalUnlock};
use windows::Win32::System::SystemInformation::{GetSystemDirectoryW, GetTickCount64};
use windows::Win32::System::Threading::*;
use windows::Win32::UI::Input::KeyboardAndMouse::*;
use windows::Win32::UI::Shell::{FOLDERID_LocalAppData, KF_FLAG_DEFAULT, SHGetKnownFolderPath};
use windows::Win32::UI::WindowsAndMessaging::*;
use windows::core::{BOOL, HSTRING, PWSTR, w};

use crate::observations::{self, SaveProblem, TestFolder};

const CF_UNICODETEXT: u32 = 13;
const MARKER: &str = "machine-check.marker";

pub struct Args {
    pub words: Vec<String>,
    options: Vec<(String, String)>,
    /// Breaks what is checked, to see that the check can fail.
    pub sabotage: bool,
}

/// Start FastVault with the rights of this program, for where they cannot be
/// lowered, such as Wine. The checks then say what rights it had.
pub static AS_IS: AtomicBool = AtomicBool::new(false);

impl Args {
    pub fn parse(mut all: impl Iterator<Item = String>) -> Result<Self, String> {
        let mut args = Self {
            words: Vec::new(),
            options: Vec::new(),
            sabotage: false,
        };
        while let Some(a) = all.next() {
            match a.strip_prefix("--") {
                Some("sabotage") => args.sabotage = true,
                Some("as-is") => AS_IS.store(true, Ordering::Relaxed),
                Some(name) => {
                    if !matches!(
                        name,
                        "dir"
                            | "ack-dir"
                            | "exe"
                            | "out"
                            | "detach"
                            | "attach"
                            | "target"
                            | "seconds"
                    ) || args.get(name).is_some()
                    {
                        return Err(crate::USAGE.into());
                    }
                    let value = all
                        .next()
                        .filter(|v| !v.starts_with("--") && !v.trim().is_empty())
                        .ok_or(format!("--{name} 少了值"))?;
                    args.options.push((name.into(), value));
                }
                None => args.words.push(a),
            }
        }
        let count = match args.words.first().map(String::as_str) {
            Some("lock" | "start" | "power") => 2,
            _ => 1,
        };
        if args.words.len() != count {
            return Err(crate::USAGE.into());
        }
        Ok(args)
    }

    pub fn get(&self, name: &str) -> Option<&str> {
        let found = self.options.iter().find(|o| o.0 == name);
        found.map(|o| o.1.as_str())
    }

    /// Next to this program unless said otherwise.
    fn beside(&self, option: &str, name: &str) -> Result<PathBuf, String> {
        if let Some(path) = self.get(option) {
            return std::path::absolute(path).map_err(|e| e.kind().to_string());
        }
        let me = std::env::current_exe().map_err(|e| e.kind().to_string())?;
        Ok(me.with_file_name(name))
    }

    pub fn exe(&self) -> Result<PathBuf, String> {
        let exe = self.beside("exe", "FastVault.exe")?;
        match exe.is_file() {
            true => Ok(exe),
            false => Err("找不到 FastVault.exe，用 --exe 指定".into()),
        }
    }

    pub fn out(&self) -> Result<PathBuf, String> {
        self.beside("out", "machine-check-results")
    }
}

pub fn win(e: windows::core::Error) -> String {
    format!("Windows 錯誤 0x{:08X}", e.code().0)
}

pub fn pause(ms: u64) {
    std::thread::sleep(Duration::from_millis(ms));
}

pub fn ticks() -> u64 {
    // SAFETY: takes nothing and cannot fail.
    unsafe { GetTickCount64() }
}

/// Tries until something is so.
pub fn wait(seconds: u64, mut so: impl FnMut() -> bool) -> bool {
    let start = Instant::now();
    loop {
        if so() {
            return true;
        }
        if start.elapsed() > Duration::from_secs(seconds) {
            return false;
        }
        pause(100);
    }
}

pub fn file_hash(path: &Path) -> Option<[u8; 32]> {
    std::fs::read(path).ok().map(|b| Sha256::digest(b).into())
}

pub fn system_tool(name: &str) -> Result<PathBuf, String> {
    let mut buf = [0u16; 32768];
    // SAFETY: the slice includes the full capacity of the buffer.
    let n = unsafe { GetSystemDirectoryW(Some(&mut buf)) } as usize;
    if n == 0 || n >= buf.len() {
        return Err("無法確認系統工具位置".into());
    }
    Ok(
        PathBuf::from(String::from_utf16(&buf[..n]).map_err(|_| "無法確認系統工具位置")?)
            .join(name),
    )
}

pub fn hold_dir(path: &Path) -> Result<File, String> {
    let dir = OpenOptions::new()
        .read(true)
        .custom_flags(FILE_FLAG_OPEN_REPARSE_POINT.0 | FILE_FLAG_BACKUP_SEMANTICS.0)
        .share_mode(FILE_SHARE_READ.0 | FILE_SHARE_WRITE.0)
        .open(path)
        .map_err(|e| e.kind().to_string())?;
    let info = dir.metadata().map_err(|e| e.kind().to_string())?;
    if !info.is_dir() || info.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT.0 != 0 {
        return Err("不能使用連結或轉接點".into());
    }
    Ok(dir)
}

pub fn directory_id(dir: &File) -> Result<(u32, u64), String> {
    let mut info = BY_HANDLE_FILE_INFORMATION::default();
    // SAFETY: the file handle remains open and Windows fills one structure.
    unsafe { GetFileInformationByHandle(HANDLE(dir.as_raw_handle()), &mut info) }.map_err(win)?;
    let index = u64::from(info.nFileIndexHigh) << 32 | u64::from(info.nFileIndexLow);
    if index == 0 || info.dwVolumeSerialNumber == 0 {
        return Err("無法識別磁碟及資料夾".into());
    }
    Ok((info.dwVolumeSerialNumber, index))
}

pub fn read_plain(path: &Path, limit: u64) -> Result<Vec<u8>, String> {
    read_checked(path, limit, false)
}

/// Status can be requested while a log is being appended to. Read only
/// the prefix present when this handle was opened, without denying writes.
pub fn read_appending(path: &Path, limit: u64) -> Result<Vec<u8>, String> {
    read_checked(path, limit, true)
}

fn read_checked(path: &Path, limit: u64, appending: bool) -> Result<Vec<u8>, String> {
    let share = if appending {
        FILE_SHARE_READ.0 | FILE_SHARE_WRITE.0
    } else {
        FILE_SHARE_READ.0
    };
    let file = OpenOptions::new()
        .read(true)
        .custom_flags(FILE_FLAG_OPEN_REPARSE_POINT.0)
        .share_mode(share)
        .open(path)
        .map_err(|e| e.kind().to_string())?;
    let info = file.metadata().map_err(|e| e.kind().to_string())?;
    if !info.is_file()
        || info.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT.0 != 0
        || info.len() > limit
    {
        return Err("不能核對測試檔".into());
    }
    let mut bytes = Vec::new();
    let size = if appending {
        info.len()
    } else {
        limit.saturating_add(1)
    };
    file.take(size)
        .read_to_end(&mut bytes)
        .map_err(|e| e.kind().to_string())?;
    if bytes.len() as u64 != info.len() {
        return Err("讀取期間檔案已變動".into());
    }
    Ok(bytes)
}

#[test]
fn a_status_reader_coexists_with_a_writer_and_still_checks_the_limit() {
    let path = std::env::current_exe()
        .unwrap()
        .with_file_name(made_up("log-test"));
    let mut writer = OpenOptions::new()
        .create_new(true)
        .append(true)
        .open(&path)
        .unwrap();
    writer.write_all(b"0\n").unwrap();
    assert!(read_plain(&path, 16).is_err());
    assert_eq!(read_appending(&path, 16).unwrap(), b"0\n");
    writer.write_all(b"1\n").unwrap();
    assert!(read_appending(&path, 3).is_err());
    assert_eq!(read_appending(&path, 4).unwrap(), b"0\n1\n");
    drop(writer);
    std::fs::remove_file(path).unwrap();
}

pub fn checked_hash(path: &Path) -> Result<[u8; 32], String> {
    Ok(Sha256::digest(read_plain(path, vault_store::MAX_FILE)?).into())
}

pub fn time_ms() -> Result<u64, String> {
    let elapsed = std::time::UNIX_EPOCH
        .elapsed()
        .map_err(|_| "無法確認系統時間")?;
    elapsed
        .as_millis()
        .try_into()
        .map_err(|_| "無法確認系統時間".into())
}

/// Letters and digits that nothing else on the computer holds.
pub fn made_up(prefix: &str) -> String {
    const SET: &[u8] = b"ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnpqrstuvwxyz23456789";
    let mut bytes = [0u8; 20];
    SystemRandom.fill(&mut bytes).expect("random numbers");
    let tail = bytes.map(|b| char::from(SET[usize::from(b) % SET.len()]));
    format!("{prefix}-{}", String::from_iter(tail))
}

// ----- What is to be taken away at the end -----

struct Made {
    /// Only a verified folder can be handed to cleanup.
    root: TestFolder<(PathBuf, (u32, u64))>,
    /// FastVault processes this program started, as numbers.
    running: Vec<usize>,
    clipboard: bool,
}

static MADE: Mutex<Made> = Mutex::new(Made {
    root: TestFolder::Unused,
    running: Vec::new(),
    clipboard: false,
});

fn made() -> std::sync::MutexGuard<'static, Made> {
    MADE.lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
}

pub fn clean_up() {
    finish(true);
}

fn finish(close_handles: bool) {
    let mut made = made();
    let folder = made.root.take_verified();
    // A normal launch error carries this warning back to the caller. A
    // console interruption or panic may never return there.
    if !close_handles && let Err(why) = &folder {
        let _ = writeln!(std::io::stderr(), "注意：{why}");
    }
    for process in made.running.drain(..) {
        // SAFETY: a handle of a process started here and still open.
        unsafe {
            let process = HANDLE(process as *mut _);
            let _ = TerminateProcess(process, 1);
            WaitForSingleObject(process, 5000);
            // A console signal can run while the main thread is waiting on
            // this handle. In that case let process exit close it instead.
            if close_handles {
                let _ = CloseHandle(process);
            }
        }
    }
    if let Ok(Some((root, id))) = folder {
        let gone = !any_fastvault()
            && wait(10, || {
                hold_dir(&root).and_then(|d| directory_id(&d)).ok() == Some(id)
                    && std::fs::remove_dir_all(&root).is_ok()
            });
        if !gone {
            println!("注意：無法安全清理測試資料夾，請保留現場核對。");
        }
    }
    if std::mem::take(&mut made.clipboard) {
        empty_clipboard();
    }
}

unsafe extern "system" fn on_ctrl(_: u32) -> BOOL {
    finish(false);
    false.into()
}

/// Also after a panic, which in a release build runs no destructor.
pub fn clean_up_on_the_way_out() {
    let before = std::panic::take_hook();
    std::panic::set_hook(Box::new(move |about| {
        before(about);
        finish(false);
    }));
    // SAFETY: the function stays for as long as the program runs.
    let _ = unsafe { SetConsoleCtrlHandler(Some(on_ctrl), true) };
}

// ----- The vault folder -----

pub fn vault_folder() -> Result<PathBuf, String> {
    Ok(known_folder(&FOLDERID_LocalAppData, None)?.join("FastVault"))
}

pub fn known_folder(id: &windows::core::GUID, token: Option<HANDLE>) -> Result<PathBuf, String> {
    // SAFETY: the text is freed after it has been copied.
    unsafe {
        let text = SHGetKnownFolderPath(id, KF_FLAG_DEFAULT, token);
        let text = text.map_err(win)?;
        let path = PathBuf::from(text.to_hstring().to_os_string());
        windows::Win32::System::Com::CoTaskMemFree(Some(text.0.cast()));
        Ok(path)
    }
}

fn any_fastvault() -> bool {
    // SAFETY: static texts.
    unsafe { FindWindowW(w!("FastVault"), None).is_ok() }
}

/// Stops unless there is no vault here: one that is there is never touched.
pub fn claim_folder() -> Result<PathBuf, String> {
    let root = vault_folder()?;
    if root.try_exists().map_err(|e| e.kind().to_string())? {
        return Err(
            "%LOCALAPPDATA%\\FastVault 已經存在，停止。不動既有的保險箱；請改用沒有用過 FastVault 的帳號。"
                .into(),
        );
    }
    if any_fastvault() {
        return Err("已有 FastVault 在執行，請先關閉".into());
    }
    Ok(root)
}

/// Leaves the folder for a later run of this program.
pub fn keep_folder(secret: &str) -> Result<(), String> {
    let TestFolder::Verified((root, id)) = made().root.clone() else {
        return Err("沒有可以保留的資料夾".into());
    };
    let dir = hold_dir(&root)?;
    if directory_id(&dir)? != id {
        return Err("測試資料夾已變動".into());
    }
    let mut marker = File::create_new(root.join(MARKER)).map_err(|e| e.kind().to_string())?;
    let now = time_ms()?;
    writeln!(marker, "{} {} {now} {secret}", id.0, id.1)
        .and_then(|()| marker.sync_all())
        .map_err(|e| e.kind().to_string())?;
    made().root = TestFolder::Unused;
    Ok(())
}

/// The folder an earlier run of this program kept, and its master password.
pub fn kept_folder() -> Result<(PathBuf, String, u64), String> {
    let root = vault_folder()?;
    let id = directory_id(&hold_dir(&root)?)?;
    let invalid = "無法確認先前建立的測試保險箱";
    let data = read_plain(&root.join(MARKER), 128)?;
    let text = std::str::from_utf8(&data).map_err(|_| invalid)?;
    let fields: Vec<_> = text.split_whitespace().collect();
    let [volume, index, prepared, secret] = fields.as_slice() else {
        return Err(invalid.into());
    };
    if any_fastvault()
        || volume.parse().ok() != Some(id.0)
        || index.parse().ok() != Some(id.1)
        || !secret
            .strip_prefix("master-")
            .is_some_and(|s| s.len() == 20 && s.bytes().all(|b| b.is_ascii_alphanumeric()))
    {
        return Err(invalid.into());
    }
    Ok((root, secret.to_string(), crate::checks::positive(prepared)?))
}

pub fn drop_folder(root: PathBuf) -> Result<(), String> {
    let id = directory_id(&hold_dir(&root)?)?;
    made().root = TestFolder::Verified((root, id));
    Ok(())
}

// ----- Tokens -----

struct Own(HANDLE);

impl Drop for Own {
    fn drop(&mut self) {
        // SAFETY: opened here and closed nowhere else.
        let _ = unsafe { CloseHandle(self.0) };
    }
}

fn token_of(process: HANDLE, rights: TOKEN_ACCESS_MASK) -> windows::core::Result<Own> {
    let mut token = HANDLE::default();
    // SAFETY: Windows fills in the handle.
    unsafe { OpenProcessToken(process, rights, &mut token)? };
    Ok(Own(token))
}

fn about<T: Default>(token: &Own, class: TOKEN_INFORMATION_CLASS) -> windows::core::Result<T> {
    let mut value = T::default();
    let size = size_of::<T>() as u32;
    let mut got = 0;
    // SAFETY: a value of the stated size.
    unsafe {
        let at = (&raw mut value).cast();
        GetTokenInformation(token.0, class, Some(at), size, &mut got)?;
    }
    Ok(value)
}

fn elevation(process: HANDLE) -> Result<(bool, i32), String> {
    let token = token_of(process, TOKEN_QUERY).map_err(win)?;
    let elevated: u32 = about(&token, TokenElevation).map_err(win)?;
    // Wine may not answer this one.
    let kind: i32 = about(&token, TokenElevationType).unwrap_or(0);
    Ok((elevated != 0, kind))
}

pub fn elevated() -> bool {
    // SAFETY: the pseudo handle of this process.
    elevation(unsafe { GetCurrentProcess() }).is_ok_and(|e| e.0)
}

/// Lets an administrator read the memory of a process that limits access to it.
pub fn debug_privilege() -> Result<(), String> {
    // SAFETY: a static name, locals, and the pseudo handle of this process.
    unsafe {
        let token = token_of(GetCurrentProcess(), TOKEN_ADJUST_PRIVILEGES).map_err(win)?;
        let mut new = TOKEN_PRIVILEGES {
            PrivilegeCount: 1,
            ..Default::default()
        };
        LookupPrivilegeValueW(None, w!("SeDebugPrivilege"), &mut new.Privileges[0].Luid)
            .map_err(win)?;
        new.Privileges[0].Attributes = SE_PRIVILEGE_ENABLED;
        AdjustTokenPrivileges(token.0, false, Some(&new), 0, None, None).map_err(win)?;
        match GetLastError() {
            ERROR_SUCCESS => Ok(()),
            _ => Err("沒有 SeDebugPrivilege，請以系統管理員執行".into()),
        }
    }
}

fn same_user(token: &Own) -> Result<(), String> {
    let mut a = [0u64; 32];
    let mut b = [0u64; 32];
    // SAFETY: both aligned TOKEN_USER buffers keep their SIDs alive through EqualSid.
    unsafe {
        let current = token_of(GetCurrentProcess(), TOKEN_QUERY).map_err(win)?;
        for (handle, buf) in [(&current, &mut a), (token, &mut b)] {
            let mut got = 0;
            GetTokenInformation(
                handle.0,
                TokenUser,
                Some(buf.as_mut_ptr().cast()),
                size_of_val(buf) as u32,
                &mut got,
            )
            .map_err(win)?;
        }
        let sid = |buf: &[u64; 32]| (*buf.as_ptr().cast::<TOKEN_USER>()).User.Sid;
        EqualSid(sid(&a), sid(&b)).map_err(|_| "桌面與驗收工具的使用者不同")?;
        if about::<u32>(&current, TokenSessionId).map_err(win)?
            != about::<u32>(token, TokenSessionId).map_err(win)?
        {
            return Err("無法確認相同桌面工作階段".into());
        }
    }
    Ok(())
}

fn shell_token(split: bool) -> Result<Own, String> {
    // SAFETY: locals; the handles are closed again.
    unsafe {
        let mut pid = 0;
        GetWindowThreadProcessId(GetShellWindow(), Some(&mut pid));
        let shell = Own(OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, false, pid).map_err(win)?);
        let rights = if split {
            TOKEN_DUPLICATE | TOKEN_QUERY
        } else {
            TOKEN_QUERY
        };
        let token = token_of(shell.0, rights).map_err(win)?;
        same_user(&token)?;
        if !split {
            return restricted_token().map_err(|e| lowering(&e));
        }
        let mut copy = HANDLE::default();
        DuplicateTokenEx(
            token.0,
            TOKEN_ALL_ACCESS,
            None,
            SecurityImpersonation,
            TokenPrimary,
            &mut copy,
        )
        .map_err(win)?;
        Ok(Own(copy))
    }
}

/// For an account that is raised without UAC, such as the built-in
/// administrator: the same user without the group of administrators, at medium
/// integrity.
fn restricted_token() -> windows::core::Result<Own> {
    // SAFETY: locals that outlive the calls; the SID and the handles are ours.
    unsafe {
        let own = token_of(GetCurrentProcess(), TOKEN_ALL_ACCESS)?;
        let mut less = HANDLE::default();
        CreateRestrictedToken(own.0, LUA_TOKEN, None, None, None, &mut less)?;
        let less = Own(less);
        let mut sid = PSID::default();
        ConvertStringSidToSidW(w!("S-1-16-8192"), &mut sid)?;
        let label = TOKEN_MANDATORY_LABEL {
            Label: SID_AND_ATTRIBUTES {
                Sid: sid,
                Attributes: 0x20, // SE_GROUP_INTEGRITY
            },
        };
        let size = size_of::<TOKEN_MANDATORY_LABEL>() as u32 + GetLengthSid(sid);
        let result =
            SetTokenInformation(less.0, TokenIntegrityLevel, (&raw const label).cast(), size);
        let _ = LocalFree(Some(HLOCAL(sid.0)));
        result?;
        // The default rights of a raised token are for administrators, which
        // would keep the new process from its own objects.
        let mut user = [0u64; 32];
        let mut got = 0;
        let room = size_of_val(&user) as u32;
        let at = user.as_mut_ptr().cast();
        GetTokenInformation(own.0, TokenUser, Some(at), room, &mut got)?;
        let user = (*user.as_ptr().cast::<TOKEN_USER>()).User.Sid;
        let mut list = [0u64; 64];
        let acl = list.as_mut_ptr().cast::<ACL>();
        InitializeAcl(acl, size_of_val(&list) as u32, ACL_REVISION)?;
        AddAccessAllowedAce(acl, ACL_REVISION, GENERIC_ALL.0, user)?;
        let rights = TOKEN_DEFAULT_DACL { DefaultDacl: acl };
        let size = size_of::<TOKEN_DEFAULT_DACL>() as u32;
        SetTokenInformation(less.0, TokenDefaultDacl, (&raw const rights).cast(), size)?;
        Ok(less)
    }
}

// ----- The program -----

pub struct Vaulted {
    pub process: HANDLE,
    pub pid: u32,
    pub hwnd: HWND,
    /// From the start until the window answered.
    pub ready: Duration,
}

fn lowering(e: &windows::core::Error) -> String {
    format!("沒辦法用一般權限啟動 FastVault，{}", win(e.clone()))
}

/// Starts FastVault with the rights of an ordinary program.
fn create_process(exe: &Path) -> Result<PROCESS_INFORMATION, String> {
    let name = HSTRING::from(exe.as_os_str());
    let start = STARTUPINFOW {
        cb: size_of::<STARTUPINFOW>() as u32,
        ..Default::default()
    };
    let mut made = PROCESS_INFORMATION::default();
    // SAFETY: the texts and structures outlive the calls.
    unsafe {
        let as_is = AS_IS.load(Ordering::Relaxed);
        let (raised, kind) = if as_is {
            (false, 0)
        } else {
            elevation(GetCurrentProcess())?
        };
        if !raised {
            CreateProcessW(
                &name,
                None::<PWSTR>,
                None,
                None,
                false,
                PROCESS_CREATION_FLAGS(0),
                None,
                None,
                &start,
                &mut made,
            )
            .map_err(win)?;
            return Ok(made);
        }
        // A split account has a desktop that is not raised.
        if kind == 0 {
            return Err("無法確認提權狀態".into());
        }
        let split = kind == TokenElevationTypeFull.0;
        let token = shell_token(split)?;
        same_user(&token)?;
        if known_folder(&FOLDERID_LocalAppData, Some(token.0))?.join("FastVault") != vault_folder()?
        {
            return Err("無法確認桌面使用相同測試資料夾".into());
        }
        if split {
            CreateProcessWithTokenW(
                token.0,
                CREATE_PROCESS_LOGON_FLAGS(0),
                &name,
                None,
                PROCESS_CREATION_FLAGS(0),
                None,
                None,
                &start,
                &mut made,
            )
            .map_err(|e| lowering(&e))?;
        } else {
            CreateProcessAsUserW(
                Some(token.0),
                &name,
                None,
                None,
                None,
                false,
                PROCESS_CREATION_FLAGS(0),
                None,
                None,
                &start,
                &mut made,
            )
            .map_err(|e| lowering(&e))?;
        }
    }
    Ok(made)
}

struct Found {
    pid: u32,
    hwnd: HWND,
}

unsafe extern "system" fn of_process(hwnd: HWND, found: LPARAM) -> BOOL {
    // SAFETY: the pointer is the one given to `EnumWindows`, and the buffer is
    // as long as stated.
    unsafe {
        let found = &mut *(found.0 as *mut Found);
        let mut pid = 0;
        GetWindowThreadProcessId(hwnd, Some(&mut pid));
        if pid == found.pid && class_of(hwnd) == "FastVault" {
            found.hwnd = hwnd;
            return false.into();
        }
    }
    true.into()
}

fn class_of(hwnd: HWND) -> String {
    let mut units = [0u16; 64];
    // SAFETY: the buffer outlives the call.
    let n = unsafe { GetClassNameW(hwnd, &mut units) };
    String::from_utf16_lossy(&units[..usize::try_from(n).unwrap_or(0)])
}

unsafe extern "system" fn visible_edit(hwnd: HWND, found: LPARAM) -> BOOL {
    // SAFETY: the pointer is the one given to `EnumChildWindows`.
    unsafe {
        if IsWindowVisible(hwnd).as_bool() && class_of(hwnd).eq_ignore_ascii_case("Edit") {
            *(found.0 as *mut HWND) = hwnd;
            return false.into();
        }
    }
    true.into()
}

pub fn answers(hwnd: HWND) -> bool {
    let mut result = 0;
    // SAFETY: no pointers but the result.
    let sent = unsafe {
        let result = Some(&raw mut result);
        SendMessageTimeoutW(
            hwnd,
            WM_NULL,
            WPARAM(0),
            LPARAM(0),
            SMTO_ABORTIFHUNG,
            2000,
            result,
        )
    };
    sent.0 != 0
}

pub fn launch(exe: &Path) -> Result<Vaulted, String> {
    let start = Instant::now();
    let info = create_process(exe)?;
    // SAFETY: not needed further.
    let _ = unsafe { CloseHandle(info.hThread) };
    made().running.push(info.hProcess.0 as usize);
    let mut found = Found {
        pid: info.dwProcessId,
        hwnd: HWND::default(),
    };
    let shown = wait(30, || {
        // SAFETY: `found` outlives the call.
        let _ = unsafe { EnumWindows(Some(of_process), LPARAM(&raw mut found as isize)) };
        // SAFETY: a window handle, which may be stale.
        !found.hwnd.is_invalid() && unsafe { IsWindowVisible(found.hwnd) }.as_bool()
    });
    if !shown || !answers(found.hwnd) {
        return Err("FastVault 沒有開出視窗".into());
    }
    Ok(Vaulted {
        process: info.hProcess,
        pid: info.dwProcessId,
        hwnd: found.hwnd,
        ready: start.elapsed(),
    })
}

impl Vaulted {
    /// What Windows says of its rights: raised, kind of elevation.
    pub fn rights(&self) -> Result<(bool, i32), String> {
        elevation(self.process)
    }

    /// Input goes to the window in front, so it has to be this one.
    fn front(&self) -> Result<(), String> {
        for _ in 0..20 {
            // SAFETY: window handles and thread numbers only.
            unsafe {
                let now = GetForegroundWindow();
                if now == self.hwnd {
                    return Ok(());
                }
                let (mine, theirs) = (GetCurrentThreadId(), GetWindowThreadProcessId(now, None));
                let _ = AttachThreadInput(mine, theirs, true);
                let _ = SetForegroundWindow(self.hwnd);
                let _ = BringWindowToTop(self.hwnd);
                let _ = AttachThreadInput(mine, theirs, false);
            }
            pause(200);
        }
        Err("FastVault 的視窗拿不到前景，沒有送出按鍵。要有人登入桌面，且畫面沒有鎖定。".into())
    }

    fn send(&self, inputs: &[INPUT]) -> Result<(), String> {
        self.front()?;
        // SAFETY: structures of the stated size.
        let sent = unsafe { SendInput(inputs, size_of::<INPUT>() as i32) };
        match sent as usize == inputs.len() {
            true => Ok(()),
            false => Err("Windows 沒有收下輸入".into()),
        }
    }

    /// Typed, as one character at a time.
    pub fn text(&self, text: &str) -> Result<(), String> {
        for unit in text.encode_utf16() {
            let key = |flags| keyboard(VIRTUAL_KEY(0), unit, KEYEVENTF_UNICODE | flags);
            self.send(&[key(KEYBD_EVENT_FLAGS(0)), key(KEYEVENTF_KEYUP)])?;
            pause(3);
        }
        pause(150);
        Ok(())
    }

    /// Keys pressed one after another in one go, each with what is held down.
    pub fn keys(&self, keys: &[(&[VIRTUAL_KEY], VIRTUAL_KEY)]) -> Result<(), String> {
        let mut all = Vec::new();
        let key = |k: VIRTUAL_KEY, flags| {
            // SAFETY: a number.
            let scan = unsafe { MapVirtualKeyW(u32::from(k.0), MAPVK_VK_TO_VSC) };
            let extended = match k {
                VK_DOWN | VK_UP => KEYEVENTF_EXTENDEDKEY,
                _ => KEYBD_EVENT_FLAGS(0),
            };
            keyboard(k, scan as u16, flags | extended)
        };
        for (held, pressed) in keys {
            all.extend(held.iter().map(|k| key(*k, KEYBD_EVENT_FLAGS(0))));
            all.push(key(*pressed, KEYBD_EVENT_FLAGS(0)));
            all.push(key(*pressed, KEYEVENTF_KEYUP));
            all.extend(held.iter().map(|k| key(*k, KEYEVENTF_KEYUP)));
        }
        self.send(&all)?;
        pause(300);
        Ok(())
    }

    pub fn key(&self, k: VIRTUAL_KEY) -> Result<(), String> {
        self.keys(&[(&[], k)])
    }

    pub fn ctrl(&self, letter: char) -> Result<(), String> {
        self.keys(&[(&[VK_CONTROL], VIRTUAL_KEY(letter as u16))])
    }

    /// The edit control on show, if any.
    pub fn edit(&self) -> Option<HWND> {
        let mut found = HWND::default();
        // SAFETY: `found` outlives the call.
        let _ = unsafe {
            let at = LPARAM(&raw mut found as isize);
            EnumChildWindows(Some(self.hwnd), Some(visible_edit), at)
        };
        (!found.is_invalid()).then_some(found)
    }

    pub fn edit_text(&self) -> Option<String> {
        let edit = self.edit()?;
        let mut units = [0u16; 300];
        let mut got = 0;
        // SAFETY: the buffer is as long as stated; Windows carries it across.
        unsafe {
            SendMessageTimeoutW(
                edit,
                WM_GETTEXT,
                WPARAM(units.len()),
                LPARAM(units.as_mut_ptr() as isize),
                SMTO_ABORTIFHUNG,
                2000,
                Some(&raw mut got),
            );
        }
        Some(String::from_utf16_lossy(&units[..got.min(units.len())]))
    }

    /// Waits for the gate, types the master password and waits for the vault.
    pub fn unlock(&self, password: &str) -> Result<(), String> {
        pause(1000);
        // Ctrl+Backspace first: what was typed before must not stay.
        for _ in 0..3 {
            self.text("\u{7f}")?;
            self.text(password)?;
            self.key(VK_RETURN)?;
            for _ in 0..20 {
                pause(400);
                if self.try_search()? {
                    return Ok(());
                }
            }
        }
        Err("解不了鎖".into())
    }

    /// Ctrl+F shows the search box, which only an open vault has.
    pub fn try_search(&self) -> Result<bool, String> {
        self.ctrl('F')?;
        Ok(self.edit().is_some())
    }

    /// Selects the only entry that has these words.
    pub fn select(&self, title: &str) -> Result<(), String> {
        if !self.try_search()? {
            return Err("保險箱沒有開著".into());
        }
        self.ctrl('A')?;
        self.text(title)?;
        if self.edit_text().as_deref() != Some(title) {
            return Err("搜尋框沒有收到文字".into());
        }
        self.key(VK_DOWN)
    }

    pub fn exited(&self) -> bool {
        self.exit_status() == Some(true)
    }

    pub fn exit_status(&self) -> Option<bool> {
        // SAFETY: our own process handle, still held until close.
        match unsafe { WaitForSingleObject(self.process, 0) } {
            WAIT_OBJECT_0 => Some(true),
            WAIT_TIMEOUT => Some(false),
            _ => None,
        }
    }

    pub fn close(self) -> Result<(), String> {
        // SAFETY: no pointers are passed.
        unsafe { PostMessageW(Some(self.hwnd), WM_CLOSE, WPARAM(0), LPARAM(0)) }.map_err(win)?;
        // SAFETY: our own handle of the process.
        let ended = unsafe { WaitForSingleObject(self.process, 20_000) } == WAIT_OBJECT_0;
        if !ended {
            return Err("FastVault 沒有結束".into());
        }
        made().running.retain(|p| *p != self.process.0 as usize);
        // SAFETY: ours and not used after this.
        let _ = unsafe { CloseHandle(self.process) };
        Ok(())
    }
}

fn keyboard(vk: VIRTUAL_KEY, scan: u16, flags: KEYBD_EVENT_FLAGS) -> INPUT {
    INPUT {
        r#type: INPUT_KEYBOARD,
        Anonymous: INPUT_0 {
            ki: KEYBDINPUT {
                wVk: vk,
                wScan: scan,
                dwFlags: flags,
                ..Default::default()
            },
        },
    }
}

// ----- The clipboard -----

fn open_clipboard() -> bool {
    // SAFETY: no window of ours is needed to read or to empty.
    wait(3, || unsafe { OpenClipboard(None) }.is_ok())
}

pub fn clipboard_text() -> Option<String> {
    read_clipboard().ok().flatten()
}

pub fn read_clipboard() -> Result<Option<String>, String> {
    if !open_clipboard() {
        return Err("剪貼簿打不開".into());
    }
    // SAFETY: the clipboard is open; no more is read than the block holds.
    unsafe {
        SetLastError(ERROR_SUCCESS);
        if CountClipboardFormats() == 0 {
            let empty = GetLastError() == ERROR_SUCCESS;
            CloseClipboard().map_err(win)?;
            return empty
                .then_some(None)
                .ok_or_else(|| "無法確認剪貼簿為空".into());
        }
        let text = GetClipboardData(CF_UNICODETEXT).ok().and_then(|block| {
            let block = HGLOBAL(block.0);
            let size = windows::Win32::System::Memory::GlobalSize(block) / 2;
            let at = GlobalLock(block).cast::<u16>();
            if at.is_null() {
                return None;
            }
            let units = std::slice::from_raw_parts(at, size);
            let text = units
                .iter()
                .position(|u| *u == 0)
                .and_then(|n| String::from_utf16(&units[..n]).ok());
            let _ = GlobalUnlock(block);
            text
        });
        CloseClipboard().map_err(win)?;
        text.map(Some).ok_or_else(|| "無法核對剪貼簿內容".into())
    }
}

pub fn empty_clipboard() {
    if open_clipboard() {
        // SAFETY: the clipboard is open.
        unsafe {
            let _ = EmptyClipboard();
            let _ = CloseClipboard();
        }
    }
}

/// An unmarked text of our own.
pub fn put_clipboard(text: &str) -> Result<(), String> {
    let units: Vec<u16> = text.encode_utf16().chain([0]).collect();
    if !open_clipboard() {
        return Err("剪貼簿打不開".into());
    }
    // SAFETY: the clipboard is open; the block is as long as what is written,
    // and the clipboard takes it.
    let done = unsafe {
        let done = (|| {
            EmptyClipboard()?;
            let block = GlobalAlloc(GMEM_MOVEABLE, units.len() * 2)?;
            let at = GlobalLock(block).cast::<u16>();
            if at.is_null() {
                let err = windows::core::Error::from_thread();
                let _ = GlobalFree(Some(block));
                return Err(err);
            }
            std::ptr::copy_nonoverlapping(units.as_ptr(), at, units.len());
            let _ = GlobalUnlock(block);
            if let Err(e) = SetClipboardData(CF_UNICODETEXT, Some(HANDLE(block.0))) {
                let _ = GlobalFree(Some(block));
                return Err(e);
            }
            Ok::<(), windows::core::Error>(())
        })();
        let _ = CloseClipboard();
        done
    };
    made().clipboard = true;
    done.map_err(win)
}

// ----- A vault made by hand -----

pub struct Entry {
    pub title: String,
    pub user: String,
    pub password: String,
}

impl Entry {
    pub fn made_up() -> Self {
        Self {
            title: made_up("title"),
            user: made_up("user"),
            password: made_up("pw"),
        }
    }
}

pub struct Trial {
    pub root: PathBuf,
    pub master: String,
    pub code: String,
    pub app: Vaulted,
}

fn has_recovery(root: &Path) -> bool {
    let periods = std::fs::read_dir(root.join("backups"))
        .into_iter()
        .flatten();
    periods.flatten().any(|period| {
        let files = std::fs::read_dir(period.path()).into_iter().flatten();
        files.flatten().any(|f| {
            let name = f.file_name().to_string_lossy().into_owned();
            name.starts_with("recovery-") && name.ends_with(".kdbx")
        })
    })
}

/// Waits until the vault file is another one than `before`.
fn saved(root: &Path, before: Option<[u8; 32]>) -> Result<(), SaveProblem> {
    let main = root.join("vault.kdbx");
    let mut after = None;
    wait(60, || {
        after = file_hash(&main);
        after.is_some() && after != before
    });
    pause(2000);
    observations::saved(before, after)
}

/// Makes a vault through the window of the program, with a recovery code.
pub fn new_vault(exe: &Path) -> Result<Trial, String> {
    let root = claim_folder()?;
    let master = made_up("master");
    made().root = TestFolder::Starting;
    let app = launch(exe)
        .and_then(|app| {
            drop_folder(root.clone())?;
            Ok(app)
        })
        .map_err(|why| format!("{why}。{}", observations::CHECK_FOLDER))?;
    pause(1500);
    made().clipboard = true;
    app.text(&master)?;
    // Past the three buttons under the box.
    for _ in 0..4 {
        app.key(VK_TAB)?;
    }
    app.text(&master)?;
    app.key(VK_RETURN)?;
    if !wait(90, || has_recovery(&root)) {
        return Err("建立保險箱後沒有出現復原碼".into());
    }
    pause(2000);
    // Back from the box to the button that copies the code.
    app.keys(&[(&[VK_SHIFT], VK_TAB)])?;
    app.key(VK_SPACE)?;
    let code = clipboard_text().unwrap_or_default();
    if vault_core::recovery_code::parse(&code).is_err() || !code.is_ascii() {
        return Err("沒有從畫面上的按鈕複製到復原碼".into());
    }
    let before = file_hash(&root.join("vault.kdbx"));
    app.key(VK_TAB)?;
    app.text(&code[code.len() - 9..])?;
    app.key(VK_RETURN)?;
    if let Err(error) = saved(&root, before) {
        return Err(match error {
            SaveProblem::Failed(_) => "復原碼沒有生效".into(),
            SaveProblem::Unverified(why) => why,
        });
    }
    Ok(Trial {
        root,
        master,
        code,
        app,
    })
}

impl Trial {
    pub fn add(&self, entry: &Entry) -> Result<(), SaveProblem> {
        let before = file_hash(&self.root.join("vault.kdbx"));
        self.app.ctrl('N')?;
        self.app.text(&entry.title)?;
        if self.app.edit_text().as_deref() != Some(&entry.title) {
            return Err(SaveProblem::Unverified("名稱欄沒有收到文字".into()));
        }
        self.app.key(VK_TAB)?;
        self.app.text(&entry.user)?;
        self.app.key(VK_TAB)?;
        self.app.text(&entry.password)?;
        self.app.ctrl('S')?;
        saved(&self.root, before)
    }

    /// Writes the settings the program reads at its start, and starts it anew.
    pub fn restart(self, exe: &Path, settings: &str) -> Result<Self, String> {
        let Self {
            root,
            master,
            code,
            app,
        } = self;
        app.close()?;
        std::fs::write(root.join("settings.txt"), settings).map_err(|e| e.kind().to_string())?;
        let app = launch(exe)?;
        app.unlock(&master)?;
        Ok(Self {
            root,
            master,
            code,
            app,
        })
    }

    /// The entries the vault file holds, read by ourselves: title and password.
    pub fn stored(&self) -> Result<Vec<(String, String)>, SaveProblem> {
        read_entries(&self.root.join("vault.kdbx"), &self.master)
    }
}

pub fn stored(path: &Path, master: &str) -> Result<Vec<(String, String)>, String> {
    read_entries(path, master).map_err(String::from)
}

fn read_entries(path: &Path, master: &str) -> Result<Vec<(String, String)>, SaveProblem> {
    let file = observations::saved_file(std::fs::read(path))?;
    let (vault, _) = Vault::unlock(
        &file,
        &CompositeKey::from_password(master),
        None,
        8 << 30,
        0,
        &mut SystemRandom,
    )
    .map_err(|error| match error {
        vault_core::error::Error::Random => SaveProblem::Unverified("系統亂數無法使用".into()),
        _ => SaveProblem::Failed("保險箱檔打不開"),
    })?;
    let entries = vault.entries().into_iter().map(|e| {
        let password = vault.field(&e.id, "Password").unwrap_or_default();
        (e.title.to_string(), password.to_string())
    });
    Ok(entries.collect())
}

/// Lines of the log that tell of an error, and whether the log runs at all.
/// Read after the program has ended, or while it runs: it locks only `running`.
pub fn log_of(root: &Path) -> (bool, Vec<String>) {
    read_log(root).unwrap_or_else(|why| (false, vec![why]))
}

pub fn read_log(root: &Path) -> Result<(bool, Vec<String>), String> {
    let logs = root.join("Logs");
    let text = match std::fs::read_to_string(logs.join("errors.log")) {
        Ok(text) => text,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => String::new(),
        Err(_) => return Err("無法讀取錯誤日誌".into()),
    };
    let errors = text.lines().filter(|l| l.contains(" kind="));
    // Only fixed words and numbers are in these lines.
    let errors = errors.map(|l| l[l.find(" kind=").unwrap_or(0)..].trim().to_owned());
    Ok((logs.join("running").exists(), errors.collect()))
}

pub const EXCLUDED_FROM_CAPTURE: u32 = 0x11;

pub fn affinity(hwnd: HWND) -> Option<u32> {
    let mut affinity = 0;
    // SAFETY: one number.
    unsafe { GetWindowDisplayAffinity(hwnd, &mut affinity) }
        .ok()
        .map(|()| affinity)
}

/// The SHA-256 of the program that was checked.
pub fn program(exe: &Path) -> String {
    let hash = file_hash(exe).unwrap_or_default();
    hash.iter().map(|b| format!("{b:02x}")).collect()
}
