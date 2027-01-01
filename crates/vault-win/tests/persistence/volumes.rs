//! Synthetic second location on the disposable Windows acceptance worker.
//! The default test suite does not mount media or touch any existing share.

use std::fs::{self, File};
use std::io::Write;
use std::os::windows::fs::{MetadataExt, OpenOptionsExt};
use std::os::windows::io::AsRawHandle;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::ptr::null_mut;
use windows_sys::Win32::Storage::FileSystem::{
    BY_HANDLE_FILE_INFORMATION, FILE_ATTRIBUTE_REPARSE_POINT, FILE_FLAG_BACKUP_SEMANTICS,
    FILE_FLAG_OPEN_REPARSE_POINT, GetFileInformationByHandle, GetLogicalDrives,
    GetVolumeInformationW,
};
use windows_sys::Win32::System::SystemInformation::GetSystemDirectoryW;

const BRANCH: &str = "codex/18-windows-acceptance";

fn hosted() -> bool {
    let is = |name: &str, value: &str| std::env::var(name).as_deref() == Ok(value);
    is("GITHUB_ACTIONS", "true")
        && is("RUNNER_ENVIRONMENT", "github-hosted")
        && is("GITHUB_REPOSITORY", "cct08311github/fast-vault")
        && is("GITHUB_JOB", "windows")
        && is("RUNNER_OS", "Windows")
        && ((is("GITHUB_EVENT_NAME", "workflow_dispatch") && is("GITHUB_REF_NAME", BRANCH))
            || (is("GITHUB_EVENT_NAME", "pull_request") && is("GITHUB_HEAD_REF", BRANCH)))
}

fn system() -> PathBuf {
    let mut buf = [0u16; 32768];
    // SAFETY: buf is writable for the declared capacity in UTF-16 units.
    let n = unsafe { GetSystemDirectoryW(buf.as_mut_ptr(), buf.len() as u32) } as usize;
    assert!(n != 0 && n < buf.len());
    PathBuf::from(String::from_utf16(&buf[..n]).unwrap())
}

fn identity(path: &Path, directory: bool) -> (u32, u64) {
    let file = File::options()
        .access_mode(0)
        .custom_flags(FILE_FLAG_OPEN_REPARSE_POINT | FILE_FLAG_BACKUP_SEMANTICS)
        .open(path)
        .unwrap();
    let md = file.metadata().unwrap();
    assert_eq!(md.is_dir(), directory);
    assert_eq!(md.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT, 0);
    let mut info = BY_HANDLE_FILE_INFORMATION::default();
    // SAFETY: the open file outlives the call and info holds one full record.
    let ok = unsafe { GetFileInformationByHandle(file.as_raw_handle(), &mut info) };
    assert_ne!(ok, 0);
    let index = (u64::from(info.nFileIndexHigh) << 32) | u64::from(info.nFileIndexLow);
    assert!(info.dwVolumeSerialNumber != 0 && index != 0);
    (info.dwVolumeSerialNumber, index)
}

fn exercise(local: &Path, parent: &Path, offline: impl FnOnce(), online: impl FnOnce()) {
    let second = parent.join("second");
    let marker = parent.join("test-id");
    let bytes = getrandom::u64().unwrap().to_le_bytes();
    File::create_new(&marker)
        .unwrap()
        .write_all(&bytes)
        .unwrap();
    fs::create_dir(&second).unwrap();
    let id = identity(&second, true);
    fs::create_dir(local).unwrap();
    super::verify_second(
        local,
        &second,
        || {
            offline();
            assert!(fs::read_dir(&second).is_err());
        },
        || {
            online();
            assert_eq!(id, identity(&second, true));
            assert_eq!(fs::read(&marker).unwrap(), bytes);
        },
    );
}

fn drive_serial(drive: &str, label: &str) -> u32 {
    let root: Vec<u16> = drive.encode_utf16().chain([0]).collect();
    let mut name = [0u16; 64];
    let mut system = [0u16; 32];
    let mut serial = 0;
    // SAFETY: root is terminated. Both output buffers specify their own
    // capacity, serial points at a u32 and the other two outputs are optional.
    let ok = unsafe {
        GetVolumeInformationW(
            root.as_ptr(),
            name.as_mut_ptr(),
            name.len() as u32,
            &mut serial,
            null_mut(),
            null_mut(),
            system.as_mut_ptr(),
            system.len() as u32,
        )
    };
    assert_ne!(ok, 0);
    let text =
        |v: &[u16]| String::from_utf16(&v[..v.iter().position(|&x| x == 0).unwrap()]).unwrap();
    assert!(text(&name).eq_ignore_ascii_case(label));
    assert!(text(&system).eq_ignore_ascii_case("exFAT"));
    assert_ne!(serial, 0);
    serial
}

// A script is never reused. DiskPart stops at the first error. Nothing may
// select a physical disk by its number or format a pre-existing path.
fn diskpart(dir: &Path, name: &str, script: &str) {
    let path = dir.join(name);
    File::create_new(&path)
        .unwrap()
        .write_all(script.as_bytes())
        .unwrap();
    let result = Command::new(system().join("diskpart.exe"))
        .arg("/s")
        .arg(path)
        .output()
        .unwrap();
    assert!(
        result.status.success(),
        "diskpart {name} returned {}",
        result.status
    );
    // DiskPart requires at least 15 seconds between consecutive scripts.
    // Let its service finish shutting down before the next operation.
    if name != "finish.txt" {
        std::thread::sleep(std::time::Duration::from_secs(15));
    }
}

#[test]
fn exfat_second_recovers_after_a_detach_and_reattach() {
    if !hosted() {
        writeln!(
            std::io::stdout().lock(),
            "second exfat UNVERIFIED outside acceptance job"
        )
        .unwrap();
        return;
    }
    // SAFETY: reads the occupied drive mask, without pointer arguments.
    let mask = unsafe { GetLogicalDrives() };
    assert_ne!(mask, 0);
    let letter = char::from(
        (b'G'..=b'Z')
            .rev()
            .find(|b| mask & (1 << (b - b'A')) == 0)
            .unwrap(),
    );
    let drive = format!("{letter}:\\");
    let id = getrandom::u64().unwrap();
    let label = format!("FV{:08X}", id as u32);
    // Use the runner's ephemeral scratch space. Keep the image, scripts and
    // synthetic data on the worker for the entire job, including on failure.
    let dir = Path::new(env!("CARGO_TARGET_TMPDIR")).join(format!("fv-{id:016x}"));
    assert!(dir.is_absolute());
    let image = dir.join("second.vhdx");
    let path = image.to_str().unwrap();
    assert!(
        path.bytes()
            .all(|b| b.is_ascii_alphanumeric() || b":\\.-_ ".contains(&b))
    );
    fs::create_dir(&dir).unwrap();
    let area_id = identity(&dir, true);
    assert!(!image.try_exists().unwrap());
    let make = format!(
        "create vdisk file=\"{path}\" maximum=256 type=expandable\r\nattach vdisk\r\ncreate partition primary\r\nformat fs=exfat quick label={label}\r\nassign letter={letter}\r\n"
    );
    diskpart(&dir, "new.txt", &make);
    let image_id = identity(&image, false);
    let change = |name: &str, action: &str| {
        assert_eq!(area_id, identity(&dir, true));
        assert_eq!(image_id, identity(&image, false));
        diskpart(
            &dir,
            name,
            &format!("select vdisk file=\"{path}\"\r\n{action} vdisk\r\n"),
        );
    };
    let serial = drive_serial(&drive, &label);
    let parent = Path::new(&drive).join(format!("synthetic-{id:016x}"));
    fs::create_dir(&parent).unwrap();
    assert_eq!(identity(&parent, true).0, serial);
    exercise(
        &dir.join("local"),
        &parent,
        || {
            change("offline.txt", "detach");
        },
        || {
            change("online.txt", "attach");
            assert_eq!(drive_serial(&drive, &label), serial);
        },
    );
    change("finish.txt", "detach");
    assert!(fs::read_dir(&parent).is_err());
    writeln!(
        std::io::stdout().lock(),
        "second exfat PASS detached, reattached, matched and restored twice"
    )
    .unwrap();
}
