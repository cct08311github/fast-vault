//! What the user can set. Kept in a small text file beside the vault; it
//! holds nothing secret, and anything odd in it falls back to the default.

use std::path::{Path, PathBuf};

use vault_flow::watch::Limits;
use vault_store::disk::{Disk, DiskError};

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Settings {
    /// Minutes without keyboard and mouse.
    pub idle: u64,
    /// Minutes without use of the window.
    pub unused: u64,
    /// Seconds a password stays on the clipboard.
    pub clip: u64,
    pub second: Option<PathBuf>,
    load_error: Option<DiskError>,
}

const FILE: &str = "settings.txt";
const IDLE: [u64; 7] = [1, 2, 3, 5, 10, 15, 30];
const UNUSED: [u64; 5] = [5, 10, 15, 30, 60];
const CLIP: [u64; 7] = [5, 10, 15, 20, 30, 45, 60];

impl Default for Settings {
    fn default() -> Self {
        Self {
            idle: 5,
            unused: 15,
            clip: 20,
            second: None,
            load_error: None,
        }
    }
}

impl Settings {
    /// If there is a file we cannot read, keep the vault accessible
    /// without replacing its settings with defaults.
    pub fn load(disk: &dyn Disk, root: &Path) -> Self {
        let path = root.join(FILE);
        let mut retries = 0;
        let bytes = loop {
            match disk.read(&path, 64 << 10) {
                Ok(bytes) => break bytes,
                Err(DiskError::NotFound) if retries == 0 => return Self::default(),
                Err(DiskError::Busy) if retries < 3 => {
                    disk.wait(100);
                    retries += 1;
                }
                Err(error) => {
                    return Self {
                        load_error: Some(error),
                        ..Self::default()
                    };
                }
            }
        };
        if let Ok(text) = std::str::from_utf8(&bytes) {
            return Self::read(text);
        }
        // Recover intact numeric lines only. Never guess the encoding of a
        // backup destination or use a path from a partially readable file.
        let bytes = bytes.strip_prefix(b"\xef\xbb\xbf").unwrap_or(&bytes);
        let lines = bytes
            .split(|b| *b == b'\n')
            .filter_map(|line| std::str::from_utf8(line.strip_suffix(b"\r").unwrap_or(line)).ok());
        Self::parse(
            lines,
            Some(DiskError::Other(std::io::ErrorKind::InvalidData)),
        )
    }

    pub fn temporary(&self) -> bool {
        self.load_error.is_some()
    }

    pub(crate) fn load_advice(&self) -> &'static str {
        match self.load_error {
            Some(DiskError::TooLarge | DiskError::Other(std::io::ErrorKind::InvalidData)) => {
                "啟動時未啟用第二備份。無法確認的時間設定使用預設值，不會覆寫原檔。請關閉程式，另存並移走保險箱旁的 settings.txt，再開啟程式重新設定。"
            }
            _ => {
                "啟動時未啟用第二備份。本次使用預設值，變更不會寫回設定檔。請確認檔案可讀後重新開啟 FastVault。"
            }
        }
    }

    pub fn store(&self, disk: &dyn Disk, root: &Path) -> Result<(), DiskError> {
        if let Some(e) = self.load_error {
            return Err(e);
        }
        let (file, partial) = (root.join(FILE), root.join(format!("{FILE}.partial")));
        disk.create_dir(root)?;
        match disk.remove(&partial) {
            Ok(()) | Err(DiskError::NotFound) => {}
            Err(e) => return Err(e),
        }
        disk.create_new(&partial, self.write().as_bytes())?;
        disk.sync(&partial)?;
        disk.replace(&partial, &file)
    }

    pub fn read(text: &str) -> Self {
        // An editor may have put its mark in front.
        Self::parse(text.trim_start_matches('\u{feff}').lines(), None)
    }

    fn parse<'a>(lines: impl Iterator<Item = &'a str>, load_error: Option<DiskError>) -> Self {
        let mut s = Self {
            load_error,
            ..Self::default()
        };
        for (name, value) in lines.filter_map(|l| l.split_once('=')) {
            let known = |all: &[u64]| value.parse().ok().filter(|v| all.contains(v));
            match name {
                "idle" => s.idle = known(&IDLE).unwrap_or(s.idle),
                "unused" => s.unused = known(&UNUSED).unwrap_or(s.unused),
                "clip" => s.clip = known(&CLIP).unwrap_or(s.clip),
                "second" if !s.temporary() => {
                    let path = PathBuf::from(value);
                    s.second = path.is_absolute().then_some(path);
                }
                _ => {}
            }
        }
        s
    }

    pub fn write(&self) -> String {
        let mut text = format!(
            "idle={}\nunused={}\nclip={}\n",
            self.idle, self.unused, self.clip
        );
        if let Some(second) = self.second.as_ref().and_then(|p| p.to_str()) {
            text.push_str("second=");
            text.push_str(second);
            text.push('\n');
        }
        text
    }

    pub fn limits(&self) -> Limits {
        Limits::new(self.idle, self.unused)
    }

    pub fn step_idle(&mut self, up: bool) {
        step(&IDLE, &mut self.idle, up);
    }

    pub fn step_unused(&mut self, up: bool) {
        step(&UNUSED, &mut self.unused, up);
    }

    pub fn step_clip(&mut self, up: bool) {
        step(&CLIP, &mut self.clip, up);
    }
}

fn step(all: &[u64], value: &mut u64, up: bool) {
    let next = match up {
        true => all.iter().find(|v| **v > *value),
        false => all.iter().rfind(|v| **v < *value),
    };
    *value = next.copied().unwrap_or(*value);
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn what_is_written_is_read_again() {
        let mut s = Settings::default();
        assert_eq!(Settings::read(&s.write()), s);
        for _ in 0..9 {
            s.step_idle(true);
            s.step_unused(false);
            s.step_clip(true);
        }
        assert_eq!((s.idle, s.unused, s.clip), (30, 5, 60));
        s.second = Some(std::env::temp_dir().join("備份"));
        assert_eq!(Settings::read(&s.write()), s);
    }

    #[test]
    fn stored_and_loaded() {
        let (disk, root) = (vault_store::fake::FakeDisk::new(), Path::new("/r"));
        assert_eq!(Settings::load(&disk, root), Settings::default());
        for _ in 0..2 {
            let mut s = Settings::load(&disk, root);
            s.step_idle(true);
            s.store(&disk, root).unwrap();
            assert_eq!(Settings::load(&disk, root), s);
        }
    }

    #[test]
    fn a_busy_settings_file_can_be_read_on_retry() {
        let (disk, root) = (vault_store::fake::FakeDisk::new(), Path::new("/r"));
        let saved = Settings {
            idle: 1,
            second: Some(std::env::temp_dir().join("second")),
            ..Settings::default()
        };
        saved.store(&disk, root).unwrap();
        disk.set_closed(&root.join(FILE), true);
        disk.release_after(2);
        assert_eq!(Settings::load(&disk, root), saved);
    }

    #[test]
    fn damaged_encoding_keeps_only_intact_numeric_settings() {
        let (disk, root) = (vault_store::fake::FakeDisk::new(), Path::new("/r"));
        let file = root.join(FILE);
        let path = std::env::temp_dir().join("second");
        let mut bytes = b"\xef\xbb\xbfidle=1\r\nsecond=broken\xff\nunused=5\nclip=10\r\n".to_vec();
        bytes.extend_from_slice(format!("second={}\n", path.display()).as_bytes());
        bytes.extend_from_slice(b"idle=3\xff\nunused=0\nclip=999\n");
        disk.put(&file, &bytes);
        let mut loaded = Settings::load(&disk, root);
        assert_eq!((loaded.idle, loaded.unused, loaded.clip), (1, 5, 10));
        assert_eq!(loaded.second, None);
        assert!(loaded.temporary());
        assert!(loaded.load_advice().contains("未啟用第二備份"));
        loaded.step_clip(true);
        assert!(loaded.store(&disk, root).is_err());
        assert_eq!(disk.get(&file).unwrap(), bytes);
    }

    #[test]
    fn a_transient_error_never_overwrites_the_settings() {
        let (disk, root) = (vault_store::fake::FakeDisk::new(), Path::new("/r"));
        let file = root.join(FILE);
        let saved = Settings {
            idle: 1,
            second: Some(std::env::temp_dir().join("second")),
            ..Settings::default()
        };
        saved.store(&disk, root).unwrap();
        disk.set_closed(&file, true);
        let mut loaded = Settings::load(&disk, root);
        assert!(loaded.temporary());
        assert!(loaded.load_advice().contains("未啟用第二備份"));
        disk.set_closed(&file, false);
        loaded.step_clip(true);
        assert_eq!(loaded.store(&disk, root), Err(DiskError::Busy));
        assert_eq!(Settings::load(&disk, root), saved);
        disk.put(&file, &[255, 254]);
        assert!(Settings::load(&disk, root).store(&disk, root).is_err());
        assert_eq!(disk.get(&file).unwrap(), [255, 254]);
    }

    #[test]
    fn malformed_settings_can_be_set_aside_without_overwriting_the_original() {
        let disk = vault_store::fake::FakeDisk::new();
        let root = Path::new("/r");
        let file = root.join(FILE);
        let saved = root.join("original.txt");
        for bytes in [vec![255, 254], vec![b'x'; (64 << 10) + 1]] {
            disk.put(&file, &bytes);
            let settings = Settings::load(&disk, root);
            assert!(settings.temporary());
            assert!(settings.load_advice().contains(FILE));
            assert!(settings.store(&disk, root).is_err());
            disk.rename(&file, &saved).unwrap();
            let mut next = Settings::load(&disk, root);
            assert!(!next.temporary());
            next.step_idle(true);
            next.store(&disk, root).unwrap();
            assert_eq!(Settings::load(&disk, root), next);
            assert_eq!(disk.get(&saved).unwrap(), bytes);
            disk.remove(&saved).unwrap();
        }
    }

    #[test]
    fn locking_cannot_be_switched_off() {
        let odd = "idle=0\nunused=99999\nclip=-1\nsecond=relative\nx\nidle=1=2\n";
        assert_eq!(Settings::read(odd), Settings::default());
    }
}
