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
        }
    }
}

impl Settings {
    /// The defaults if there is no file that can be read.
    pub fn load(disk: &dyn Disk, root: &Path) -> Self {
        let bytes = disk.read(&root.join(FILE), 64 << 10).unwrap_or_default();
        Self::read(&String::from_utf8_lossy(&bytes))
    }

    pub fn store(&self, disk: &dyn Disk, root: &Path) -> Result<(), DiskError> {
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
        let mut s = Self::default();
        // An editor may have put its mark in front.
        let text = text.trim_start_matches('\u{feff}');
        for (name, value) in text.lines().filter_map(|l| l.split_once('=')) {
            let known = |all: &[u64]| value.parse().ok().filter(|v| all.contains(v));
            match name {
                "idle" => s.idle = known(&IDLE).unwrap_or(s.idle),
                "unused" => s.unused = known(&UNUSED).unwrap_or(s.unused),
                "clip" => s.clip = known(&CLIP).unwrap_or(s.clip),
                "second" => {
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
    fn locking_cannot_be_switched_off() {
        let odd = "idle=0\nunused=99999\nclip=-1\nsecond=relative\nx\nidle=1=2\n";
        assert_eq!(Settings::read(odd), Settings::default());
    }
}
