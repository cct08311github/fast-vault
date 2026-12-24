#![allow(dead_code)]

use std::path::PathBuf;

use vault_store::Store;
use vault_store::fake::FakeDisk;
use vault_store::names::Layout;

pub const K1: [u8; 16] = [0x11; 16];
pub const K2: [u8; 16] = [0x22; 16];
pub const VAULT: [u8; 16] = [0x99; 16];
pub const NOW: i64 = 1_800_000_000;

pub fn layout() -> Layout {
    Layout {
        root: PathBuf::from("/r"),
        second: Some(PathBuf::from("/second")),
    }
}

pub fn disk() -> FakeDisk {
    let d = FakeDisk::new();
    // The second location exists beforehand, like a mounted drive.
    d.put(&PathBuf::from("/second/readme.txt"), b"x");
    d
}

pub fn store(d: &FakeDisk) -> Store<'_> {
    Store::new(d, layout())
}

/// Contents of the files directly in `dir`.
pub fn contents(d: &FakeDisk, dir: &std::path::Path) -> Vec<Vec<u8>> {
    d.files()
        .iter()
        .filter(|p| p.parent() == Some(dir))
        .filter_map(|p| d.get(p))
        .collect()
}
