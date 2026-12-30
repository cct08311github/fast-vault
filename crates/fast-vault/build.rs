//! Embeds the icon, the version, and the manifest, which asks for the controls
//! of this century, in the program and in the test of its window. Written out
//! here so that building needs no third-party tool.

use std::env::{var, var_os};
use std::path::PathBuf;
use std::process::Command;

fn main() {
    println!("cargo:rerun-if-changed=fast-vault.manifest");
    println!("cargo:rerun-if-changed=fast-vault.ico");
    println!("cargo:rerun-if-env-changed=FASTVAULT_COMMIT");
    println!("cargo:rerun-if-env-changed=FAST_VERSION");
    println!("cargo:rustc-env=FASTVAULT_BUILD={}", build());
    if var("CARGO_CFG_TARGET_OS").as_deref() != Ok("windows") {
        return;
    }
    let here = PathBuf::from(var("CARGO_MANIFEST_DIR").unwrap());
    let out = PathBuf::from(var("OUT_DIR").unwrap());
    let manifest = here.join("fast-vault.manifest");
    let mut res = resource(0, 0, &[]);
    icon(
        &mut res,
        &std::fs::read(here.join("fast-vault.ico")).unwrap(),
    );
    res.extend(resource(16, 1, &version()));

    let file = out.join("app.res");
    let mut args = Vec::new();
    if var("CARGO_CFG_TARGET_ENV").as_deref() == Ok("msvc") {
        std::fs::write(&file, res).unwrap();
        args.push(file.display().to_string());
        args.push("/MANIFEST:EMBED".to_owned());
        args.push(format!("/MANIFESTINPUT:{}", manifest.display()));
        // Libraries come from System32 only, never from next to the program.
        println!("cargo:rustc-link-arg-bins=/DEPENDENTLOADFLAG:0x800");
        // Names the file with the symbols without the folder it was built in.
        println!("cargo:rustc-link-arg-bins=/PDBALTPATH:%_PDB%");
    } else {
        // For trying things out on Linux, with MinGW and Wine.
        res.extend(resource(24, 1, &std::fs::read(manifest).unwrap()));
        std::fs::write(&file, res).unwrap();
        let object = out.join("app.o");
        let made = Command::new("x86_64-w64-mingw32-windres")
            .args([&file, &PathBuf::from("-o"), &object])
            .status();
        assert!(made.is_ok_and(|s| s.success()), "windres failed");
        args.push(object.display().to_string());
    }
    for arg in args {
        println!("cargo:rustc-link-arg-bins={arg}");
        println!("cargo:rustc-link-arg-tests={arg}");
    }
}

/// One entry of a .res file. They begin with an empty one.
fn resource(kind: u16, id: u16, data: &[u8]) -> Vec<u8> {
    let mut out = Vec::new();
    out.extend((data.len() as u32).to_le_bytes());
    out.extend(32u32.to_le_bytes());
    for word in [0xffff, kind, 0xffff, id, 0, 0, 0, 0x0409, 0, 0, 0, 0u16] {
        out.extend(word.to_le_bytes());
    }
    out.extend(data);
    pad(&mut out);
    out
}

fn pad(out: &mut Vec<u8>) {
    out.resize(out.len().next_multiple_of(4), 0);
}

/// The pictures of an .ico file one by one, and then the list of them.
fn icon(res: &mut Vec<u8>, ico: &[u8]) {
    let count = usize::from(ico[4]);
    let mut list = ico[..6].to_vec();
    for (n, entry) in ico[6..].chunks(16).take(count).enumerate() {
        let number = |at: usize| u32::from_le_bytes(entry[at..at + 4].try_into().unwrap()) as usize;
        let id = n as u16 + 1;
        res.extend(resource(3, id, &ico[number(12)..][..number(8)]));
        list.extend(&entry[..12]);
        list.extend(id.to_le_bytes());
    }
    res.extend(resource(14, 1, &list));
}

/// The version, with the commit it was built from where the build is told of
/// one: every trial has the same version.
fn build() -> String {
    let version = var("FAST_VERSION").unwrap();
    let commit = var_os("FASTVAULT_COMMIT").unwrap_or_default();
    if commit.is_empty() {
        return version;
    }
    let hex = |b: u8| matches!(b, b'0'..=b'9' | b'a'..=b'f');
    let commit = commit
        .to_str()
        .filter(|c| c.len() >= 8 && c.bytes().all(hex));
    let commit = commit.expect("FASTVAULT_COMMIT is no commit");
    // The log keeps a `-` as it is.
    format!("{version}-{}", &commit[..8])
}

/// What the properties of the file show.
fn version() -> Vec<u8> {
    let version = var("FAST_VERSION").unwrap();
    // The fixed part of the resource has 16 bits for each of the four parts.
    let parts: Vec<u32> = version
        .split('.')
        .map(|n| {
            u32::from(
                n.parse::<u16>()
                    .expect("a part of the version is above 65535"),
            )
        })
        .collect();
    let [major, minor, patch, fix] = parts[..] else {
        panic!("FAST_VERSION has not four parts: {version}");
    };
    let (high, low) = (major << 16 | minor, patch << 16 | fix);
    let fixed = [
        0xfeef_04bd,
        0x1_0000,
        high,
        low,
        high,
        low,
        0x3f,
        0,
        0x4_0004,
        1,
        0,
        0,
        0u32,
    ];
    let fixed: Vec<u8> = fixed.iter().flat_map(|n| n.to_le_bytes()).collect();
    let text = |name: &str, value: &str| {
        let words: Vec<u16> = value.encode_utf16().chain([0]).collect();
        let bytes: Vec<u8> = words.iter().flat_map(|w| w.to_le_bytes()).collect();
        block(name, words.len(), 1, &bytes, &[])
    };
    let texts = [
        text("FileDescription", "FastVault 密碼保險箱"),
        text("FileVersion", &version),
        text("InternalName", "fast-vault"),
        text("OriginalFilename", "FastVault.exe"),
        text("ProductName", "FastVault"),
        text("ProductVersion", &build()),
    ];
    let table = block("040404b0", 0, 1, &[], &texts);
    let texts = block("StringFileInfo", 0, 1, &[], &[table]);
    let language = [0x04, 0x04, 0xb0, 0x04];
    let language = block("Translation", language.len(), 0, &language, &[]);
    let languages = block("VarFileInfo", 0, 1, &[], &[language]);
    block(
        "VS_VERSION_INFO",
        fixed.len(),
        0,
        &fixed,
        &[texts, languages],
    )
}

fn block(name: &str, length: usize, kind: u16, value: &[u8], inner: &[Vec<u8>]) -> Vec<u8> {
    let mut out = vec![0; 2];
    out.extend((length as u16).to_le_bytes());
    out.extend(kind.to_le_bytes());
    out.extend(name.encode_utf16().chain([0]).flat_map(u16::to_le_bytes));
    pad(&mut out);
    out.extend(value);
    for block in inner {
        pad(&mut out);
        out.extend(block);
    }
    let size = out.len() as u16;
    out[..2].copy_from_slice(&size.to_le_bytes());
    out
}
