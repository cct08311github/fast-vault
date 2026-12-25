//! Embeds the manifest, which asks for the controls of this century, in the
//! program and in the test of its window.

use std::env::var;
use std::path::PathBuf;
use std::process::Command;

fn main() {
    println!("cargo:rerun-if-changed=fast-vault.manifest");
    if var("CARGO_CFG_TARGET_OS").as_deref() != Ok("windows") {
        return;
    }
    let manifest = PathBuf::from(var("CARGO_MANIFEST_DIR").unwrap()).join("fast-vault.manifest");
    let mut args = Vec::new();
    if var("CARGO_CFG_TARGET_ENV").as_deref() == Ok("msvc") {
        args.push("/MANIFEST:EMBED".to_owned());
        args.push(format!("/MANIFESTINPUT:{}", manifest.display()));
        // Libraries come from System32 only, never from next to the program.
        println!("cargo:rustc-link-arg-bins=/DEPENDENTLOADFLAG:0x800");
    } else {
        // For trying things out on Linux, with MinGW and Wine.
        let out = PathBuf::from(var("OUT_DIR").unwrap());
        let (script, object) = (out.join("app.rc"), out.join("app.o"));
        let line = format!("1 24 \"{}\"\n", manifest.display());
        std::fs::write(&script, line).unwrap();
        let made = Command::new("x86_64-w64-mingw32-windres")
            .args([&script, &PathBuf::from("-o"), &object])
            .status();
        assert!(made.is_ok_and(|s| s.success()), "windres failed");
        args.push(object.display().to_string());
    }
    for arg in args {
        println!("cargo:rustc-link-arg-bins={arg}");
        println!("cargo:rustc-link-arg-tests={arg}");
    }
}
