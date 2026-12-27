//! Puts the icon, name, version and description into the Windows programs, as Explorer and Task Manager show them.
use std::path::PathBuf;
use std::process::Command;

fn main() {
    println!("cargo::rerun-if-changed=build.rs");
    println!("cargo::rerun-if-changed=keygate.rc");
    println!("cargo::rerun-if-changed=icon");
    if std::env::var("CARGO_CFG_TARGET_OS").as_deref() != Ok("windows") {
        return;
    }
    let object = PathBuf::from(std::env::var_os("OUT_DIR").unwrap()).join("keygate.res.o");
    let done = Command::new("x86_64-w64-mingw32-windres").args(["keygate.rc", "-O", "coff", "-o"]).arg(&object).status();
    assert!(done.is_ok_and(|s| s.success()), "x86_64-w64-mingw32-windres failed");
    println!("cargo::rustc-link-arg-bins={}", object.display());
}
