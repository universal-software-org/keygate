//! Puts the icon, name, version and description into the Windows programs, as Explorer and Task Manager show them.
use std::path::PathBuf;
use std::process::Command;

fn parse_win_quad(ver_str: &str) -> (u16, u16, u16, u16) {
    let raw = ver_str.strip_prefix('v').unwrap_or(ver_str);
    let core = raw.split('-').next().unwrap_or(raw);
    let mut parts = core.split('.').map(|p| p.parse::<u16>().unwrap_or(0));
    let major = parts.next().unwrap_or(0);
    let minor = parts.next().unwrap_or(0);
    let patch = parts.next().unwrap_or(0);
    let build = parts.next().unwrap_or(0);
    (major, minor, patch, build)
}

fn main() {
    println!("cargo::rerun-if-changed=build.rs");
    println!("cargo::rerun-if-changed=keygate.rc");
    println!("cargo::rerun-if-changed=icon");
    println!("cargo::rerun-if-env-changed=KEYGATE_BUILD_VERSION");
    println!("cargo::rerun-if-env-changed=KEYGATE_WIN_FILE_VERSION");
    if std::env::var("CARGO_CFG_TARGET_OS").as_deref() != Ok("windows") {
        return;
    }
    let display_ver = std::env::var("KEYGATE_BUILD_VERSION")
        .ok()
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| std::env::var("CARGO_PKG_VERSION").unwrap_or_else(|_| "0.1.0".into()));
    let file_ver = std::env::var("KEYGATE_WIN_FILE_VERSION")
        .ok()
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| display_ver.clone());
    let (maj, min, pat, bld) = parse_win_quad(&file_ver);

    let out_dir = PathBuf::from(std::env::var_os("OUT_DIR").unwrap());
    let manifest_dir = PathBuf::from(std::env::var_os("CARGO_MANIFEST_DIR").unwrap());
    let template = std::fs::read_to_string(manifest_dir.join("keygate.rc")).expect("read keygate.rc");
    let rendered = template
        .replace("@VER_QUAD@", &format!("{maj},{min},{pat},{bld}"))
        .replace("@VER_STR@", &display_ver);
    let rc_path = out_dir.join("keygate.rc");
    std::fs::write(&rc_path, rendered).expect("write generated keygate.rc");

    let object = out_dir.join("keygate.res.o");
    let done = Command::new("x86_64-w64-mingw32-windres")
        .arg("-I")
        .arg(&manifest_dir)
        .arg(&rc_path)
        .args(["-O", "coff", "-o"])
        .arg(&object)
        .status();
    assert!(done.is_ok_and(|s| s.success()), "x86_64-w64-mingw32-windres failed");
    println!("cargo::rustc-link-arg-bins={}", object.display());
}
