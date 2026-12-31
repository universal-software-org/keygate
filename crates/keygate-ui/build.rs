use std::path::PathBuf;
use std::process::Command;

fn main() {
    println!("cargo::rerun-if-changed=build.rs");
    println!("cargo::rerun-if-changed=ui");
    slint_build::compile("ui/app.slint").expect("compile ui/app.slint");

    if std::env::var("CARGO_CFG_TARGET_OS").as_deref() != Ok("windows") {
        return;
    }

    let manifest_dir = PathBuf::from(std::env::var_os("CARGO_MANIFEST_DIR").expect("CARGO_MANIFEST_DIR"));
    let icon_path = manifest_dir.join("../keygate-win/icon/keygate.ico");
    println!("cargo::rerun-if-changed={}", icon_path.display());
    if !icon_path.is_file() {
        return;
    }

    let out_dir = PathBuf::from(std::env::var_os("OUT_DIR").expect("OUT_DIR"));
    let rc_path = out_dir.join("keygate-ui.rc");
    let escaped_icon = icon_path.display().to_string().replace('\\', "/");
    std::fs::write(&rc_path, format!("1 ICON \"{escaped_icon}\"\n")).expect("write keygate-ui.rc");

    let object = out_dir.join("keygate-ui.res.o");
    let status = Command::new("x86_64-w64-mingw32-windres")
        .arg(&rc_path)
        .args(["-O", "coff", "-o"])
        .arg(&object)
        .status();
    if status.is_ok_and(|s| s.success()) {
        println!("cargo::rustc-link-arg-bins={}", object.display());
    }
}
