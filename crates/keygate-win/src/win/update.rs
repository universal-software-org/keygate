//! Windows update orchestration and pre-hardening helper subcommands (`open-url`, `open-notices`, `launch-update`).
//! `keygate-agent.exe` itself has zero network code and never calls `ShellExecuteExW` directly; instead it spawns
//! `keygate-bridge.exe` for HTTPS fetches and a short-lived copy of itself (before hardening) for shell actions.

use std::fs::OpenOptions;
use std::os::windows::fs::OpenOptionsExt;
use std::os::windows::process::CommandExt;
use std::path::{Path, PathBuf};
use std::process::{Command, ExitCode, Stdio};

use keygate_win::cli::{REPO_URL, is_allowed_url};
use keygate_win::update::{Manifest, UpdateDecision, WINDOWS_INSTALLER, decide_update, verify_manifest, verify_reader_sha256};
use keygate_win::version::{self, Channel};
use windows::Win32::Foundation::CloseHandle;
use windows::Win32::Storage::FileSystem::FILE_SHARE_READ;
use windows::Win32::System::Threading::{CREATE_NO_WINDOW, WaitForSingleObject};
use windows::Win32::UI::Shell::{
    SEE_MASK_NOASYNC, SEE_MASK_NOCLOSEPROCESS, SHELLEXECUTEINFOW, ShellExecuteExW, ShellExecuteW,
};
use windows::Win32::UI::WindowsAndMessaging::SW_SHOWNORMAL;
use windows::core::{PCWSTR, w};

use super::sys::wide;

pub const PRIVACY_URL: &str = "https://github.com/universal-software-org/keygate/blob/main/PRIVACY.md";
pub const SECURITY_URL: &str = "https://github.com/universal-software-org/keygate/blob/main/SECURITY.md";
pub const NOTICES_URL: &str = "https://github.com/universal-software-org/keygate/blob/main/THIRD-PARTY-NOTICES.txt";

/// Pre-hardening helper: opens an allowlisted Keygate GitHub URL in the default browser.
pub fn run_open_url(url: &str) -> ExitCode {
    if !is_allowed_url(url) {
        return ExitCode::FAILURE;
    }
    let wurl = wide(url);
    // SAFETY: NUL-terminated UTF-16 strings live through the call.
    let res = unsafe { ShellExecuteW(None, w!("open"), PCWSTR(wurl.as_ptr()), PCWSTR::null(), PCWSTR::null(), SW_SHOWNORMAL) };
    if res.0 as isize > 32 { ExitCode::SUCCESS } else { ExitCode::FAILURE }
}

/// Pre-hardening helper: opens the bundled `THIRD-PARTY-NOTICES.txt` next to the exe, or GitHub fallback.
pub fn run_open_notices() -> ExitCode {
    if let Ok(exe) = std::env::current_exe() {
        let local = exe.with_file_name("THIRD-PARTY-NOTICES.txt");
        if local.is_file() {
            let wpath = wide(&local.to_string_lossy());
            // SAFETY: NUL-terminated UTF-16 path lives through the call.
            let res =
                unsafe { ShellExecuteW(None, w!("open"), PCWSTR(wpath.as_ptr()), PCWSTR::null(), PCWSTR::null(), SW_SHOWNORMAL) };
            return if res.0 as isize > 32 { ExitCode::SUCCESS } else { ExitCode::FAILURE };
        }
    }
    run_open_url(NOTICES_URL)
}

/// Pre-hardening helper: opens the staged installer with share-deny-write/delete, verifies its SHA-256 through
/// that exact handle, and holds the handle across `ShellExecuteExW("runas")` so no process can swap the file
/// between verification and UAC elevation. Exits immediately once setup starts.
pub fn run_launch_update(file: &str, expected_sha256: &str) -> ExitCode {
    let mut handle = match OpenOptions::new().read(true).share_mode(FILE_SHARE_READ.0).open(file) {
        Ok(f) => f,
        Err(e) => {
            eprintln!("keygate: could not open staged installer: {e}");
            return ExitCode::FAILURE;
        }
    };
    if let Err(e) = verify_reader_sha256(&mut handle, expected_sha256) {
        eprintln!("keygate: {e}");
        return ExitCode::FAILURE;
    }
    let wfile = wide(file);
    let wparams = wide("/UPDATE");
    let mut info = SHELLEXECUTEINFOW {
        cbSize: size_of::<SHELLEXECUTEINFOW>() as u32,
        fMask: SEE_MASK_NOCLOSEPROCESS | SEE_MASK_NOASYNC,
        lpVerb: w!("runas"),
        lpFile: PCWSTR(wfile.as_ptr()),
        lpParameters: PCWSTR(wparams.as_ptr()),
        nShow: SW_SHOWNORMAL.0,
        ..Default::default()
    };
    // SAFETY: `info` states its size; all wide strings and `handle` stay alive through the call.
    let ok = unsafe { ShellExecuteExW(&mut info) }.is_ok();
    if ok && !info.hProcess.is_invalid() {
        // Hold `handle` (share-deny-write/delete) long enough for the elevated NSIS stub to open its own
        // payload handle, staying well below NSIS's 5 s StopProcess timeout so this helper exits in time.
        // SAFETY: `info.hProcess` is a valid process handle returned by `ShellExecuteExW`.
        unsafe {
            let _ = WaitForSingleObject(info.hProcess, 2500);
            let _ = CloseHandle(info.hProcess);
        }
    }
    drop(handle);
    if ok { ExitCode::SUCCESS } else { ExitCode::FAILURE }
}

/// Spawns `current_exe() open-url <url>` in an unhardened short-lived helper process.
pub fn spawn_open_url(url: &str) {
    if !is_allowed_url(url) {
        return;
    }
    if let Ok(exe) = std::env::current_exe() {
        let _ = Command::new(exe)
            .args(["open-url", url])
            .creation_flags(CREATE_NO_WINDOW.0)
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn();
    }
}

/// Spawns `current_exe() open-notices` in an unhardened short-lived helper process.
pub fn spawn_open_notices() {
    if let Ok(exe) = std::env::current_exe() {
        let _ = Command::new(exe)
            .arg("open-notices")
            .creation_flags(CREATE_NO_WINDOW.0)
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn();
    }
}

/// Runs `current_exe() launch-update --file <path> --sha256 <hex>` in an unhardened short-lived helper process
/// and waits for its exit status so UAC cancellation or hash failure is reported back cleanly.
pub fn run_launch_update_helper(file: &Path, sha256: &str) -> Result<(), String> {
    let exe = std::env::current_exe().map_err(|e| format!("could not locate keygate executable: {e}"))?;
    let status = Command::new(exe)
        .args(["launch-update", "--file", &file.to_string_lossy(), "--sha256", sha256])
        .creation_flags(CREATE_NO_WINDOW.0)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
        .map_err(|e| format!("could not start update launcher: {e}"))?;
    if status.success() {
        Ok(())
    } else {
        Err("installer was cancelled or failed verification".into())
    }
}

fn bridge_path() -> Result<PathBuf, String> {
    let exe = std::env::current_exe().map_err(|e| format!("could not locate keygate executable: {e}"))?;
    let path = exe.with_file_name("keygate-bridge.exe");
    if !path.is_file() {
        return Err("keygate-bridge.exe was not found beside Keygate".into());
    }
    Ok(path)
}

/// Asks `keygate-bridge.exe` for the signed `update.txt` manifest, verifies its Ed25519 signature locally,
/// and compares versions.
pub fn check_update(channel: Channel) -> Result<UpdateDecision, String> {
    let bridge = bridge_path()?;
    let output = Command::new(bridge)
        .args(["fetch-manifest", "--channel", channel.as_str()])
        .creation_flags(CREATE_NO_WINDOW.0)
        .stdin(Stdio::null())
        .output()
        .map_err(|e| format!("could not run keygate-bridge.exe: {e}"))?;
    if !output.status.success() {
        let err = String::from_utf8_lossy(&output.stderr).trim().to_owned();
        return Err(if err.is_empty() { "could not fetch update manifest".into() } else { err });
    }
    let raw = String::from_utf8(output.stdout).map_err(|_| "update manifest was not valid UTF-8")?;
    let manifest = verify_manifest(&raw, channel)?;
    Ok(decide_update(version::current(), &manifest, channel))
}

/// Downloads `keygate-setup.exe` via `keygate-bridge.exe` into a fresh random folder under
/// `%LOCALAPPDATA%\keygate\updates\`, verified against the signed manifest's SHA-256 and size.
pub fn download_update(data_dir: &Path, manifest: &Manifest) -> Result<PathBuf, String> {
    let bridge = bridge_path()?;
    let mut nonce = [0u8; 8];
    getrandom::fill(&mut nonce).map_err(|e| format!("could not generate staging folder name: {e}"))?;
    let hex: String = nonce.iter().map(|b| format!("{b:02x}")).collect();
    let stage_dir = data_dir.join("updates").join(hex);
    std::fs::create_dir_all(&stage_dir).map_err(|e| format!("could not create updates folder: {e}"))?;
    let out = stage_dir.join(WINDOWS_INSTALLER);

    let output = Command::new(bridge)
        .args([
            "download-installer",
            "--channel",
            manifest.channel.as_str(),
            "--version",
            &manifest.version.to_string(),
            "--out",
            &out.to_string_lossy(),
            "--sha256",
            &manifest.sha256,
            "--size",
            &manifest.size.to_string(),
        ])
        .creation_flags(CREATE_NO_WINDOW.0)
        .stdin(Stdio::null())
        .output()
        .map_err(|e| {
            let _ = std::fs::remove_dir_all(&stage_dir);
            format!("could not run keygate-bridge.exe: {e}")
        })?;
    if !output.status.success() {
        let _ = std::fs::remove_dir_all(&stage_dir);
        let err = String::from_utf8_lossy(&output.stderr).trim().to_owned();
        return Err(if err.is_empty() { "installer download failed".into() } else { err });
    }
    Ok(out)
}

/// Removes leftover staged installers from prior runs.
pub fn cleanup_old_updates(data_dir: &Path) {
    let _ = std::fs::remove_dir_all(data_dir.join("updates"));
}

pub fn repo_url() -> &'static str {
    REPO_URL
}
