//! Windows update orchestration and pre-hardening helper subcommands (`open-url`, `open-notices`, `launch-update`).
//! `keygate-agent.exe` itself has zero network code and never calls `ShellExecuteExW` directly; instead it spawns
//! `keygate-bridge.exe` for HTTPS fetches and a short-lived copy of itself (before hardening) for shell actions.

use std::fs::{File, OpenOptions};
use std::io::Read;
use std::os::windows::fs::OpenOptionsExt;
use std::os::windows::io::{FromRawHandle, OwnedHandle};
use std::os::windows::process::CommandExt;
use std::path::{Path, PathBuf};
use std::process::{Command, ExitCode, Stdio};

use keygate_win::cli::{REPO_URL, is_allowed_url};
use keygate_win::update::{Manifest, UpdateDecision, WINDOWS_INSTALLER, decide_update, verify_manifest, verify_reader_sha256};
use keygate_win::version::{self, Channel};
use windows::Win32::Foundation::{CloseHandle, HANDLE};
use windows::Win32::Security::SECURITY_ATTRIBUTES;
use windows::Win32::Storage::FileSystem::FILE_SHARE_READ;
use windows::Win32::System::Pipes::CreatePipe;
use windows::Win32::System::Threading::{CREATE_NO_WINDOW, WaitForSingleObject};
use windows::Win32::UI::Shell::{
    SEE_MASK_NOASYNC, SEE_MASK_NOCLOSEPROCESS, SHELLEXECUTEINFOW, ShellExecuteExW, ShellExecuteW,
};
use windows::Win32::UI::WindowsAndMessaging::SW_SHOWNORMAL;
use windows::core::{PCWSTR, w};

use super::sys::{Descriptor, user_sid, wide};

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
        let _ = super::harden::with_child_dacl(|| {
            Command::new(exe)
                .args(["open-url", url])
                .creation_flags(CREATE_NO_WINDOW.0)
                .stdin(Stdio::null())
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .spawn()
        });
    }
}

/// Spawns `current_exe() open-notices` in an unhardened short-lived helper process.
pub fn spawn_open_notices() {
    if let Ok(exe) = std::env::current_exe() {
        let _ = super::harden::with_child_dacl(|| {
            Command::new(exe)
                .arg("open-notices")
                .creation_flags(CREATE_NO_WINDOW.0)
                .stdin(Stdio::null())
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .spawn()
        });
    }
}

/// Runs `current_exe() launch-update --file <path> --sha256 <hex>` in an unhardened short-lived helper process
/// and waits for its exit status so UAC cancellation or hash failure is reported back cleanly.
pub fn run_launch_update_helper(file: &Path, sha256: &str) -> Result<(), String> {
    let exe = std::env::current_exe().map_err(|e| format!("could not locate keygate executable: {e}"))?;
    let mut child = super::harden::with_child_dacl(|| {
        Command::new(exe)
            .args(["launch-update", "--file", &file.to_string_lossy(), "--sha256", sha256])
            .creation_flags(CREATE_NO_WINDOW.0)
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
    })
    .map_err(|e| format!("could not start update launcher: {e}"))?;
    let status = child.wait().map_err(|e| format!("could not wait for update launcher: {e}"))?;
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

/// Creates a private anonymous pipe with an explicit user-only DACL so `CreatePipe` succeeds even after
/// `harden::apply()` restricts `TokenDefaultDacl` to thread-only access rights.
fn win_pipe() -> Result<(File, OwnedHandle), String> {
    let sid = user_sid().map_err(|e| format!("could not read user SID: {e}"))?;
    let sd = Descriptor::new(&format!("D:P(A;;GA;;;{sid})(A;;GA;;;SY)"))
        .map_err(|e| format!("could not build pipe security descriptor: {e}"))?;
    let attrs = SECURITY_ATTRIBUTES {
        nLength: size_of::<SECURITY_ATTRIBUTES>() as u32,
        lpSecurityDescriptor: sd.0.0,
        bInheritHandle: false.into(),
    };
    let (mut r, mut w) = (HANDLE::default(), HANDLE::default());
    // SAFETY: `attrs` points to a valid security descriptor that lives through `CreatePipe`; we immediately
    // take ownership of both returned handles.
    unsafe {
        CreatePipe(&mut r, &mut w, Some(&attrs), 0).map_err(|e| format!("could not create pipe: {e}"))?;
        Ok((File::from_raw_handle(r.0), OwnedHandle::from_raw_handle(w.0)))
    }
}

/// Runs `bridge` with `args`, capturing stdout and stderr via `CreatePipe`.
fn run_bridge_capture(bridge: &Path, args: &[&str]) -> Result<(bool, Vec<u8>, Vec<u8>), String> {
    let (mut out_r, out_w) = win_pipe()?;
    let (mut err_r, err_w) = win_pipe()?;
    let mut child = super::harden::with_child_dacl(|| {
        Command::new(bridge)
            .args(args)
            .creation_flags(CREATE_NO_WINDOW.0)
            .stdin(Stdio::null())
            .stdout(Stdio::from(out_w))
            .stderr(Stdio::from(err_w))
            .spawn()
    })
    .map_err(|e| format!("could not run keygate-bridge.exe: {e}"))?;
    let err_thread = std::thread::spawn(move || {
        let mut buf = Vec::new();
        let _ = err_r.read_to_end(&mut buf);
        buf
    });
    let mut stdout = Vec::new();
    let _ = out_r.read_to_end(&mut stdout);
    let stderr = err_thread.join().unwrap_or_default();
    let status = child.wait().map_err(|e| format!("could not wait for keygate-bridge.exe: {e}"))?;
    Ok((status.success(), stdout, stderr))
}

/// Asks `keygate-bridge.exe` for the signed `update.txt` manifest, verifies its Ed25519 signature locally,
/// and compares versions.
pub fn check_update(channel: Channel) -> Result<UpdateDecision, String> {
    let bridge = bridge_path()?;
    let (ok, stdout, stderr) = run_bridge_capture(&bridge, &["fetch-manifest", "--channel", channel.as_str()])?;
    if !ok {
        let err = String::from_utf8_lossy(&stderr).trim().to_owned();
        return Err(if err.is_empty() { "could not fetch update manifest".into() } else { err });
    }
    let raw = String::from_utf8(stdout).map_err(|_| "update manifest was not valid UTF-8")?;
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

    let ver_str = manifest.version.to_string();
    let out_str = out.to_string_lossy().into_owned();
    let size_str = manifest.size.to_string();
    let (ok, _stdout, stderr) = run_bridge_capture(
        &bridge,
        &[
            "download-installer",
            "--channel",
            manifest.channel.as_str(),
            "--version",
            &ver_str,
            "--out",
            &out_str,
            "--sha256",
            &manifest.sha256,
            "--size",
            &size_str,
        ],
    )
    .inspect_err(|_| {
        let _ = std::fs::remove_dir_all(&stage_dir);
    })?;
    if !ok {
        let _ = std::fs::remove_dir_all(&stage_dir);
        let err = String::from_utf8_lossy(&stderr).trim().to_owned();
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
