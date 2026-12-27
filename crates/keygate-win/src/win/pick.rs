//! `keygate pick-key-file`: the system's open dialog, run in a process of its own because shell dialogs load other
//! programs' extensions, and the agent's process holds keys.

use std::io::Write;
use std::path::PathBuf;
use std::process::ExitCode;

use windows::Win32::UI::Controls::Dialogs::{
    GetOpenFileNameW, OFN_DONTADDTORECENT, OFN_EXPLORER, OFN_FILEMUSTEXIST, OFN_HIDEREADONLY, OFN_NOCHANGEDIR, OPENFILENAMEW,
};
use windows::Win32::UI::HiDpi::{DPI_AWARENESS_CONTEXT_PER_MONITOR_AWARE_V2, SetProcessDpiAwarenessContext};
use windows::core::{PCWSTR, PWSTR, w};

use super::sys::wide;

/// Writes the chosen path to stdout as UTF-8; nothing if the dialog is cancelled.
pub fn run() -> ExitCode {
    let ssh = std::env::var_os("USERPROFILE").map(|home| PathBuf::from(home).join(".ssh")).filter(|d| d.is_dir());
    let start = ssh.map(|d| wide(&d.to_string_lossy()));
    let mut path = vec![0u16; 32768];
    let mut ask = OPENFILENAMEW {
        lStructSize: size_of::<OPENFILENAMEW>() as u32,
        lpstrFile: PWSTR(path.as_mut_ptr()),
        nMaxFile: path.len() as u32,
        lpstrInitialDir: start.as_ref().map_or(PCWSTR::null(), |d| PCWSTR(d.as_ptr())),
        lpstrTitle: w!("Choose the private key file"),
        Flags: OFN_EXPLORER | OFN_FILEMUSTEXIST | OFN_HIDEREADONLY | OFN_NOCHANGEDIR | OFN_DONTADDTORECENT,
        ..Default::default()
    };
    // SAFETY: the structure states its size; the buffers it points to are of the stated length and outlive the call.
    let chosen = unsafe {
        let _ = SetProcessDpiAwarenessContext(DPI_AWARENESS_CONTEXT_PER_MONITOR_AWARE_V2);
        GetOpenFileNameW(&mut ask).as_bool()
    };
    if chosen {
        let length = path.iter().position(|&u| u == 0).unwrap_or(0);
        let text = String::from_utf16_lossy(&path[..length]);
        if std::io::stdout().write_all(text.as_bytes()).is_err() {
            return ExitCode::FAILURE;
        }
    }
    ExitCode::SUCCESS
}
