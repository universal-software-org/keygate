//! Linux agent implementation: FIDO2 `hmac-secret` gate, `systemd-logind` lock detection,
//! and headless/desktop approval controller with the 500 ms waiting guard.
#![forbid(unsafe_code)]

pub mod fido2;
pub mod lock;
pub mod ui;

#[cfg(feature = "fake-hello")]
pub mod fake;

/// Where a system program is, never found through `PATH`, which any program of this user can change. If it is in none of
/// these folders, the first path, which then fails to start, so the caller fails closed. On a Mac, Homebrew's folders
/// belong to the user, so there this guards less.
pub fn system_tool(name: &str) -> std::path::PathBuf {
    let folders: &[&str] = if cfg!(target_os = "macos") {
        &["/opt/homebrew/bin", "/usr/local/bin"]
    } else {
        &["/usr/bin", "/bin", "/usr/local/bin", "/run/current-system/sw/bin"]
    };
    let path = |folder: &&str| std::path::Path::new(folder).join(name);
    folders.iter().map(path).find(|p| p.is_file()).unwrap_or_else(|| path(&folders[0]))
}
