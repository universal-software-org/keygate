//! Unix (Linux & macOS) backend for `keygate-bridge`: process hardening, 0600 file protection, and Tailscale CLI.

use std::io::Read;
use std::net::Ipv4Addr;
use std::path::PathBuf;
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

use keygate_bridge::{Network, Protect, ServeStatus, forwards_to, parse_address, serve_status_from_json};
use zeroize::Zeroizing;

/// Hardens the bridge process against core dumps and same-user memory inspection.
pub fn harden() {
    let none = libc::rlimit { rlim_cur: 0, rlim_max: 0 };
    // SAFETY: `none` lives through the call; `umask` takes only a mode mask.
    unsafe {
        let _ = libc::setrlimit(libc::RLIMIT_CORE, &none);
        libc::umask(0o077);
        #[cfg(target_os = "linux")]
        {
            let _ = libc::prctl(libc::PR_SET_DUMPABLE, 0, 0, 0, 0);
            let _ = libc::prctl(libc::PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0);
        }
        #[cfg(target_os = "macos")]
        {
            let _ = libc::ptrace(libc::PT_DENY_ATTACH, 0, std::ptr::null_mut(), 0);
        }
    }
}

/// On Unix, bridge files (`bridge-cert`, `push-token`) are stored as `0600` files in the `0700` keygate folder.
/// The bridge is trusted with delivery only and holds no SSH keys.
pub struct FileProtect;

impl Protect for FileProtect {
    fn seal(&self, plain: &[u8]) -> Option<Vec<u8>> {
        Some(plain.to_vec())
    }

    fn open(&self, sealed: &[u8]) -> Option<Zeroizing<Vec<u8>>> {
        Some(Zeroizing::new(sealed.to_vec()))
    }
}

const ASK_TIME: Duration = Duration::from_secs(5);

/// Runs the installed `tailscale` CLI without modifying any settings.
pub struct Tailscale;

fn find_tailscale() -> PathBuf {
    let candidates: &[&str] = if cfg!(target_os = "macos") {
        &[
            "/Applications/Tailscale.app/Contents/MacOS/Tailscale",
            "/opt/homebrew/bin/tailscale",
            "/usr/local/bin/tailscale",
        ]
    } else {
        &["/usr/bin/tailscale", "/usr/local/bin/tailscale"]
    };
    candidates.iter().map(PathBuf::from).find(|p| p.is_file()).unwrap_or_else(|| PathBuf::from("tailscale"))
}

fn tailscale(args: &[&str]) -> Option<String> {
    let mut child = Command::new(find_tailscale())
        .args(args)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .ok()?;
    let out = child.stdout.take()?;
    let reader = std::thread::spawn(move || {
        let mut text = String::new();
        out.take(1 << 20).read_to_string(&mut text).map(|_| text)
    });
    let start = Instant::now();
    loop {
        match child.try_wait() {
            Ok(Some(status)) if status.success() => return reader.join().ok()?.ok(),
            Ok(None) if start.elapsed() < ASK_TIME => std::thread::sleep(Duration::from_millis(50)),
            _ => {
                let _ = child.kill();
                let _ = child.wait();
                return None;
            }
        }
    }
}

impl Network for Tailscale {
    fn address(&mut self) -> Option<Ipv4Addr> {
        parse_address(&tailscale(&["ip", "-4"])?)
    }

    fn forwards(&mut self, tailnet_port: u16, local_port: u16) -> bool {
        tailscale(&["serve", "status", "--json"]).is_some_and(|s| forwards_to(&s, tailnet_port, local_port))
    }

    fn serve_status(&mut self, tailnet_port: u16, local_port: u16) -> ServeStatus {
        tailscale(&["serve", "status", "--json"])
            .map_or(ServeStatus::None, |s| serve_status_from_json(&s, tailnet_port, local_port))
    }
}
