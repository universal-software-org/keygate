//! Screen-lock detection via `systemd-logind` (`loginctl`).
//!
//! Fail-closed: if `loginctl` is unavailable, fails, or does not explicitly report both
//! `LockedHint=no` and `Active=yes`, the session is treated as locked.

use std::process::Command;

pub trait SessionLock: Send + Sync {
    /// Returns `true` when the desktop session is locked or its lock state is unknown.
    fn is_locked(&self) -> bool;
}

/// Queries `systemd-logind` via `loginctl`.
#[derive(Clone, Debug, Default)]
pub struct LogindLock;

impl SessionLock for LogindLock {
    fn is_locked(&self) -> bool {
        let session = std::env::var("XDG_SESSION_ID").ok().filter(|s| !s.is_empty()).unwrap_or_else(|| "auto".into());
        let output = Command::new(crate::system_tool("loginctl"))
            .args(["show-session", &session, "-p", "LockedHint", "-p", "Active"])
            .output();
        match output {
            Ok(out) if out.status.success() => parse_logind_properties(&String::from_utf8_lossy(&out.stdout)),
            _ => true,
        }
    }
}

/// Returns `false` (unlocked) ONLY when `LockedHint=no` and `Active=yes` are both present.
pub fn parse_logind_properties(output: &str) -> bool {
    let mut locked_hint = None;
    let mut active = None;
    for line in output.lines() {
        if let Some(v) = line.trim().strip_prefix("LockedHint=") {
            locked_hint = Some(v);
        } else if let Some(v) = line.trim().strip_prefix("Active=") {
            active = Some(v);
        }
    }
    !(locked_hint == Some("no") && active == Some("yes"))
}
