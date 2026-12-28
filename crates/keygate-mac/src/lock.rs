//! Fail-closed macOS screen-lock detection.
//!
//! Queries `ioreg -n Root -d1 -a` for `IOConsoleUsers` (`CGSSessionScreenIsLocked` and
//! `kCGSSessionOnConsoleKey`). Treats missing, unreadable, or ambiguous state as locked.

use std::process::Command;

use keygate_linux::lock::SessionLock;

#[derive(Clone, Debug, Default)]
pub struct DarwinLock;

impl SessionLock for DarwinLock {
    fn is_locked(&self) -> bool {
        let output = Command::new("/usr/sbin/ioreg").args(["-n", "Root", "-d1", "-a"]).output();
        match output {
            Ok(out) if out.status.success() => parse_ioreg_plist(&String::from_utf8_lossy(&out.stdout)),
            _ => true,
        }
    }
}

/// Parses XML plist output from `ioreg -n Root -d1 -a`.
/// Returns `false` (unlocked) ONLY when `kCGSSessionOnConsoleKey` is `<true/>` AND
/// `CGSSessionScreenIsLocked` is NOT `<true/>`.
pub fn parse_ioreg_plist(plist: &str) -> bool {
    let on_console = plist_bool(plist, "kCGSSessionOnConsoleKey") == Some(true);
    let screen_locked = plist_bool(plist, "CGSSessionScreenIsLocked") == Some(true);
    !(on_console && !screen_locked)
}

fn plist_bool(plist: &str, key: &str) -> Option<bool> {
    let needle = format!("<key>{key}</key>");
    let pos = plist.find(&needle)?;
    let rest = plist[pos + needle.len()..].trim_start();
    if rest.starts_with("<true/>") {
        Some(true)
    } else if rest.starts_with("<false/>") {
        Some(false)
    } else {
        None
    }
}
