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
            Ok(out) if out.status.success() => parse_ioreg_plist(&String::from_utf8_lossy(&out.stdout), keygate_unix::sys::uid()),
            _ => true,
        }
    }
}

/// Parses XML plist output from `ioreg -n Root -d1 -a` for the user `uid`.
/// Returns `false` (unlocked) ONLY when exactly one `IOConsoleUsers` entry is that user's, and in it
/// `kCGSSessionOnConsoleKey` is `<true/>` AND `CGSSessionScreenIsLocked` is absent or `<false/>`.
/// Other users' entries say nothing about this one: with fast user switching, another user can be at an unlocked screen.
pub fn parse_ioreg_plist(plist: &str, uid: u32) -> bool {
    let uid = format!("<integer>{uid}</integer>");
    let mine: Vec<&str> = console_users(plist)
        .unwrap_or_default()
        .into_iter()
        .filter(|user| value(user, "kCGSSessionUserIDKey").is_some_and(|v| v.starts_with(&uid)))
        .collect();
    let [user] = mine[..] else { return true };
    let on_console = value(user, "kCGSSessionOnConsoleKey").is_some_and(|v| v.starts_with("<true/>"));
    let screen_locked = value(user, "CGSSessionScreenIsLocked").is_some_and(|v| !v.starts_with("<false/>"));
    !(on_console && !screen_locked)
}

/// Each entry of the `IOConsoleUsers` array, from its `<dict>` to the `</dict>` that closes it. `None`: not readable.
fn console_users(plist: &str) -> Option<Vec<&str>> {
    let (_, rest) = plist.split_once("<key>IOConsoleUsers</key>")?;
    let mut rest = rest.trim_start().strip_prefix("<array>")?;
    let mut users = vec![];
    loop {
        rest = rest.trim_start();
        if rest.starts_with("</array>") {
            return Some(users);
        }
        let (user, after) = rest.split_at(dict_len(rest)?);
        users.push(user);
        rest = after;
    }
}

/// The length of the `<dict>` that `text` starts with, nested ones included.
fn dict_len(text: &str) -> Option<usize> {
    if !text.starts_with("<dict>") {
        return None;
    }
    let (mut depth, mut at) = (0usize, 0);
    loop {
        let close = text[at..].find("</dict>")?;
        match text[at..].find("<dict>") {
            Some(open) if open < close => (depth, at) = (depth + 1, at + open + "<dict>".len()),
            _ => {
                (depth, at) = (depth - 1, at + close + "</dict>".len());
                if depth == 0 {
                    return Some(at);
                }
            }
        }
    }
}

/// What follows `key` in this dict, whitespace removed.
fn value<'a>(dict: &'a str, key: &str) -> Option<&'a str> {
    let needle = format!("<key>{key}</key>");
    let (_, rest) = dict.split_once(&needle)?;
    Some(rest.trim_start())
}
