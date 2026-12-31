//! User-configured endpoint list (`endpoints.txt` in Keygate's data folder).
//!
//! One endpoint per line (`IPv4:port`, `[IPv6]:port`, or `hostname:port`), up to `MAX_ENDPOINTS`.
//! Blank lines and lines starting with `#` are ignored. Leading UTF-8 BOM is stripped.
//! When present and valid, `keygate-bridge` advertises these endpoints directly. When present
//! but unreadable or invalid, auto-discovery is paused and the error line is reported.

use std::fs;
use std::io::ErrorKind;
use std::path::Path;

use keygate_wire::ipc::ConnectMode;
use keygate_wire::qr::{Endpoint, MAX_ADDRESS_LIST, MAX_ENDPOINTS, format_endpoints};

pub const ENDPOINTS_FILE: &str = "endpoints.txt";
pub const MODE_FILE: &str = "bridge-mode.txt";
const MAX_FILE_BYTES: u64 = 16 * 1024;

/// Loads the persisted connection mode from `bridge-mode.txt`.
/// Defaults to `Custom` if `bridge-mode.txt` is absent and `endpoints.txt` exists (backward compatibility), else `Auto`.
pub fn load_mode(dir: &Path) -> ConnectMode {
    if let Ok(text) = fs::read_to_string(dir.join(MODE_FILE)) {
        return match text.trim().to_ascii_lowercase().as_str() {
            "vpn" => ConnectMode::VpnOnly,
            "custom" => ConnectMode::Custom,
            _ => ConnectMode::Auto,
        };
    }
    if dir.join(ENDPOINTS_FILE).is_file() { ConnectMode::Custom } else { ConnectMode::Auto }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum EndpointsFile {
    Missing,
    Valid(Vec<Endpoint>),
    /// Unreadable, too large, empty/comments-only, or malformed at 1-based `line` (0 = file-level error).
    Invalid {
        line: u32,
    },
}

pub fn load(dir: &Path) -> EndpointsFile {
    let path = dir.join(ENDPOINTS_FILE);
    let meta = match fs::metadata(&path) {
        Ok(m) => m,
        Err(e) if e.kind() == ErrorKind::NotFound => return EndpointsFile::Missing,
        Err(_) => return EndpointsFile::Invalid { line: 0 },
    };
    if !meta.is_file() || meta.len() > MAX_FILE_BYTES {
        return EndpointsFile::Invalid { line: 0 };
    }
    let Ok(text) = fs::read_to_string(&path) else {
        return EndpointsFile::Invalid { line: 0 };
    };
    parse_file(&text)
}

pub fn parse_file(text: &str) -> EndpointsFile {
    let text = text.strip_prefix('\u{feff}').unwrap_or(text);
    let mut out = Vec::new();
    for (idx, line) in text.lines().enumerate() {
        let line_no = (idx + 1) as u32;
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        let Some(ep) = Endpoint::parse(trimmed) else {
            return EndpointsFile::Invalid { line: line_no };
        };
        if !out.contains(&ep) {
            if out.len() >= MAX_ENDPOINTS {
                return EndpointsFile::Invalid { line: line_no };
            }
            out.push(ep);
        }
    }
    if out.is_empty() {
        return EndpointsFile::Invalid { line: 0 };
    }
    if format_endpoints(&out).len() > MAX_ADDRESS_LIST {
        return EndpointsFile::Invalid { line: 0 };
    }
    EndpointsFile::Valid(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn strips_utf8_bom_and_ignores_comments() {
        let content = "\u{feff}# Created by Notepad\r\n\r\n192.168.1.50:7390\r\nmy-pc.local:7390\r\n";
        assert_eq!(
            parse_file(content),
            EndpointsFile::Valid(vec![
                Endpoint { host: "192.168.1.50".into(), port: 7390 },
                Endpoint { host: "my-pc.local".into(), port: 7390 },
            ])
        );
    }

    #[test]
    fn reports_exact_invalid_line_and_rejects_empty_or_too_many() {
        assert_eq!(parse_file("# only comments\n\n"), EndpointsFile::Invalid { line: 0 });
        assert_eq!(parse_file("192.168.1.1:7390\nnot valid\n"), EndpointsFile::Invalid { line: 2 });
        let five = "10.0.0.1:7390\n10.0.0.2:7390\n10.0.0.3:7390\n10.0.0.4:7390\n10.0.0.5:7390\n";
        assert_eq!(parse_file(five), EndpointsFile::Invalid { line: 5 });
    }
}
