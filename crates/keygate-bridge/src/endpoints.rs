//! User-configured endpoint list (`endpoints.txt` in Keygate's data folder).
//!
//! One endpoint per line (`IPv4:port`, `[IPv6]:port`, or `hostname:port`), up to `MAX_ENDPOINTS`.
//! Blank lines and lines starting with `#` are ignored. When present and valid, `keygate-bridge`
//! advertises these endpoints directly and does not query Tailscale.

use std::fs;
use std::path::Path;

use keygate_wire::qr::{Endpoint, MAX_ENDPOINTS};

pub const ENDPOINTS_FILE: &str = "endpoints.txt";

pub fn load(dir: &Path) -> Option<Vec<Endpoint>> {
    let text = fs::read_to_string(dir.join(ENDPOINTS_FILE)).ok()?;
    parse_file(&text)
}

pub fn parse_file(text: &str) -> Option<Vec<Endpoint>> {
    let mut out = Vec::new();
    for line in text.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        let ep = Endpoint::parse(trimmed)?;
        if !out.contains(&ep) {
            if out.len() >= MAX_ENDPOINTS {
                return None;
            }
            out.push(ep);
        }
    }
    (!out.is_empty()).then_some(out)
}
