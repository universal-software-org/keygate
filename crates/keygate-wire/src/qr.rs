//! The text of the QR code that pairs a phone.
//!
//! Single IPv4 endpoints emit `keygate-pair-1` for backward compatibility with older APKs.
//! IPv6, DNS hostnames, or multiple endpoints (up to `MAX_ENDPOINTS`) emit `keygate-pair-2`.

use std::net::{Ipv4Addr, Ipv6Addr, SocketAddrV4, SocketAddrV6};

use base64ct::{Base64UrlUnpadded, Encoding};

const PREFIX_V1: &str = "keygate-pair-1";
const PREFIX_V2: &str = "keygate-pair-2";

pub const MAX_ENDPOINTS: usize = 4;
pub const MAX_HOST: usize = 253;
/// Maximum formatted length of the comma-separated endpoint list so a `keygate-pair-2` QR stays within 512 bytes
/// (`keygate-pair-2|` = 15, two `|` = 2, two 32-byte base64url fields = 86; 512 - 103 = 409).
pub const MAX_ADDRESS_LIST: usize = 409;

#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct Endpoint {
    pub host: String,
    pub port: u16,
}

impl Endpoint {
    pub fn parse(raw: &str) -> Option<Self> {
        let s = raw.trim();
        if s.is_empty() || s.bytes().any(|b| b <= 0x20 || b == b',' || b == b'|' || b >= 0x7f) {
            return None;
        }
        // IPv4:port
        if let Ok(v4) = s.parse::<SocketAddrV4>() {
            if v4.port() == 0 {
                return None;
            }
            return Some(Endpoint { host: v4.ip().to_string(), port: v4.port() });
        }
        // [IPv6]:port (no scope_id)
        if s.starts_with('[') {
            if s.contains('%') {
                return None;
            }
            let v6 = s.parse::<SocketAddrV6>().ok()?;
            if v6.port() == 0 || v6.scope_id() != 0 {
                return None;
            }
            return Some(Endpoint { host: v6.ip().to_string(), port: v6.port() });
        }
        // hostname:port
        let (host_raw, port_raw) = s.rsplit_once(':')?;
        let port: u16 = port_raw.parse().ok()?;
        if port == 0 || host_raw.is_empty() || host_raw.len() > MAX_HOST {
            return None;
        }
        let host = host_raw.to_ascii_lowercase();
        if !valid_hostname(&host) {
            return None;
        }
        Some(Endpoint { host, port })
    }

    pub fn format(&self) -> String {
        if self.host.parse::<Ipv6Addr>().is_ok() {
            format!("[{}]:{}", self.host, self.port)
        } else {
            format!("{}:{}", self.host, self.port)
        }
    }

    pub fn as_v4(&self) -> Option<SocketAddrV4> {
        let ip = self.host.parse::<Ipv4Addr>().ok()?;
        Some(SocketAddrV4::new(ip, self.port))
    }
}

fn valid_hostname(host: &str) -> bool {
    // A leading, trailing or doubled dot makes an empty label.
    let mut all_digits_or_dots = true;
    for label in host.as_bytes().split(|&b| b == b'.') {
        if label.is_empty() || label.len() > 63 || label.starts_with(b"-") || label.ends_with(b"-") {
            return false;
        }
        if !label.iter().all(|&b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-') {
            return false;
        }
        if !label.iter().all(u8::is_ascii_digit) {
            all_digits_or_dots = false;
        }
    }
    // Reject malformed all-numeric strings that aren't valid IPv4 (already handled above).
    !all_digits_or_dots
}

/// Parses 1..=MAX_ENDPOINTS comma-separated endpoints, deduplicated in order.
pub fn parse_endpoints(text: &str) -> Option<Vec<Endpoint>> {
    let mut out = Vec::new();
    for part in text.split(',') {
        add_endpoint(&mut out, Endpoint::parse(part)?)?;
    }
    if out.is_empty() || format_endpoints(&out).len() > MAX_ADDRESS_LIST {
        return None;
    }
    Some(out)
}

/// Appends `ep` unless it is listed already. `None`: the list is full.
fn add_endpoint(out: &mut Vec<Endpoint>, ep: Endpoint) -> Option<()> {
    if !out.contains(&ep) {
        if out.len() >= MAX_ENDPOINTS {
            return None;
        }
        out.push(ep);
    }
    Some(())
}

pub fn format_endpoints(endpoints: &[Endpoint]) -> String {
    endpoints.iter().map(Endpoint::format).collect::<Vec<_>>().join(",")
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Qr {
    /// 1..=MAX_ENDPOINTS endpoints the phone may try (IPv4, IPv6, or hostname + port).
    pub endpoints: Vec<Endpoint>,
    /// SHA-256 of the bridge's certificate, which the phone pins.
    pub fingerprint: [u8; 32],
    /// Valid once, for two minutes.
    pub secret: [u8; 32],
}

impl Qr {
    pub fn text(&self) -> String {
        let encode = Base64UrlUnpadded::encode_string;
        let is_v1 = self.endpoints.len() == 1 && self.endpoints[0].as_v4().is_some();
        let prefix = if is_v1 { PREFIX_V1 } else { PREFIX_V2 };
        let addr = format_endpoints(&self.endpoints);
        format!("{prefix}|{addr}|{}|{}", encode(&self.fingerprint), encode(&self.secret))
    }

    pub fn parse(text: &str) -> Option<Qr> {
        let mut parts = text.split('|');
        let mut part = || parts.next();
        let (prefix, addr_str, fingerprint, secret) = (part()?, part()?, part()?, part()?);
        if part().is_some() {
            return None;
        }
        let endpoints = match prefix {
            PREFIX_V1 => {
                let v4: SocketAddrV4 = addr_str.parse().ok()?;
                if v4.port() == 0 {
                    return None;
                }
                vec![Endpoint { host: v4.ip().to_string(), port: v4.port() }]
            }
            PREFIX_V2 => parse_endpoints(addr_str)?,
            _ => return None,
        };
        let bytes = |text: &str| <[u8; 32]>::try_from(Base64UrlUnpadded::decode_vec(text).ok()?).ok();
        Some(Qr { endpoints, fingerprint: bytes(fingerprint)?, secret: bytes(secret)? })
    }
}

#[cfg(kani)]
mod kani_proofs {
    //! `Endpoint::parse`, `parse_endpoints` and `Qr::parse` on symbolic text are not here: behind each search through the
    //! text the checker follows the address parsers and the formatter, and does not finish. The tests in `tests/` cover
    //! them.

    use super::*;

    /// What would let an address break out of its place in the list or in the QR text.
    fn delimits(b: u8) -> bool {
        b <= 0x20 || b >= 0x7f || b == b',' || b == b'|'
    }

    #[kani::proof]
    #[kani::unwind(6)]
    fn hostname_keeps_to_its_alphabet() {
        let store: [u8; 3] = kani::any_where(|b: &[u8; 3]| b.iter().all(u8::is_ascii));
        let host = std::str::from_utf8(&store).unwrap();
        if valid_hostname(host) {
            assert!(store.iter().all(|&b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-' || b == b'.'));
            assert!(!store.iter().all(|&b| b.is_ascii_digit() || b == b'.'));
            assert!(store[0] != b'.' && store[0] != b'-' && store[2] != b'.' && store[2] != b'-');
            assert!(!store.windows(2).any(|pair| pair == b".."));
        }
        kani::cover!(valid_hostname(host));
    }

    /// One step from a list with room for one and from a full one: it takes what is new while there is room, and nothing
    /// else.
    #[kani::proof]
    #[kani::unwind(8)]
    fn endpoint_list_is_limited() {
        let at = |port| Endpoint { host: String::new(), port };
        for before in [MAX_ENDPOINTS - 1, MAX_ENDPOINTS] {
            let mut out: Vec<Endpoint> = (1..=before as u16).map(at).collect();
            let port: u16 = kani::any();
            let known = port >= 1 && usize::from(port) <= before;
            let added = add_endpoint(&mut out, at(port));
            assert!(added.is_some() == (known || before < MAX_ENDPOINTS));
            assert!(out.len() == before + usize::from(!known && before < MAX_ENDPOINTS));
            kani::cover!(added.is_none());
            kani::cover!(out.len() > before);
        }
    }
}
