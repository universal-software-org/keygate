//! Reading known_hosts: names for a server's host key, and the Ed25519 host keys for a name. Hashed names, patterns and
//! `@` lines are not read.

use base64ct::{Base64, Base64Unpadded, Encoding};
use sha2::{Digest, Sha256};

const ED25519: &str = "ssh-ed25519";
/// An Ed25519 public key on the wire: two length-prefixed strings.
const ED25519_PREFIX: &[u8] = b"\0\0\0\x0bssh-ed25519\0\0\0\x20";

/// (names, host key) of every usable line.
fn entries(known_hosts: &str) -> impl Iterator<Item = (Vec<&str>, Vec<u8>)> {
    known_hosts.lines().filter_map(|line| {
        let mut fields = line.split_whitespace();
        let (names, kind, key) = (fields.next()?, fields.next()?, fields.next()?);
        if names.starts_with(['#', '@', '|']) || kind != ED25519 {
            return None;
        }
        let key = Base64::decode_vec(key).ok()?;
        let good = key.starts_with(ED25519_PREFIX) && key.len() == ED25519_PREFIX.len() + 32;
        let names = names.split(',').filter(|n| !n.is_empty() && !n.contains(['*', '?', '!'])).collect();
        good.then_some((names, key))
    })
}

/// The Ed25519 host keys listed for exactly this name (`host` or `[host]:port`).
pub fn keys_for(known_hosts: &str, name: &str) -> Vec<Vec<u8>> {
    let mut keys = vec![];
    for (names, key) in entries(known_hosts) {
        if names.iter().any(|n| n.eq_ignore_ascii_case(name)) && !keys.contains(&key) {
            keys.push(key);
        }
    }
    keys
}

/// The names listed for this host key.
pub fn names_for(known_hosts: &str, key: &[u8]) -> Vec<String> {
    let mut found: Vec<String> = vec![];
    for (names, _) in entries(known_hosts).filter(|(_, k)| k == key) {
        for name in names {
            if !found.iter().any(|f| f == name) {
                found.push(name.to_owned());
            }
        }
    }
    found
}

/// Every Ed25519 host key with its names, in the order of the file.
pub fn servers(known_hosts: &str) -> Vec<(Vec<String>, Vec<u8>)> {
    let mut found: Vec<(Vec<String>, Vec<u8>)> = vec![];
    for (names, key) in entries(known_hosts).filter(|(names, _)| !names.is_empty()) {
        let at = found.iter().position(|(_, k)| *k == key).unwrap_or_else(|| {
            found.push((vec![], key));
            found.len() - 1
        });
        for name in names {
            if !found[at].0.iter().any(|f| f == name) {
                found[at].0.push(name.to_owned());
            }
        }
    }
    found
}

/// The line for a server's authorized_keys.
pub fn public_line(blob: &[u8], name: &str) -> String {
    format!("{ED25519} {} {name}", Base64::encode_string(blob))
}

/// `SHA256:...`, as OpenSSH shows it.
pub fn fingerprint(blob: &[u8]) -> String {
    format!("SHA256:{}", Base64Unpadded::encode_string(&Sha256::digest(blob)))
}
