//! The app's own list of keys and the servers they are for, taken when pairing. Server names come from here only.

use base64ct::{Base64Unpadded, Encoding};
use keygate_wire::phone::Key;
use sha2::{Digest, Sha256};

use crate::{Refusal, clean};

const MAX_NAME: usize = 100;

pub fn parse(text: &str) -> Result<Vec<Key>, Refusal> {
    if text.is_empty() {
        return Ok(vec![]);
    }
    serde_json::from_str(text).map_err(|_| "The stored list of keys cannot be read.")
}

pub fn text(keys: &[Key]) -> String {
    serde_json::to_string(keys).unwrap_or_default()
}

/// As `ssh` writes a host or user key's fingerprint.
pub fn fingerprint(blob: &[u8]) -> String {
    format!("SHA256:{}", Base64Unpadded::encode_string(&Sha256::digest(blob)))
}

/// The SSH wire form of an Ed25519 public key.
pub fn key_blob(public: &[u8]) -> Vec<u8> {
    let mut out = vec![];
    for field in [&b"ssh-ed25519"[..], public] {
        out.extend((field.len() as u32).to_be_bytes());
        out.extend(field);
    }
    out
}

/// A list in words, one line for each key and server, for the user to confirm.
pub fn describe(keys: &[Key]) -> Vec<String> {
    let mut lines = vec![];
    for key in keys {
        let name = clean(&key.name, MAX_NAME);
        lines.push(format!("Key {name} ({})", fingerprint(&key_blob(&key.public))));
        for server in &key.servers {
            let server_name = clean(&server.name, MAX_NAME);
            lines.push(format!("{name} → server {server_name} ({})", fingerprint(&server.key)));
        }
    }
    lines
}

/// What is different in `new`: what would be added and what would go.
pub fn changes(old: &[Key], new: &[Key]) -> Vec<String> {
    let (before, after) = (describe(old), describe(new));
    let added = after.iter().filter(|l| !before.contains(l)).map(|l| format!("New: {l}"));
    let removed = before.iter().filter(|l| !after.contains(l)).map(|l| format!("Gone: {l}"));
    added.chain(removed).collect()
}
