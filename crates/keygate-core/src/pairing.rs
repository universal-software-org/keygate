//! The code that both screens show when a phone is paired. It is made from everything the two sides exchanged, so another
//! program in between cannot make both show the same one. See `docs/VAULT.md`.

use sha2::{Digest, Sha256};

/// What the phone sent, and everything exchanged before.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Attempt {
    /// The one-time secret of the QR code.
    pub secret: Vec<u8>,
    /// Of the PC's certificate.
    pub fingerprint: Vec<u8>,
    pub address: String,
    /// The phone's two public keys, as uncompressed P-256 points.
    pub approval: Vec<u8>,
    pub connection: Vec<u8>,
    /// What the phone calls itself.
    pub name: String,
}

const DOMAIN: &[u8] = b"keygate-pairing-code-v1\0";
/// 32 characters, none that looks like another.
const ALPHABET: &[u8; 32] = b"23456789ABCDEFGHJKLMNPQRSTUVWXYZ";
const LENGTH: u32 = 12;

/// Twelve characters, 60 bits, in groups of four.
pub fn code(attempt: &Attempt) -> String {
    let a = attempt;
    let mut hash = Sha256::new_with_prefix(DOMAIN);
    for field in [&a.secret[..], &a.fingerprint, a.address.as_bytes(), &a.approval, &a.connection, a.name.as_bytes()] {
        hash.update((field.len() as u32).to_be_bytes());
        hash.update(field);
    }
    let first: [u8; 8] = std::array::from_fn({
        let digest = hash.finalize();
        move |i| digest[i]
    });
    let bits = u64::from_be_bytes(first);
    let characters = (0..LENGTH).map(|i| char::from(ALPHABET[(bits >> (59 - 5 * i) & 31) as usize]));
    let mut out = String::new();
    for (i, c) in characters.enumerate() {
        if i > 0 && i % 4 == 0 {
            out.push('-');
        }
        out.push(c);
    }
    out
}
