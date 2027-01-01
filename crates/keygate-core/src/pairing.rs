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
    /// Optional RSA-2048 SPKI DER public key for warm split-secret phone unlock.
    pub unlock: Option<Vec<u8>>,
}

const DOMAIN: &[u8] = b"keygate-pairing-code-v1\0";
const DOMAIN_V2: &[u8] = b"keygate-pairing-code-v2\0";
/// 32 characters, none that looks like another.
const ALPHABET: &[u8; 32] = b"23456789ABCDEFGHJKLMNPQRSTUVWXYZ";
const LENGTH: u32 = 12;

/// Twelve characters, 60 bits, in groups of four.
pub fn code(attempt: &Attempt) -> String {
    let a = attempt;
    let domain = if a.unlock.is_some() { DOMAIN_V2 } else { DOMAIN };
    let mut hash = Sha256::new_with_prefix(domain);
    for field in [&a.secret[..], &a.fingerprint, a.address.as_bytes(), &a.approval, &a.connection, a.name.as_bytes()] {
        hash.update((field.len() as u32).to_be_bytes());
        hash.update(field);
    }
    if let Some(unlock) = &a.unlock {
        hash.update((unlock.len() as u32).to_be_bytes());
        hash.update(unlock);
    }
    let first: [u8; 8] = std::array::from_fn({
        let digest = hash.finalize();
        move |i| digest[i]
    });
    grouped(u64::from_be_bytes(first)).iter().map(|&b| char::from(b)).collect()
}

/// The top 60 of `bits` as the code.
fn grouped(bits: u64) -> [u8; 14] {
    let mut out = [b'-'; 14];
    for i in 0..LENGTH {
        out[(i + i / 4) as usize] = ALPHABET[(bits >> (59 - 5 * i) & 31) as usize];
    }
    out
}

#[cfg(kani)]
mod kani_proofs {
    use super::*;

    #[kani::proof]
    #[kani::unwind(34)]
    fn code_shows_the_top_60_bits() {
        let bits: u64 = kani::any();
        let out = grouped(bits);
        assert!(out[4] == b'-' && out[9] == b'-');
        let mut back = 0u64;
        for (i, c) in out.iter().enumerate() {
            if i != 4 && i != 9 {
                let value = ALPHABET.iter().position(|a| a == c);
                back = back << 5 | value.unwrap() as u64;
            }
        }
        assert!(back == bits >> 4);
    }
}
