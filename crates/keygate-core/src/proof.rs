//! The session proof, format version 1. See `docs/PROOF.md`.

use base64ct::{Base64UrlUnpadded as B64, Encoding};
use ed25519_dalek::{Signature, Signer, SigningKey, VerifyingKey};

pub const LIFETIME_S: u64 = 30;
/// How far the signer's wall clock may differ from ours.
pub const SKEW_S: u64 = 5;
pub const MAX_NAME_BYTES: usize = 64;
pub const MAX_TAG_LEN: usize = 320;
/// Prefix of the signed bytes, so a session key's signature means nothing anywhere else.
pub const DOMAIN: &[u8] = b"keygate-session-proof-v1\0";

const PREFIX: &str = "kg1";
/// Public key, nonce, issue time and name length.
const FIXED: usize = 32 + 16 + 8 + 1;

/// A session: its Ed25519 public key.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct SessionId([u8; 32]);

impl SessionId {
    pub fn as_bytes(&self) -> &[u8; 32] {
        &self.0
    }
}

/// A proof whose signature and age were good when it was checked. Only [`verify`] makes one.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Proof {
    session: SessionId,
    nonce: [u8; 16],
    issued: u64,
    name: String,
}

impl Proof {
    pub fn session(&self) -> SessionId {
        self.session
    }
    pub fn nonce(&self) -> [u8; 16] {
        self.nonce
    }
    /// The name the session gave itself, cleaned by [`display_name`]. It may be empty.
    pub fn name(&self) -> &str {
        &self.name
    }
    /// The last wall-clock second at which this proof is accepted.
    pub fn last_valid(&self) -> u64 {
        self.issued.saturating_add(LIFETIME_S + SKEW_S)
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ProofError {
    Format,
    Signature,
    /// Expired, or issued in the future.
    Time,
}

/// Makes the text for `-o Tag=`. `issued` is Unix time in seconds; `nonce` must be random.
pub fn encode(key: &SigningKey, name: &str, nonce: [u8; 16], issued: u64) -> Result<String, ProofError> {
    if name.len() > MAX_NAME_BYTES {
        return Err(ProofError::Format);
    }
    let mut payload = key.verifying_key().to_bytes().to_vec();
    payload.extend(nonce);
    payload.extend(issued.to_be_bytes());
    payload.push(name.len() as u8);
    payload.extend(name.as_bytes());
    let sig = key.sign(&[DOMAIN, &payload].concat()).to_bytes();
    Ok(format!("{PREFIX}.{}.{}", B64::encode_string(&payload), B64::encode_string(&sig)))
}

/// Checks a tag against the wall clock, in Unix seconds. Whether it was used before is the machine's job.
pub fn verify(tag: &str, wall: u64) -> Result<Proof, ProofError> {
    let (payload, sig) = split(tag).ok_or(ProofError::Format)?;
    let (key, nonce, issued, name) = fields(&payload).ok_or(ProofError::Format)?;
    let name = std::str::from_utf8(name).map_err(|_| ProofError::Format)?;
    VerifyingKey::from_bytes(key)
        .and_then(|k| k.verify_strict(&[DOMAIN, &payload].concat(), &Signature::from_bytes(&sig)))
        .map_err(|_| ProofError::Signature)?;
    let proof = Proof { session: SessionId(*key), nonce: *nonce, issued: u64::from_be_bytes(*issued), name: display_name(name) };
    if !in_time(&proof, wall) {
        return Err(ProofError::Time);
    }
    Ok(proof)
}

/// Whether `proof` is neither issued in the future nor expired at `wall`.
fn in_time(proof: &Proof, wall: u64) -> bool {
    !(proof.issued > wall.saturating_add(SKEW_S) || wall > proof.last_valid())
}

/// Public key, nonce, issue time and name, if the payload is exactly that.
#[allow(clippy::type_complexity)]
fn fields(payload: &[u8]) -> Option<(&[u8; 32], &[u8; 16], &[u8; 8], &[u8])> {
    let (key, rest) = payload.split_first_chunk::<32>()?;
    let (nonce, rest) = rest.split_first_chunk::<16>()?;
    let (issued, rest) = rest.split_first_chunk::<8>()?;
    match rest.split_first() {
        Some((&len, name)) if usize::from(len) == name.len() && name.len() <= MAX_NAME_BYTES => Some((key, nonce, issued, name)),
        _ => None,
    }
}

fn split(tag: &str) -> Option<(Vec<u8>, [u8; 64])> {
    if tag.len() > MAX_TAG_LEN {
        return None;
    }
    let mut parts = tag.split('.');
    let (prefix, payload, sig) = (parts.next()?, parts.next()?, parts.next()?);
    if prefix != PREFIX || parts.next().is_some() {
        return None;
    }
    let payload = B64::decode_vec(payload).ok()?;
    let sig = B64::decode_vec(sig).ok()?.try_into().ok()?;
    (payload.len() >= FIXED).then_some((payload, sig))
}

/// Removes what could disguise text in the prompt: control characters, bidirectional controls and invisible characters.
pub fn display_name(name: &str) -> String {
    name.chars().filter(|&c| !hidden(c)).collect()
}

fn hidden(c: char) -> bool {
    c.is_control()
        || matches!(c,
            '\u{ad}' | '\u{34f}' | '\u{61c}' | '\u{115f}' | '\u{1160}' | '\u{17b4}' | '\u{17b5}' | '\u{3164}' | '\u{ffa0}'
            | '\u{180b}'..='\u{180f}' | '\u{200b}'..='\u{200f}' | '\u{2028}'..='\u{202e}' | '\u{2060}'..='\u{206f}'
            | '\u{fe00}'..='\u{fe0f}' | '\u{feff}' | '\u{fff0}'..='\u{fffb}' | '\u{e0000}'..='\u{e0fff}')
}

#[cfg(kani)]
mod kani_proofs {
    use super::*;

    #[kani::proof]
    fn time_window_is_exact() {
        let (issued, wall): (u64, u64) = (kani::any(), kani::any());
        let proof = Proof { session: SessionId([0; 32]), nonce: [0; 16], issued, name: String::new() };
        // In u128, where nothing can overflow.
        let (i, w) = (u128::from(issued), u128::from(wall));
        let skew = u128::from(SKEW_S);
        let after_issue = u128::from(LIFETIME_S) + skew;
        assert!(LIFETIME_S == 30 && SKEW_S == 5);
        assert!(in_time(&proof, wall) == (i <= w + skew && w <= i + after_issue));
        assert!(u128::from(proof.last_valid()) == (i + after_issue).min(u128::from(u64::MAX)));
        kani::cover!(in_time(&proof, wall) && wall == u64::MAX);
        kani::cover!(!in_time(&proof, wall) && issued > wall);
        kani::cover!(!in_time(&proof, wall) && wall > issued);
    }

    /// Any payload of any length up to one byte past the longest name: only the exact layout is read, all of it.
    #[kani::proof]
    #[kani::unwind(66)]
    fn payload_fields_are_exact() {
        const MOST: usize = FIXED + MAX_NAME_BYTES + 1;
        let store: [u8; MOST] = kani::any();
        let len: usize = kani::any_where(|n: &usize| *n <= MOST);
        let payload = &store[..len];
        let good = len >= FIXED && usize::from(payload[FIXED - 1]) == len - FIXED && len - FIXED <= MAX_NAME_BYTES;
        match fields(payload) {
            Some((key, nonce, issued, name)) => {
                assert!(good);
                assert!(key[..] == payload[..32] && nonce[..] == payload[32..48] && issued[..] == payload[48..56]);
                assert!(name == &payload[FIXED..]);
            }
            None => assert!(!good),
        }
        kani::cover!(fields(payload).is_some_and(|f| f.3.len() == MAX_NAME_BYTES));
        kani::cover!(len == MOST);
    }

    #[kani::proof]
    fn split_rejects_long_text() {
        const LONG: &str = match std::str::from_utf8(&[b'A'; MAX_TAG_LEN + 1]) {
            Ok(text) => text,
            Err(_) => panic!("ASCII"),
        };
        assert!(split(LONG).is_none());
    }

    /// Written apart from [`display_name`]: controls, bidirectional controls and common invisible characters.
    fn disguises(c: char) -> bool {
        matches!(u32::from(c),
            0x00..=0x1f | 0x7f..=0x9f | 0xad | 0x34f | 0x61c | 0x115f | 0x1160 | 0x17b4 | 0x17b5 | 0x180b..=0x180f
            | 0x200b..=0x200f | 0x2028..=0x202e | 0x2060..=0x206f | 0x3164 | 0xfe00..=0xfe0f | 0xfeff | 0xffa0
            | 0xfff0..=0xfffb | 0xe0000..=0xe0fff)
    }

    /// Every character there is. [`display_name`] is nothing but this filter; on symbolic text it does not finish.
    #[kani::proof]
    fn exactly_the_disguising_characters_are_hidden() {
        let c: char = kani::any();
        assert!(hidden(c) == disguises(c));
        kani::cover!(hidden(c));
        kani::cover!(!hidden(c));
    }
}
