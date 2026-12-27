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
    let (key, rest) = payload.split_first_chunk::<32>().ok_or(ProofError::Format)?;
    let (nonce, rest) = rest.split_first_chunk::<16>().ok_or(ProofError::Format)?;
    let (issued, rest) = rest.split_first_chunk::<8>().ok_or(ProofError::Format)?;
    let name = match rest.split_first() {
        Some((&len, name)) if usize::from(len) == name.len() && name.len() <= MAX_NAME_BYTES => name,
        _ => return Err(ProofError::Format),
    };
    let name = std::str::from_utf8(name).map_err(|_| ProofError::Format)?;
    VerifyingKey::from_bytes(key)
        .and_then(|k| k.verify_strict(&[DOMAIN, &payload].concat(), &Signature::from_bytes(&sig)))
        .map_err(|_| ProofError::Signature)?;
    let proof = Proof { session: SessionId(*key), nonce: *nonce, issued: u64::from_be_bytes(*issued), name: display_name(name) };
    if proof.issued > wall.saturating_add(SKEW_S) || wall > proof.last_valid() {
        return Err(ProofError::Time);
    }
    Ok(proof)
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
    let hidden = |c: char| {
        c.is_control()
            || matches!(c,
                '\u{ad}' | '\u{34f}' | '\u{61c}' | '\u{115f}' | '\u{1160}' | '\u{17b4}' | '\u{17b5}' | '\u{3164}' | '\u{ffa0}'
                | '\u{180b}'..='\u{180f}' | '\u{200b}'..='\u{200f}' | '\u{2028}'..='\u{202e}' | '\u{2060}'..='\u{206f}'
                | '\u{fe00}'..='\u{fe0f}' | '\u{feff}' | '\u{fff0}'..='\u{fffb}' | '\u{e0000}'..='\u{e0fff}')
    };
    name.chars().filter(|&c| !hidden(c)).collect()
}
