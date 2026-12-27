//! Taking the seed out of an OpenSSH private key, and making one from a seed.

use ed25519_dalek::SigningKey;
use ssh_key::private::{Ed25519Keypair, Ed25519PrivateKey, KeypairData};
use ssh_key::public::Ed25519PublicKey;
use ssh_key::{LineEnding, PrivateKey};
use zeroize::Zeroizing;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ImportError {
    Format,
    Encrypted,
    NotEd25519,
}

/// The key as an unprotected OpenSSH private key file.
pub fn openssh_from_seed(seed: &[u8; 32], comment: &str) -> Option<Zeroizing<String>> {
    let public = Ed25519PublicKey(SigningKey::from_bytes(seed).verifying_key().to_bytes());
    let pair = Ed25519Keypair { public, private: Ed25519PrivateKey::from_bytes(seed) };
    PrivateKey::new(KeypairData::Ed25519(pair), comment).ok()?.to_openssh(LineEnding::LF).ok()
}

pub fn seed_from_openssh(text: &str) -> Result<Zeroizing<[u8; 32]>, ImportError> {
    // Room for the whole text up front, so no half-filled copy of the key is left behind by a reallocation.
    let mut pem = Zeroizing::new(String::with_capacity(text.len() + 1));
    pem.extend(text.trim().chars().filter(|&c| c != '\r'));
    pem.push('\n');
    let key = PrivateKey::from_openssh(pem.as_bytes()).map_err(|_| ImportError::Format)?;
    if key.is_encrypted() {
        return Err(ImportError::Encrypted);
    }
    match key.key_data() {
        KeypairData::Ed25519(pair) => Ok(Zeroizing::new(pair.private.to_bytes())),
        _ => Err(ImportError::NotEd25519),
    }
}
