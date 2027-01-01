//! Taking the seed out of an OpenSSH private key, and making one from a seed.

use ed25519_dalek::SigningKey;
use ssh_key::private::{EcdsaKeypair, Ed25519Keypair, Ed25519PrivateKey, KeypairData};
use ssh_key::public::Ed25519PublicKey;
use ssh_key::{LineEnding, PrivateKey};
use zeroize::Zeroizing;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ImportError {
    Format,
    Encrypted,
    NotEd25519,
    Unsupported,
}

/// Supported OpenSSH private key material extracted from an unencrypted OpenSSH key file.
#[derive(Clone, PartialEq, Eq)]
pub enum ImportedKey {
    Ed25519(Zeroizing<[u8; 32]>),
    EcdsaP384(Zeroizing<[u8; 48]>),
}

/// Parses an unencrypted OpenSSH private key supporting `ssh-ed25519` and `ecdsa-sha2-nistp384`.
pub fn key_from_openssh(text: &str) -> Result<ImportedKey, ImportError> {
    let mut pem = Zeroizing::new(String::with_capacity(text.len() + 1));
    pem.extend(text.trim().chars().filter(|&c| c != '\r'));
    pem.push('\n');
    let key = PrivateKey::from_openssh(pem.as_bytes()).map_err(|_| ImportError::Format)?;
    if key.is_encrypted() {
        return Err(ImportError::Encrypted);
    }
    match key.key_data() {
        KeypairData::Ed25519(pair) => Ok(ImportedKey::Ed25519(Zeroizing::new(pair.private.to_bytes()))),
        KeypairData::Ecdsa(EcdsaKeypair::NistP384 { private, .. }) => {
            let scalar: [u8; 48] = private.as_slice().try_into().map_err(|_| ImportError::Format)?;
            Ok(ImportedKey::EcdsaP384(Zeroizing::new(scalar)))
        }
        _ => Err(ImportError::Unsupported),
    }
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
