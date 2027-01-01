//! Taking the seed out of an OpenSSH private key, and making one from a seed.

use std::path::{Path, PathBuf};

use crate::broker::{MAX_KEY_TEXT, key_id};
use ed25519_dalek::SigningKey;
use ssh_key::private::{EcdsaKeypair, Ed25519Keypair, Ed25519PrivateKey, KeypairData};
use ssh_key::public::Ed25519PublicKey;
use ssh_key::{LineEnding, PrivateKey};
use zeroize::Zeroizing;

use crate::cmdline::clean;
use crate::files;
use crate::hosts::fingerprint;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ImportError {
    Format,
    Encrypted,
    WrongPassphrase,
    NotEd25519,
    Unsupported,
}

/// Supported OpenSSH private key material extracted from an unencrypted OpenSSH key file.
#[derive(Clone, PartialEq, Eq)]
pub enum ImportedKey {
    Ed25519(Zeroizing<[u8; 32]>),
    EcdsaP384(Zeroizing<[u8; 48]>),
}

/// A private key or a passphrase, wiped when dropped and never shown by `Debug`.
#[derive(Clone, Default, PartialEq, Eq)]
pub struct Secret(pub Zeroizing<String>);

impl std::fmt::Debug for Secret {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(if self.0.is_empty() { "Secret(empty)" } else { "Secret(..)" })
    }
}

/// What an OpenSSH private key file says without its passphrase.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct KeyPreview {
    pub public: [u8; 32],
    pub fingerprint: String,
    /// Empty for an encrypted key, whose comment is encrypted too.
    pub comment: String,
    pub encrypted: bool,
}

/// A key file in the user's `.ssh` folder that can be imported.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SshCandidate {
    pub path: PathBuf,
    pub file_name: String,
    pub fingerprint: String,
    pub comment: String,
    pub encrypted: bool,
}

/// Reads the file's text, whatever its line ends, without decrypting anything.
fn parse(text: &str) -> Result<PrivateKey, ImportError> {
    let mut pem = Zeroizing::new(String::with_capacity(text.len() + 1));
    pem.extend(text.trim().chars().filter(|&c| c != '\r'));
    pem.push('\n');
    PrivateKey::from_openssh(pem.as_bytes()).map_err(|_| ImportError::Format)
}

fn material(key: &PrivateKey) -> Result<ImportedKey, ImportError> {
    match key.key_data() {
        KeypairData::Ed25519(pair) => Ok(ImportedKey::Ed25519(Zeroizing::new(pair.private.to_bytes()))),
        KeypairData::Ecdsa(EcdsaKeypair::NistP384 { private, .. }) => {
            let scalar: [u8; 48] = private.as_slice().try_into().map_err(|_| ImportError::Format)?;
            Ok(ImportedKey::EcdsaP384(Zeroizing::new(scalar)))
        }
        _ => Err(ImportError::Unsupported),
    }
}

/// Parses an unencrypted OpenSSH private key supporting `ssh-ed25519` and `ecdsa-sha2-nistp384`.
pub fn key_from_openssh(text: &str) -> Result<ImportedKey, ImportError> {
    let key = parse(text)?;
    if key.is_encrypted() {
        return Err(ImportError::Encrypted);
    }
    material(&key)
}

/// What the key is, from the part of the file that is never encrypted. Only Ed25519 keys.
pub fn inspect_openssh(text: &str) -> Result<KeyPreview, ImportError> {
    let key = parse(text)?;
    let public = key.public_key().key_data().ed25519().ok_or(ImportError::NotEd25519)?.0;
    Ok(KeyPreview {
        public,
        fingerprint: fingerprint(key_id(&public).blob()),
        comment: key.comment().to_owned(),
        encrypted: key.is_encrypted(),
    })
}

/// The keys in `ssh_dir` that keygate does not have yet, by file name. Links are left out, as "Delete the file" on one
/// would leave the key where it is.
pub fn discover_ssh_keys(ssh_dir: &Path, existing_public_keys: &[[u8; 32]]) -> Vec<SshCandidate> {
    let entries = std::fs::read_dir(ssh_dir).into_iter().flatten().flatten();
    let mut found: Vec<SshCandidate> = entries
        .filter_map(|entry| {
            let file_name = entry.file_name().into_string().ok()?;
            let lower = file_name.to_ascii_lowercase();
            let other = lower.ends_with(".pub")
                || lower == "config"
                || lower.starts_with("known_hosts")
                || lower.starts_with("authorized_keys");
            // Of the entry itself, not of what a link points to.
            let about = entry.metadata().ok()?;
            if other || !about.is_file() || about.len() > MAX_KEY_TEXT {
                return None;
            }
            let path = entry.path();
            let key = inspect_openssh(&files::read_secret(&path, MAX_KEY_TEXT).ok()?).ok()?;
            (!existing_public_keys.contains(&key.public)).then(|| SshCandidate {
                path,
                file_name,
                fingerprint: key.fingerprint,
                comment: clean(&key.comment),
                encrypted: key.encrypted,
            })
        })
        .collect();
    found.sort_by(|a, b| a.file_name.cmp(&b.file_name));
    found
}

/// The key as an unprotected OpenSSH private key file.
pub fn openssh_from_seed(seed: &[u8; 32], comment: &str) -> Option<Zeroizing<String>> {
    let public = Ed25519PublicKey(SigningKey::from_bytes(seed).verifying_key().to_bytes());
    let pair = Ed25519Keypair { public, private: Ed25519PrivateKey::from_bytes(seed) };
    PrivateKey::new(KeypairData::Ed25519(pair), comment).ok()?.to_openssh(LineEnding::LF).ok()
}

pub fn seed_from_openssh(text: &str) -> Result<Zeroizing<[u8; 32]>, ImportError> {
    seed_from_openssh_with_passphrase(text, None)
}

/// The seed of an Ed25519 key, decrypted with `passphrase` if the file has one.
pub fn seed_from_openssh_with_passphrase(text: &str, passphrase: Option<&str>) -> Result<Zeroizing<[u8; 32]>, ImportError> {
    let mut key = parse(text)?;
    if key.is_encrypted() {
        let passphrase = passphrase.filter(|p| !p.is_empty()).ok_or(ImportError::Encrypted)?;
        key = key.decrypt(passphrase).map_err(|_| ImportError::WrongPassphrase)?;
    }
    match material(&key) {
        Ok(ImportedKey::Ed25519(seed)) => Ok(seed),
        Ok(_) | Err(ImportError::Unsupported) => Err(ImportError::NotEd25519),
        Err(e) => Err(e),
    }
}
