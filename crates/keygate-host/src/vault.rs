//! The vault: a second copy of the key seeds, which one Windows Hello touch opens. Nothing is signed while it is locked, and
//! a paired phone approves with its copies. See `docs/VAULT.md`. As with a key file, everything but the encrypted seeds is GCM associated data, and nothing in the file
//! is believed until it has decrypted.

use aes_gcm::aead::{Aead, KeyInit, Payload};
use aes_gcm::{Aes256Gcm, Nonce};
use ed25519_dalek::SigningKey;
use hkdf::Hkdf;
use keygate_core::approval::PhoneKey;
use keygate_core::machine::Phone;
use sha2::{Digest, Sha256};
use zeroize::Zeroizing;

/// The paired phone as the vault keeps it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PairedPhone {
    /// Random, made at pairing; every approval signs it.
    pub pairing: [u8; 16],
    /// Its approval key, as an uncompressed P-256 point.
    pub approval: [u8; 65],
    /// Its connection key, with which it only fetches requests.
    pub connection: [u8; 65],
    pub name: String,
}

impl PairedPhone {
    /// What the machine knows of it. `None`: the approval key is not a P-256 key.
    pub fn machine_phone(&self) -> Option<Phone> {
        Some(Phone { pairing: self.pairing, key: PhoneKey::from_sec1(&self.approval).ok()? })
    }
}

/// A key in the vault.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Entry {
    pub public: [u8; 32],
    /// [`file_hash`] of the key file the seed was taken from.
    pub file_hash: [u8; 32],
}

/// A vault file as read. The public fields are believed only once [`Vault::open`] has succeeded.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Vault {
    /// As read, so that an old file is checked as it was written.
    version: u8,
    pub phone: Option<PairedPhone>,
    pub challenge: [u8; 32],
    pub entries: Vec<Entry>,
    nonce: [u8; 12],
    sealed: Vec<u8>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum VaultError {
    /// Not a vault of this version, or too large to be one.
    Format,
    /// Changed since it was written, or the wrong Hello signature.
    Decrypt,
    Random,
}

const MAGIC: &[u8] = b"keygate-vault";
/// What is written. [`PHONE_ALWAYS`] is still read.
const VERSION: u8 = 2;
/// The first version: a phone is always there, with no byte that says so.
const PHONE_ALWAYS: u8 = 1;
/// Larger than any vault keygate writes.
pub const MAX_VAULT: usize = 64 * 1024;
const CHALLENGE_DOMAIN: &[u8] = b"keygate-vault-challenge-v1\0";
const KEY_DOMAIN: &[u8] = b"keygate-vault-key-v1";
const SEED: usize = 32;
const TAG: usize = 16;

/// What to give to Hello for the vault with this challenge.
pub fn hello_message(challenge: &[u8; 32]) -> Vec<u8> {
    [CHALLENGE_DOMAIN, challenge].concat()
}

/// What ties a seed to the exact key file it came from.
pub fn file_hash(bytes: &[u8]) -> [u8; 32] {
    Sha256::digest(bytes).into()
}

fn cipher(challenge: &[u8; 32], signature: &[u8]) -> Result<Aes256Gcm, VaultError> {
    let mut key = Zeroizing::new([0u8; 32]);
    Hkdf::<Sha256>::new(Some(challenge), signature).expand(KEY_DOMAIN, key.as_mut()).map_err(|_| VaultError::Decrypt)?;
    Aes256Gcm::new_from_slice(key.as_ref()).map_err(|_| VaultError::Decrypt)
}

fn put(out: &mut Vec<u8>, s: &[u8]) {
    out.extend((s.len() as u32).to_be_bytes());
    out.extend_from_slice(s);
}

struct Reader<'a>(&'a [u8]);

impl<'a> Reader<'a> {
    fn take(&mut self, n: usize) -> Result<&'a [u8], VaultError> {
        let (head, tail) = self.0.split_at_checked(n).ok_or(VaultError::Format)?;
        self.0 = tail;
        Ok(head)
    }
    fn array<const N: usize>(&mut self) -> Result<[u8; N], VaultError> {
        self.take(N)?.try_into().map_err(|_| VaultError::Format)
    }
    fn count(&mut self) -> Result<usize, VaultError> {
        usize::try_from(u32::from_be_bytes(self.array()?)).map_err(|_| VaultError::Format)
    }
    fn text(&mut self) -> Result<String, VaultError> {
        let n = self.count()?;
        String::from_utf8(self.take(n)?.to_vec()).map_err(|_| VaultError::Format)
    }
}

impl Vault {
    /// A vault of these keys, with a new nonce.
    pub fn seal(
        phone: Option<PairedPhone>,
        challenge: [u8; 32],
        keys: &[(Entry, Zeroizing<[u8; SEED]>)],
        signature: &[u8],
    ) -> Result<Vault, VaultError> {
        let mut nonce = [0; 12];
        getrandom::fill(&mut nonce).map_err(|_| VaultError::Random)?;
        let entries = keys.iter().map(|k| k.0).collect();
        let mut vault = Vault { version: VERSION, phone, challenge, entries, nonce, sealed: vec![] };
        // Its full size at once, so that no copy of a seed is left behind by a reallocation.
        let mut plain = Zeroizing::new(Vec::with_capacity(keys.len() * SEED));
        keys.iter().for_each(|k| plain.extend_from_slice(k.1.as_ref()));
        let aad = vault.header();
        vault.sealed = cipher(&challenge, signature)?
            .encrypt(Nonce::from_slice(&nonce), Payload { msg: &plain, aad: &aad })
            .map_err(|_| VaultError::Decrypt)?;
        if aad.len() + vault.sealed.len() > MAX_VAULT {
            return Err(VaultError::Format);
        }
        Ok(vault)
    }

    /// Written in an old version, so to be written anew.
    pub fn outdated(&self) -> bool {
        self.version != VERSION
    }

    /// The seeds in the order of [`Vault::entries`], if nothing was changed and `signature` is the one it was sealed with.
    pub fn open(&self, signature: &[u8]) -> Result<Vec<Zeroizing<[u8; SEED]>>, VaultError> {
        let aad = self.header();
        let plain = cipher(&self.challenge, signature)?
            .decrypt(Nonce::from_slice(&self.nonce), Payload { msg: &self.sealed, aad: &aad })
            .map_err(|_| VaultError::Decrypt)?;
        let plain = Zeroizing::new(plain);
        if plain.len() != self.entries.len() * SEED {
            return Err(VaultError::Decrypt);
        }
        let seeds = self.entries.iter().zip(plain.as_chunks::<SEED>().0).map(|(entry, bytes)| {
            let mut seed = Zeroizing::new([0; SEED]);
            seed.copy_from_slice(bytes);
            let mine = SigningKey::from_bytes(&seed).verifying_key().to_bytes() == entry.public;
            mine.then_some(seed).ok_or(VaultError::Decrypt)
        });
        seeds.collect()
    }

    /// Everything but the ciphertext: what GCM authenticates.
    fn header(&self) -> Vec<u8> {
        let mut out = MAGIC.to_vec();
        out.push(self.version);
        out.extend(self.challenge);
        out.extend(self.nonce);
        if self.version != PHONE_ALWAYS {
            out.push(self.phone.is_some().into());
        }
        if let Some(phone) = &self.phone {
            out.extend(phone.pairing);
            out.extend(phone.approval);
            out.extend(phone.connection);
            put(&mut out, phone.name.as_bytes());
        }
        out.extend((self.entries.len() as u32).to_be_bytes());
        for entry in &self.entries {
            out.extend(entry.public);
            out.extend(entry.file_hash);
        }
        out
    }

    pub fn encode(&self) -> Vec<u8> {
        let mut out = self.header();
        out.extend(&self.sealed);
        out
    }

    pub fn decode(bytes: &[u8]) -> Result<Vault, VaultError> {
        let mut r = Reader(bytes);
        if bytes.len() > MAX_VAULT || r.take(MAGIC.len())? != MAGIC {
            return Err(VaultError::Format);
        }
        let [version] = r.array()?;
        if version != VERSION && version != PHONE_ALWAYS {
            return Err(VaultError::Format);
        }
        let (challenge, nonce) = (r.array()?, r.array()?);
        let paired = match version {
            PHONE_ALWAYS => [1],
            _ => r.array()?,
        };
        let phone = match paired {
            [0] => None,
            [1] => {
                let phone = PairedPhone { pairing: r.array()?, approval: r.array()?, connection: r.array()?, name: r.text()? };
                if phone.machine_phone().is_none() || PhoneKey::from_sec1(&phone.connection).is_err() {
                    return Err(VaultError::Format);
                }
                Some(phone)
            }
            _ => return Err(VaultError::Format),
        };
        let mut entries: Vec<Entry> = vec![];
        for _ in 0..r.count()? {
            let entry = Entry { public: r.array()?, file_hash: r.array()? };
            if entries.iter().any(|e| e.public == entry.public) {
                return Err(VaultError::Format);
            }
            entries.push(entry);
        }
        if r.0.len() != entries.len() * SEED + TAG {
            return Err(VaultError::Format);
        }
        Ok(Vault { version, phone, challenge, entries, nonce, sealed: r.0.to_vec() })
    }
}
