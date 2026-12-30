//! One file per key. Everything but the encrypted seed is GCM associated data, so changing any of it breaks decryption.

use aes_gcm::aead::{Aead, KeyInit, Payload};
use aes_gcm::{Aes256Gcm, Nonce};
use ed25519_dalek::SigningKey;
use hkdf::Hkdf;
use keygate_core::machine::WindowTime;
use sha2::Sha256;
use zeroize::Zeroizing;

/// A server the key is meant for.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Pinned {
    /// The name it had in known_hosts, for the prompt.
    pub name: String,
    /// Its host key as it appears on the wire.
    pub key: Vec<u8>,
}

/// What can be chosen about a key.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Settings {
    pub comment: String,
    /// The time its approval button offers.
    pub time: WindowTime,
    pub end_on_lock: bool,
    /// A window allowed for this key covers every session on the PC, not only the one that asked.
    pub shared: bool,
    pub pinned: Vec<Pinned>,
}

/// A key file as read. The public fields are believed only once [`Record::unlock`] has succeeded.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Record {
    pub public: [u8; 32],
    pub settings: Settings,
    pub challenge: [u8; 32],
    nonce: [u8; 12],
    sealed: [u8; 48],
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum StoreError {
    /// Not a key file of this version, or too large to be one.
    Format,
    /// Changed since it was written, or the wrong Hello signature.
    Decrypt,
    Random,
}

const MAGIC: &[u8] = b"keygate-key";
const VERSION: u8 = 1;
/// The same for a shared key. Only such a key gets it, so that an older keygate refuses it rather than take it for one that is
/// not shared. Like everything in the header, it is authenticated.
const VERSION_SHARED: u8 = 2;
/// Larger than any key file keygate writes.
pub const MAX_FILE: usize = 64 * 1024;
const CHALLENGE_DOMAIN: &[u8] = b"keygate-hello-challenge-v1\0";
const KEY_DOMAIN: &[u8] = b"keygate-file-key-v1";

fn random<const N: usize>() -> Result<[u8; N], StoreError> {
    let mut out = [0; N];
    getrandom::fill(&mut out).map_err(|_| StoreError::Random)?;
    Ok(out)
}

/// The bytes Windows Hello signs to make the key of a new file.
pub fn new_challenge() -> Result<[u8; 32], StoreError> {
    random()
}

/// The seed of a new key.
pub fn new_seed() -> Result<Zeroizing<[u8; 32]>, StoreError> {
    let mut seed = Zeroizing::new([0; 32]);
    getrandom::fill(seed.as_mut()).map_err(|_| StoreError::Random)?;
    Ok(seed)
}

/// What to give to Hello for the file with this challenge.
pub fn hello_message(challenge: &[u8; 32]) -> Vec<u8> {
    [CHALLENGE_DOMAIN, challenge].concat()
}

fn cipher(challenge: &[u8; 32], signature: &[u8]) -> Result<Aes256Gcm, StoreError> {
    let mut key = Zeroizing::new([0u8; 32]);
    Hkdf::<Sha256>::new(Some(challenge), signature).expand(KEY_DOMAIN, key.as_mut()).map_err(|_| StoreError::Decrypt)?;
    Aes256Gcm::new_from_slice(key.as_ref()).map_err(|_| StoreError::Decrypt)
}

fn put(out: &mut Vec<u8>, s: &[u8]) {
    out.extend((s.len() as u32).to_be_bytes());
    out.extend_from_slice(s);
}

struct Reader<'a>(&'a [u8]);

impl<'a> Reader<'a> {
    fn take(&mut self, n: usize) -> Result<&'a [u8], StoreError> {
        let (head, tail) = self.0.split_at_checked(n).ok_or(StoreError::Format)?;
        self.0 = tail;
        Ok(head)
    }
    fn array<const N: usize>(&mut self) -> Result<[u8; N], StoreError> {
        self.take(N)?.try_into().map_err(|_| StoreError::Format)
    }
    fn byte(&mut self) -> Result<u8, StoreError> {
        Ok(self.array::<1>()?[0])
    }
    fn count(&mut self) -> Result<usize, StoreError> {
        usize::try_from(u32::from_be_bytes(self.array()?)).map_err(|_| StoreError::Format)
    }
    fn string(&mut self) -> Result<&'a [u8], StoreError> {
        let n = self.count()?;
        self.take(n)
    }
    fn text(&mut self) -> Result<String, StoreError> {
        String::from_utf8(self.string()?.to_vec()).map_err(|_| StoreError::Format)
    }
}

impl Record {
    pub fn seal(seed: &[u8; 32], settings: Settings, challenge: [u8; 32], signature: &[u8]) -> Result<Record, StoreError> {
        let public = SigningKey::from_bytes(seed).verifying_key().to_bytes();
        let mut record = Record { public, settings, challenge, nonce: random()?, sealed: [0; 48] };
        let aad = record.header();
        let sealed = cipher(&challenge, signature)?
            .encrypt(Nonce::from_slice(&record.nonce), Payload { msg: seed, aad: &aad })
            .map_err(|_| StoreError::Decrypt)?;
        record.sealed = sealed.try_into().map_err(|_| StoreError::Format)?;
        if record.encode().len() > MAX_FILE {
            return Err(StoreError::Format);
        }
        Ok(record)
    }

    /// The seed, if nothing in the file was changed and `signature` is the one it was sealed with.
    pub fn unlock(&self, signature: &[u8]) -> Result<Zeroizing<[u8; 32]>, StoreError> {
        let aad = self.header();
        let plain = cipher(&self.challenge, signature)?
            .decrypt(Nonce::from_slice(&self.nonce), Payload { msg: &self.sealed, aad: &aad })
            .map_err(|_| StoreError::Decrypt)?;
        let plain = Zeroizing::new(plain);
        let mut seed = Zeroizing::new([0u8; 32]);
        if plain.len() != seed.len() {
            return Err(StoreError::Decrypt);
        }
        seed.copy_from_slice(&plain);
        if SigningKey::from_bytes(&seed).verifying_key().to_bytes() != self.public {
            return Err(StoreError::Decrypt);
        }
        Ok(seed)
    }

    /// Everything but the ciphertext: what GCM authenticates.
    fn header(&self) -> Vec<u8> {
        let s = &self.settings;
        let mut out = MAGIC.to_vec();
        out.push(if s.shared { VERSION_SHARED } else { VERSION });
        out.extend(self.public);
        put(&mut out, s.comment.as_bytes());
        // The first two were the only ones once.
        out.push(match s.time {
            WindowTime::Hour => 0,
            WindowTime::Hours20 => 1,
            WindowTime::Minutes15 => 2,
            WindowTime::Hours4 => 3,
            WindowTime::Hours8 => 4,
        });
        out.push(u8::from(s.end_on_lock));
        out.extend((s.pinned.len() as u32).to_be_bytes());
        for p in &s.pinned {
            put(&mut out, p.name.as_bytes());
            put(&mut out, &p.key);
        }
        out.extend(self.challenge);
        out.extend(self.nonce);
        out
    }

    pub fn encode(&self) -> Vec<u8> {
        let mut out = self.header();
        out.extend(self.sealed);
        out
    }

    pub fn decode(bytes: &[u8]) -> Result<Record, StoreError> {
        let mut r = Reader(bytes);
        if bytes.len() > MAX_FILE || r.take(MAGIC.len())? != MAGIC {
            return Err(StoreError::Format);
        }
        let version = r.byte()?;
        if ![VERSION, VERSION_SHARED].contains(&version) {
            return Err(StoreError::Format);
        }
        let public = r.array()?;
        let comment = r.text()?;
        let time = match r.byte()? {
            0 => WindowTime::Hour,
            1 => WindowTime::Hours20,
            2 => WindowTime::Minutes15,
            3 => WindowTime::Hours4,
            4 => WindowTime::Hours8,
            _ => return Err(StoreError::Format),
        };
        let end_on_lock = match r.byte()? {
            0 => false,
            1 => true,
            _ => return Err(StoreError::Format),
        };
        let shared = version == VERSION_SHARED;
        let mut pinned = vec![];
        for _ in 0..r.count()? {
            pinned.push(Pinned { name: r.text()?, key: r.string()?.to_vec() });
        }
        let record = Record {
            public,
            settings: Settings { comment, time, end_on_lock, shared, pinned },
            challenge: r.array()?,
            nonce: r.array()?,
            sealed: r.array()?,
        };
        if !r.0.is_empty() {
            return Err(StoreError::Format);
        }
        Ok(record)
    }
}
