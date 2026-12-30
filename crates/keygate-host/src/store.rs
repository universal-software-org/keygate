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
    out.extend_from_slice(&(s.len() as u32).to_be_bytes());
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
        out.push(VERSION);
        out.extend_from_slice(&self.public);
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
        out.extend_from_slice(&(s.pinned.len() as u32).to_be_bytes());
        for p in &s.pinned {
            put(&mut out, p.name.as_bytes());
            put(&mut out, &p.key);
        }
        out.extend_from_slice(&self.challenge);
        out.extend_from_slice(&self.nonce);
        out
    }

    pub fn encode(&self) -> Vec<u8> {
        let mut out = self.header();
        out.extend(self.sealed);
        out
    }

    pub fn decode(bytes: &[u8]) -> Result<Record, StoreError> {
        let mut r = Reader(bytes);
        if bytes.len() > MAX_FILE || r.take(MAGIC.len())? != MAGIC || r.byte()? != VERSION {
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
        let mut pinned = vec![];
        for _ in 0..r.count()? {
            pinned.push(Pinned { name: r.text()?, key: r.string()?.to_vec() });
        }
        let record = Record {
            public,
            settings: Settings { comment, time, end_on_lock, pinned },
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

/// Kani proofs of the file format, without the cryptography: `cargo kani -p keygate-host -Z stubbing`. Contents are any bytes;
/// lengths are tried one by one, which CBMC needs to see where the loops end.
/// The limit on a file's size is a fixed boundary, so `tests/` checks it: CBMC cannot take that many bytes.
#[cfg(kani)]
mod proofs {
    use super::*;

    /// Magic, version and public key.
    const START: usize = MAGIC.len() + 1 + 32;
    /// Everything with an empty comment and no pinned server: two lengths, time, lock setting, challenge, nonce, ciphertext.
    const REST: usize = 4 + 1 + 1 + 4 + 32 + 12 + 48;

    /// Std's UTF-8 check is outside the proofs, which are far too slow with it: here text is ASCII, and kept byte for byte.
    fn ascii(bytes: Vec<u8>) -> Result<String, std::string::FromUtf8Error> {
        let mut text = String::with_capacity(bytes.len());
        for b in bytes {
            kani::assume(b.is_ascii());
            text.push(char::from(b));
        }
        Ok(text)
    }

    /// Any `N` bytes that start with the magic and the version.
    fn file<const N: usize>() -> [u8; N] {
        let mut bytes: [u8; N] = kani::any();
        bytes[..MAGIC.len()].copy_from_slice(MAGIC);
        bytes[MAGIC.len()] = VERSION;
        bytes
    }

    /// What is read is written again byte for byte: nothing is skipped or left over, and what GCM authenticates is exactly
    /// the file before the ciphertext.
    fn check(record: &Record, bytes: &[u8]) {
        let header = record.header();
        assert!(header.len() + record.sealed.len() == bytes.len());
        assert!(header[..] == bytes[..header.len()]);
        assert!(record.sealed[..] == bytes[header.len()..]);
    }

    #[kani::proof]
    #[kani::unwind(10)]
    #[kani::stub(std::string::String::from_utf8, ascii)]
    fn reader_stays_in_its_bytes() {
        let bytes: [u8; 8] = kani::any();
        let mut r = Reader(&bytes);
        let n: usize = kani::any();
        match r.take(n) {
            Ok(head) => assert!(n <= 8 && head.len() == n && r.0.len() == 8 - n),
            Err(_) => assert!(n > 8 && r.0.len() == 8),
        }
        let before = r.0.len();
        match r.text() {
            Ok(text) => assert!(text.len() + 4 + r.0.len() == before),
            Err(e) => assert!(e == StoreError::Format),
        }
    }

    /// Cut off anywhere up to the version, or with anything else there.
    #[kani::proof]
    #[kani::unwind(20)]
    #[kani::stub(std::string::String::from_utf8, ascii)]
    fn a_file_without_magic_and_version_is_refused() {
        let bytes: [u8; MAGIC.len() + 1] = kani::any();
        kani::assume(&bytes[..MAGIC.len()] != MAGIC || bytes[MAGIC.len()] != VERSION);
        for len in 0..=bytes.len() {
            assert!(matches!(Record::decode(&bytes[..len]), Err(StoreError::Format)));
        }
    }

    /// A comment and no pinned server, as the harnesses below read it.
    fn without_servers<const N: usize>(time: u8, end_on_lock: u8) -> [u8; N] {
        let mut bytes = file::<N>();
        bytes[START..][..4].copy_from_slice(&2u32.to_be_bytes());
        // Text is fixed, so that CBMC knows how long it is.
        bytes[START + 4..][..2].copy_from_slice(b"pc");
        bytes[START + 6] = time;
        bytes[START + 7] = end_on_lock;
        bytes[START + 8..][..4].copy_from_slice(&0u32.to_be_bytes());
        bytes
    }

    fn check_without_servers(bytes: &[u8]) -> bool {
        let Ok(mut record) = Record::decode(bytes) else { return false };
        assert!(record.settings.pinned.is_empty());
        // Checked, and then made anew, so that CBMC sees it too.
        std::mem::forget(std::mem::take(&mut record.settings.pinned));
        check(&record, bytes);
        true
    }

    /// No pinned server, at every length around the right one.
    #[kani::proof]
    #[kani::unwind(160)]
    #[kani::stub(std::string::String::from_utf8, ascii)]
    fn a_record_without_servers() {
        const N: usize = START + REST + 2;
        let bytes = without_servers::<{ N + 1 }>(4, 1);
        for len in [START + 7, N - 1, N, N + 1] {
            assert!(check_without_servers(&bytes[..len]) == (len == N));
        }
    }

    /// Times and lock settings, written back as they were read. In two proofs, to keep each one quick.
    fn written_back<const COUNT: usize>(codes: [(u8, u8); COUNT]) {
        for (time, end_on_lock) in codes {
            assert!(check_without_servers(&without_servers::<{ START + REST + 2 }>(time, end_on_lock)));
        }
    }

    #[kani::proof]
    #[kani::unwind(160)]
    #[kani::stub(std::string::String::from_utf8, ascii)]
    fn the_first_times_are_written_back() {
        written_back([(0, 0), (1, 1)]);
    }

    #[kani::proof]
    #[kani::unwind(160)]
    #[kani::stub(std::string::String::from_utf8, ascii)]
    fn the_later_times_are_written_back() {
        written_back([(2, 1), (3, 0), (4, 0)]);
    }

    #[kani::proof]
    #[kani::unwind(160)]
    #[kani::stub(std::string::String::from_utf8, ascii)]
    fn unknown_times_and_lock_settings_are_refused() {
        const N: usize = START + REST + 2;
        let (time, end_on_lock): (u8, u8) = (kani::any(), kani::any());
        let read = Record::decode(&without_servers::<N>(time, end_on_lock));
        assert!(read.is_ok() == (time <= 4 && end_on_lock <= 1));
        std::mem::forget(read);
    }

    /// One pinned server, with a name and a key of 2 bytes each.
    #[kani::proof]
    #[kani::unwind(160)]
    #[kani::stub(std::string::String::from_utf8, ascii)]
    fn a_record_with_a_server() {
        const N: usize = START + REST + 12;
        let mut bytes = file::<{ N + 1 }>();
        // An empty comment, then one server.
        bytes[START..][..4].copy_from_slice(&0u32.to_be_bytes());
        bytes[START + 4] = 3;
        bytes[START + 5] = 0;
        bytes[START + 6..][..4].copy_from_slice(&1u32.to_be_bytes());
        bytes[START + 10..][..4].copy_from_slice(&2u32.to_be_bytes());
        bytes[START + 16..][..4].copy_from_slice(&2u32.to_be_bytes());
        // Text is fixed, so that CBMC knows how long it is.
        bytes[START + 14..][..2].copy_from_slice(b"pc");
        for len in [N - 1, N, N + 1] {
            if let Ok(mut record) = Record::decode(&bytes[..len]) {
                kani::cover!(len == N);
                assert!(len == N && record.settings.pinned.len() == 1);
                // Checked, and then made anew, so that CBMC sees it too.
                let server = record.settings.pinned[0].clone();
                std::mem::forget(std::mem::replace(&mut record.settings.pinned, vec![server]));
                check(&record, &bytes[..len]);
            }
        }
    }
}
