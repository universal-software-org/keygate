//! The vault: a second copy of the key seeds, which one Windows Hello touch opens. Nothing is signed while it is locked, and
//! a paired phone approves with its copies. See `docs/VAULT.md`. As with a key file, everything but the encrypted seeds is GCM associated data, and nothing in the file
//! is believed until it has decrypted.

use aes_gcm::aead::{Aead, KeyInit, Payload};
use aes_gcm::{Aes256Gcm, Nonce};
use ed25519_dalek::SigningKey;
use hkdf::Hkdf;
use keygate_core::approval::PhoneKey;
use keygate_core::machine::{Phone, VaultTime};
use keygate_core::warm::{OfferPlain, P384_POINT_LEN, ReplyCipher, Rsa2048PublicKey, WarmHostKeys, open_reply};
use ml_kem::kem::KeyExport;
use ml_kem::{DecapsulationKey, MlKem1024, Seed};
use p384::elliptic_curve::sec1::ToSec1Point;
use p384::{PublicKey as P384PublicKey, SecretKey as P384SecretKey};
use sha2::{Digest, Sha256, Sha384};
use zeroize::Zeroizing;

/// The paired phone as the vault keeps it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PairedPhone {
    /// Random, made at pairing; every approval signs it.
    pub pairing: [u8; 16],
    /// Its approval key, as an uncompressed P-256 point (Android StrongBox).
    pub approval: [u8; 65],
    /// Its connection key, as an uncompressed P-384 point (Android TEE).
    pub connection: [u8; P384_POINT_LEN],
    pub name: String,
    /// Optional RSA-2048 SPKI DER public key for warm split-secret phone unlock.
    pub unlock: Option<Vec<u8>>,
}

impl PairedPhone {
    /// What the machine knows of it. `None`: the approval key is not a P-256 key.
    pub fn machine_phone(&self) -> Option<Phone> {
        Some(Phone { pairing: self.pairing, key: PhoneKey::from_sec1(&self.approval).ok()?, allow_warm: self.unlock.is_some() })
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
/// Current vault format (v4): HKDF-SHA384, P-384 phone connection key, optional RSA-2048 warm unlock SPKI.
const VERSION: u8 = 4;
/// Larger than any vault keygate writes.
pub const MAX_VAULT: usize = 64 * 1024;
const CHALLENGE_DOMAIN: &[u8] = b"keygate-vault-challenge-v2\0";
const KEY_DOMAIN: &[u8] = b"keygate-vault-key-v2\0";
const WARM_BLOB_DOMAIN: &[u8] = b"keygate-warm-blob-v2\0";
const SEED: usize = 32;
const TAG: usize = 16;
/// The unlock duration and key seeds recovered from a warm phone-unlock reply.
pub type WarmSeeds = (VaultTime, Vec<(Entry, Zeroizing<[u8; SEED]>)>);

/// What to give to Hello for the vault with this challenge.
pub fn hello_message(challenge: &[u8; 32]) -> Vec<u8> {
    [CHALLENGE_DOMAIN, challenge].concat()
}

/// What ties a seed to the exact key file it came from.
pub fn file_hash(bytes: &[u8]) -> [u8; 32] {
    Sha256::digest(bytes).into()
}

/// Derives the 32-byte AES-256-GCM wrapping key for a vault from its challenge and Hello signature.
pub fn derive_key(challenge: &[u8; 32], signature: &[u8]) -> Result<Zeroizing<[u8; 32]>, VaultError> {
    let mut key = Zeroizing::new([0u8; 32]);
    Hkdf::<Sha384>::new(Some(challenge), signature).expand(KEY_DOMAIN, key.as_mut()).map_err(|_| VaultError::Decrypt)?;
    Ok(key)
}

fn cipher_from_key(key: &[u8; 32]) -> Result<Aes256Gcm, VaultError> {
    Aes256Gcm::new_from_slice(key).map_err(|_| VaultError::Decrypt)
}

fn put(out: &mut Vec<u8>, s: &[u8]) {
    out.extend_from_slice(&(s.len() as u32).to_be_bytes());
    out.extend_from_slice(s);
}

/// Whether the approval key is P-256 and the connection key is P-384. A function of its own so proofs can stand in for the curves.
fn has_keys(phone: &PairedPhone) -> bool {
    let conn_ok = phone.connection[0] == 4 && P384PublicKey::from_sec1_bytes(&phone.connection).is_ok();
    phone.machine_phone().is_some() && conn_ok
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
        let key = derive_key(&challenge, signature)?;
        Self::seal_with_key(phone, challenge, keys, &key)
    }

    /// Seals a vault using a pre-derived 32-byte AES-256-GCM key and a fresh random nonce.
    pub fn seal_with_key(
        phone: Option<PairedPhone>,
        challenge: [u8; 32],
        keys: &[(Entry, Zeroizing<[u8; SEED]>)],
        key: &[u8; 32],
    ) -> Result<Vault, VaultError> {
        let mut nonce = [0; 12];
        getrandom::fill(&mut nonce).map_err(|_| VaultError::Random)?;
        let entries = keys.iter().map(|k| k.0).collect();
        let mut vault = Vault { version: VERSION, phone, challenge, entries, nonce, sealed: vec![] };
        // Its full size at once, so that no copy of a seed is left behind by a reallocation.
        let mut plain = Zeroizing::new(Vec::with_capacity(keys.len() * SEED));
        keys.iter().for_each(|k| plain.extend_from_slice(k.1.as_ref()));
        let aad = vault.header();
        vault.sealed = cipher_from_key(key)?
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
        let key = derive_key(&self.challenge, signature)?;
        self.open_with_key(&key)
    }

    /// Opens a vault using a pre-derived 32-byte AES-256-GCM key.
    pub fn open_with_key(&self, key: &[u8; 32]) -> Result<Vec<Zeroizing<[u8; SEED]>>, VaultError> {
        let aad = self.header();
        let plain = cipher_from_key(key)?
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
        out.extend_from_slice(&self.challenge);
        out.extend_from_slice(&self.nonce);
        out.push(self.phone.is_some().into());
        if let Some(phone) = &self.phone {
            out.extend_from_slice(&phone.pairing);
            out.extend_from_slice(&phone.approval);
            out.extend_from_slice(&phone.connection);
            put(&mut out, phone.name.as_bytes());
            out.push(phone.unlock.is_some().into());
            if let Some(unlock) = &phone.unlock {
                put(&mut out, unlock);
            }
        }
        out.extend_from_slice(&(self.entries.len() as u32).to_be_bytes());
        for entry in &self.entries {
            out.extend_from_slice(&entry.public);
            out.extend_from_slice(&entry.file_hash);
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
        if version != VERSION {
            return Err(VaultError::Format);
        }
        let (challenge, nonce) = (r.array()?, r.array()?);
        let paired = r.array()?;
        let phone = match paired {
            [0] => None,
            [1] => {
                let pairing = r.array()?;
                let approval = r.array()?;
                let connection = r.array()?;
                let name = r.text()?;
                let unlock = match r.array()? {
                    [0] => None,
                    [1] => {
                        let len = r.count()?;
                        let bytes = r.take(len)?.to_vec();
                        if Rsa2048PublicKey::from_spki_der(&bytes).is_err() {
                            return Err(VaultError::Format);
                        }
                        Some(bytes)
                    }
                    _ => return Err(VaultError::Format),
                };
                let phone = PairedPhone { pairing, approval, connection, name, unlock };
                if !has_keys(&phone) {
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

/// RAM-only warm split-secret blob. Holds `k_mem` + ephemeral P-384 & ML-KEM-1024 host secrets + AES-256-GCM sealed key seeds.
/// Plaintext `S` is wiped immediately after arming; neither this RAM blob nor the phone's `S` alone can decrypt the seeds.
pub struct WarmBlob {
    k_mem: Zeroizing<[u8; 32]>,
    host_p384: P384SecretKey,
    host_mlkem: DecapsulationKey<MlKem1024>,
    host_keys: WarmHostKeys,
    nonce: [u8; 32],
    gcm_nonce: [u8; 12],
    epoch: u64,
    until: std::time::Duration,
    pairing: [u8; 16],
    entries: Vec<Entry>,
    sealed: Vec<u8>,
    offer_ciphertext: [u8; keygate_core::warm::RSA_BYTES],
}

impl WarmBlob {
    pub fn arm(
        unlock_spki: &[u8],
        pairing: [u8; 16],
        epoch: u64,
        until: std::time::Duration,
        keys: &[(Entry, Zeroizing<[u8; SEED]>)],
    ) -> Result<Self, VaultError> {
        let rsa = Rsa2048PublicKey::from_spki_der(unlock_spki).map_err(|_| VaultError::Format)?;
        let s = {
            let mut buf = Zeroizing::new([0u8; 32]);
            getrandom::fill(&mut *buf).map_err(|_| VaultError::Random)?;
            buf
        };
        let mut k_mem = Zeroizing::new([0u8; 32]);
        let mut nonce = [0u8; 32];
        let mut gcm_nonce = [0u8; 12];
        let mut host_p384_bytes = Zeroizing::new([0u8; 48]);
        let mut kem_seed = Zeroizing::new([0u8; 64]);
        getrandom::fill(&mut *k_mem).map_err(|_| VaultError::Random)?;
        getrandom::fill(&mut nonce).map_err(|_| VaultError::Random)?;
        getrandom::fill(&mut gcm_nonce).map_err(|_| VaultError::Random)?;
        getrandom::fill(&mut *kem_seed).map_err(|_| VaultError::Random)?;
        let host_p384 = loop {
            getrandom::fill(&mut *host_p384_bytes).map_err(|_| VaultError::Random)?;
            if let Ok(sk) = P384SecretKey::from_slice(&*host_p384_bytes) {
                break sk;
            }
        };
        let p384_pub: [u8; P384_POINT_LEN] =
            host_p384.public_key().to_sec1_point(false).as_bytes().try_into().map_err(|_| VaultError::Format)?;
        let host_mlkem = DecapsulationKey::<MlKem1024>::from_seed(Seed::from(*kem_seed));
        let mlkem_ek = host_mlkem.encapsulation_key().to_bytes().as_slice().to_vec();
        let host_keys = WarmHostKeys { p384_pub, mlkem_ek };

        let offer_plain = OfferPlain { secret: s.clone(), epoch, host_keys_hash: host_keys.hash() };
        let offer_bytes = offer_plain.encode();
        let offer_ciphertext = rsa.encrypt_oaep_sha256(&*offer_bytes).map_err(|_| VaultError::Format)?;
        drop(offer_bytes);
        drop(offer_plain);

        let entries: Vec<Entry> = keys.iter().map(|(e, _)| *e).collect();
        let mut plain = Zeroizing::new(Vec::with_capacity(keys.len() * SEED));
        for (_, seed) in keys {
            plain.extend_from_slice(&seed[..]);
        }
        let aad = warm_aad(epoch, &pairing, &entries);
        let sealed = warm_cipher(&k_mem, &s, epoch)?
            .encrypt(Nonce::from_slice(&gcm_nonce), Payload { msg: &plain[..], aad: &aad })
            .map_err(|_| VaultError::Decrypt)?;
        // `s` is dropped and zeroized here.
        Ok(Self {
            k_mem,
            host_p384,
            host_mlkem,
            host_keys,
            nonce,
            gcm_nonce,
            epoch,
            until,
            pairing,
            entries,
            sealed,
            offer_ciphertext,
        })
    }

    pub fn epoch(&self) -> u64 {
        self.epoch
    }

    pub fn until(&self) -> std::time::Duration {
        self.until
    }

    pub fn offer(&self, now: std::time::Duration) -> keygate_wire::ipc::WarmOffer {
        keygate_wire::ipc::WarmOffer {
            epoch: self.epoch,
            ciphertext: self.offer_ciphertext.to_vec(),
            host_p384_pub: self.host_keys.p384_pub,
            host_mlkem_ek: self.host_keys.mlkem_ek.clone(),
            nonce: self.nonce,
            left_secs: self.until.saturating_sub(now).as_secs().min(u32::MAX as u64) as u32,
        }
    }

    pub fn open(&self, reply: &ReplyCipher) -> Result<WarmSeeds, VaultError> {
        let opened =
            open_reply(reply, &self.host_p384, &self.host_mlkem, &self.pairing, &self.nonce).map_err(|_| VaultError::Decrypt)?;
        if opened.epoch != self.epoch {
            return Err(VaultError::Decrypt);
        }
        let aad = warm_aad(self.epoch, &self.pairing, &self.entries);
        let plain = Zeroizing::new(
            warm_cipher(&self.k_mem, &opened.secret, self.epoch)?
                .decrypt(Nonce::from_slice(&self.gcm_nonce), Payload { msg: &self.sealed, aad: &aad })
                .map_err(|_| VaultError::Decrypt)?,
        );
        if plain.len() != self.entries.len() * SEED {
            return Err(VaultError::Decrypt);
        }
        let mut out = Vec::with_capacity(self.entries.len());
        for (entry, chunk) in self.entries.iter().zip(plain.as_chunks::<SEED>().0) {
            let mut seed = Zeroizing::new([0u8; SEED]);
            seed.copy_from_slice(chunk);
            if SigningKey::from_bytes(&seed).verifying_key().to_bytes() != entry.public {
                return Err(VaultError::Decrypt);
            }
            out.push((*entry, seed));
        }
        Ok((opened.time, out))
    }
}

fn warm_aad(epoch: u64, pairing: &[u8; 16], entries: &[Entry]) -> Vec<u8> {
    let mut out = Vec::with_capacity(WARM_BLOB_DOMAIN.len() + 8 + 16 + entries.len() * 64);
    out.extend_from_slice(WARM_BLOB_DOMAIN);
    out.extend_from_slice(&epoch.to_be_bytes());
    out.extend_from_slice(pairing);
    for e in entries {
        out.extend_from_slice(&e.public);
        out.extend_from_slice(&e.file_hash);
    }
    out
}

fn warm_cipher(k_mem: &[u8; 32], s: &[u8; 32], epoch: u64) -> Result<Aes256Gcm, VaultError> {
    let mut ikm = Zeroizing::new([0u8; 64]);
    ikm[..32].copy_from_slice(k_mem);
    ikm[32..64].copy_from_slice(s);
    let mut key = Zeroizing::new([0u8; 32]);
    Hkdf::<Sha384>::new(Some(&epoch.to_be_bytes()), &*ikm)
        .expand(WARM_BLOB_DOMAIN, &mut *key)
        .map_err(|_| VaultError::Decrypt)?;
    Aes256Gcm::new_from_slice(&*key).map_err(|_| VaultError::Decrypt)
}

/// Kani proofs of the file format, without the cryptography: `cargo kani -p keygate-host -Z stubbing`. Contents are any bytes;
/// lengths are tried one by one, which CBMC needs to see where the loops end.
/// The limit on a file's size is a fixed boundary, so `tests/` checks it: CBMC cannot take that many bytes.
#[cfg(kani)]
mod proofs {
    use super::*;

    /// Magic, version, challenge and nonce.
    const START: usize = MAGIC.len() + 1 + 32 + 12;
    /// A phone with an empty name.
    const PHONE: usize = 16 + 65 + P384_POINT_LEN + 4;

    /// The curve is outside the proofs: a key is valid or not. The round trips take every key as valid, because a choice here
    /// would hide from CBMC how long the lists are.
    fn valid_keys(_: &PairedPhone) -> bool {
        true
    }

    fn no_keys(_: &PairedPhone) -> bool {
        false
    }

    use crate::kani_helpers::{ascii, check_reader_bounds};

    /// Any `N` bytes that start with the magic and `version`.
    fn file<const N: usize>(version: u8) -> [u8; N] {
        let mut bytes: [u8; N] = kani::any();
        bytes[..MAGIC.len()].copy_from_slice(MAGIC);
        bytes[MAGIC.len()] = version;
        bytes
    }

    /// What is read is written again byte for byte: nothing is skipped or left over, and what GCM authenticates is exactly
    /// the file before the ciphertext.
    fn check(vault: &Vault, bytes: &[u8]) {
        assert!(vault.sealed.len() == vault.entries.len() * SEED + TAG);
        let header = vault.header();
        assert!(header.len() + vault.sealed.len() == bytes.len());
        assert!(header[..] == bytes[..header.len()]);
        assert!(vault.sealed[..] == bytes[header.len()..]);
    }

    fn refused(bytes: &[u8]) {
        assert!(matches!(Vault::decode(bytes), Err(VaultError::Format)));
    }

    #[kani::proof]
    #[kani::unwind(10)]
    #[kani::stub(std::string::String::from_utf8, ascii)]
    fn reader_stays_in_its_bytes() {
        let bytes: [u8; 8] = kani::any();
        check_reader_bounds(Reader(&bytes), VaultError::Format, |r| r.0.len(), Reader::take, Reader::text);
    }

    /// Cut off anywhere up to the version, or with anything else there.
    #[kani::proof]
    #[kani::unwind(20)]
    #[kani::stub(std::string::String::from_utf8, ascii)]
    #[kani::stub(has_keys, valid_keys)]
    fn a_file_without_magic_and_known_version_is_refused() {
        let bytes: [u8; MAGIC.len() + 1] = kani::any();
        kani::assume(&bytes[..MAGIC.len()] != MAGIC || !matches!(bytes[MAGIC.len()], VERSION | PHONE_ALWAYS));
        for len in 0..=bytes.len() {
            refused(&bytes[..len]);
        }
    }

    #[kani::proof]
    #[kani::unwind(70)]
    #[kani::stub(std::string::String::from_utf8, ascii)]
    #[kani::stub(has_keys, valid_keys)]
    fn other_phone_marks_are_refused() {
        let bytes = file::<{ START + 1 + 4 + TAG }>(VERSION);
        kani::assume(bytes[START] > 1);
        refused(&bytes);
    }

    /// Version 2 without a phone and without a key, at every length around the right one.
    #[kani::proof]
    #[kani::unwind(70)]
    #[kani::stub(std::string::String::from_utf8, ascii)]
    #[kani::stub(has_keys, valid_keys)]
    fn version_2_empty() {
        const N: usize = START + 1 + 4 + TAG;
        let mut bytes = file::<{ N + 1 }>(VERSION);
        bytes[START..][..5].fill(0);
        for len in [START, START + 4, N - 1, N, N + 1] {
            if let Ok(vault) = Vault::decode(&bytes[..len]) {
                kani::cover!(len == N);
                assert!(len == N && vault.phone.is_none() && vault.entries.is_empty() && !vault.outdated());
                check(&vault, &bytes[..len]);
            }
        }
    }

    #[kani::proof]
    #[kani::unwind(70)]
    #[kani::stub(std::string::String::from_utf8, ascii)]
    #[kani::stub(has_keys, valid_keys)]
    fn a_count_of_more_keys_than_there_are_is_refused() {
        let mut bytes = file::<{ START + 1 + 4 + TAG }>(VERSION);
        bytes[START] = 0;
        kani::assume(bytes[START + 1..][..4] != [0; 4]);
        refused(&bytes);
    }

    /// Version 2 without a phone, with one key.
    #[kani::proof]
    #[kani::unwind(180)]
    #[kani::stub(std::string::String::from_utf8, ascii)]
    #[kani::stub(has_keys, valid_keys)]
    fn version_2_with_a_key() {
        const N: usize = START + 1 + 4 + 64 + SEED + TAG;
        let mut bytes = file::<{ N + 1 }>(VERSION);
        bytes[START] = 0;
        bytes[START + 1..][..4].copy_from_slice(&1u32.to_be_bytes());
        for len in [N - 1, N, N + 1] {
            let read = Vault::decode(&bytes[..len]);
            assert!(read.is_ok() == (len == N));
            if let Ok(vault) = read {
                assert!(vault.entries.len() == 1);
                check(&vault, &bytes[..len]);
            }
        }
    }

    /// Two entries for one key are refused.
    #[kani::proof]
    #[kani::unwind(70)]
    #[kani::stub(std::string::String::from_utf8, ascii)]
    #[kani::stub(has_keys, valid_keys)]
    fn a_key_is_listed_once() {
        const N: usize = START + 1 + 4 + 2 * 64 + 2 * SEED + TAG;
        let mut bytes = [0; N];
        bytes[..MAGIC.len()].copy_from_slice(MAGIC);
        bytes[MAGIC.len()] = VERSION;
        bytes[START + 4] = 2;
        let (first, second): ([u8; 32], [u8; 32]) = (kani::any(), kani::any());
        bytes[START + 5..][..32].copy_from_slice(&first);
        bytes[START + 5 + 64..][..32].copy_from_slice(&second);
        let read = Vault::decode(&bytes);
        kani::cover!(read.is_ok());
        assert!(read.is_ok() == (first != second));
    }

    /// A phone with a name of 2 bytes, as each version writes it, and no key.
    fn with_a_phone<const N: usize>(version: u8) {
        let mut bytes = file::<N>(version);
        let exact = N - 1;
        let phone = START + usize::from(version == VERSION);
        if version == VERSION {
            bytes[START] = 1;
        }
        bytes[phone + PHONE - 4..][..4].copy_from_slice(&2u32.to_be_bytes());
        // Text is fixed, so that CBMC knows how long it is.
        bytes[phone + PHONE..][..2].copy_from_slice(b"pc");
        bytes[phone + PHONE + 2..][..4].copy_from_slice(&0u32.to_be_bytes());
        for len in [exact - 1, exact, exact + 1] {
            if let Ok(mut vault) = Vault::decode(&bytes[..len]) {
                kani::cover!(len == exact);
                assert!(len == exact && vault.phone.is_some() && vault.outdated() == (version != VERSION));
                // Checked, and then made anew, so that CBMC sees it too.
                assert!(vault.entries.is_empty());
                vault.entries = Vec::new();
                check(&vault, &bytes[..len]);
            }
        }
    }

    #[kani::proof]
    #[kani::unwind(240)]
    #[kani::stub(std::string::String::from_utf8, ascii)]
    #[kani::stub(has_keys, valid_keys)]
    fn version_2_with_a_phone() {
        with_a_phone::<{ START + 1 + PHONE + 2 + 4 + TAG + 1 }>(VERSION);
    }

    /// Version 1 has no mark: a phone is always there.
    #[kani::proof]
    #[kani::unwind(240)]
    #[kani::stub(std::string::String::from_utf8, ascii)]
    #[kani::stub(has_keys, valid_keys)]
    fn version_1_has_a_phone() {
        with_a_phone::<{ START + PHONE + 2 + 4 + TAG + 1 }>(PHONE_ALWAYS);
    }

    #[kani::proof]
    #[kani::unwind(240)]
    #[kani::stub(std::string::String::from_utf8, ascii)]
    #[kani::stub(has_keys, no_keys)]
    fn a_phone_with_bad_keys_is_refused() {
        const N: usize = START + 1 + PHONE + 4 + TAG;
        let mut bytes = file::<N>(VERSION);
        bytes[START] = 1;
        bytes[START + 1 + PHONE - 4..][..4].copy_from_slice(&0u32.to_be_bytes());
        bytes[N - TAG - 4..][..4].copy_from_slice(&0u32.to_be_bytes());
        refused(&bytes);
    }
}
