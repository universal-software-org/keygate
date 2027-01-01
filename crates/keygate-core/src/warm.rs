//! Warm split-secret phone unlock cryptography (v2):
//! - RSA-2048 SPKI DER parsing and RFC 8017 OAEP-SHA256 (MGF1-SHA256) encryption of the versioned offer
//!   `(OFFER_DOMAIN, S, epoch, host_keys_hash)` using the vetted `rsa` crate so keygate can arm offline
//!   at each PC Hello Unlock/Refresh without talking to the phone.
//! - Ephemeral hybrid P-384 ECDH + ML-KEM-1024 + HKDF-SHA384 + AES-256-GCM sealing/opening of the phone's
//!   unlock/refresh reply `(S, pairing_id, epoch, hours)` so `keygate-bridge` remains strictly delivery-only
//!   and resistant to harvest-now-decrypt-later (HNDL) attacks.

use aes_gcm::aead::{Aead, KeyInit, Payload};
use aes_gcm::{Aes256Gcm, Nonce};
use hkdf::Hkdf;
use ml_kem::kem::{Decapsulate, Encapsulate, KeyExport};
use ml_kem::{B32, Ciphertext, DecapsulationKey, EncapsulationKey, MlKem1024};
use p384::ecdh::diffie_hellman;
use p384::elliptic_curve::sec1::ToSec1Point;
use p384::{PublicKey, SecretKey};
use rsa::PublicKey as RsaPublicKey;
use rsa::pkcs8::DecodePublicKey;
use rsa::traits::PublicKeyParts;
use sha2::{Digest, Sha256, Sha384};
use zeroize::Zeroizing;

use crate::machine::VaultTime;

/// Byte length of an RSA-2048 modulus and ciphertext.
pub const RSA_BYTES: usize = 256;
/// Maximum SPKI DER size we accept for an RSA-2048 public key.
pub const MAX_UNLOCK_SPKI: usize = 320;
/// Uncompressed SEC1 P-384 public key length (`04 || x || y`).
pub const P384_POINT_LEN: usize = 97;
/// ML-KEM-1024 encapsulation key byte length (FIPS 203).
pub const MLKEM1024_EK_LEN: usize = 1568;
/// ML-KEM-1024 ciphertext byte length (FIPS 203).
pub const MLKEM1024_CT_LEN: usize = 1568;

/// Domain prefix inside the RSA-OAEP offer plaintext (keeps empty PSource for Android StrongBox compatibility).
pub const OFFER_DOMAIN: &[u8] = b"keygate-warm-offer-v2\0";
/// Size of the offer plaintext: `OFFER_DOMAIN` (22) + `S` (32) + `epoch` (8) + `host_keys_hash` (48).
pub const OFFER_PLAIN_LEN: usize = OFFER_DOMAIN.len() + 32 + 8 + 48;
/// Size of the reply plaintext: `S` (32) + `pairing` (16) + `epoch` (8) + `hours` (4).
pub const REPLY_PLAIN_LEN: usize = 32 + 16 + 8 + 4;
/// Size of the reply ciphertext: `REPLY_PLAIN_LEN` + 16-byte GCM tag.
pub const REPLY_CIPHER_LEN: usize = REPLY_PLAIN_LEN + 16;

const REPLY_DOMAIN: &[u8] = b"keygate-warm-unlock-reply-v2\0";

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum WarmError {
    BadKey,
    BadFormat,
    Decrypt,
    BadDuration,
}

/// Validated RSA-2048 public key (`e = 65537`), backed by the vetted `rsa` crate.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Rsa2048PublicKey(RsaPublicKey);

impl Rsa2048PublicKey {
    /// Parses a DER-encoded `SubjectPublicKeyInfo` for an RSA-2048 key with `e = 65537`.
    pub fn from_spki_der(spki: &[u8]) -> Result<Self, WarmError> {
        if spki.len() > MAX_UNLOCK_SPKI {
            return Err(WarmError::BadKey);
        }
        let pk = RsaPublicKey::from_public_key_der(spki).map_err(|_| WarmError::BadKey)?;
        if pk.size() != RSA_BYTES || pk.n().bit_width() != 2048 {
            return Err(WarmError::BadKey);
        }
        // Require e = 65537 (0x010001).
        if pk.e().to_be_bytes_trimmed_vartime().as_ref() != [0x01, 0x00, 0x01] {
            return Err(WarmError::BadKey);
        }
        Ok(Self(pk))
    }

    /// Encrypts `msg` using RSAES-OAEP with SHA-256 and MGF1-SHA256 using the OS CSPRNG.
    pub fn encrypt_oaep_sha256(&self, msg: &[u8]) -> Result<[u8; RSA_BYTES], WarmError> {
        let ct = self.0.oaep_encrypt::<Sha256>(msg).map_err(|_| WarmError::BadFormat)?;
        ct.try_into().map_err(|_| WarmError::BadFormat)
    }
}

/// Host's ephemeral hybrid public keys transmitted alongside the RSA-OAEP offer ciphertext and bound via `host_keys_hash`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct WarmHostKeys {
    pub p384_pub: [u8; P384_POINT_LEN],
    pub mlkem_ek: Vec<u8>,
}

impl WarmHostKeys {
    pub fn validate(&self) -> Result<(), WarmError> {
        if self.p384_pub[0] != 4 || self.mlkem_ek.len() != MLKEM1024_EK_LEN {
            return Err(WarmError::BadKey);
        }
        PublicKey::from_sec1_bytes(&self.p384_pub).map_err(|_| WarmError::BadKey)?;
        let ek_arr: &[u8; MLKEM1024_EK_LEN] = self.mlkem_ek.as_slice().try_into().map_err(|_| WarmError::BadKey)?;
        EncapsulationKey::<MlKem1024>::new(ek_arr.into()).map_err(|_| WarmError::BadKey)?;
        Ok(())
    }

    /// SHA-384 binding of `(p384_pub, mlkem_ek)` included inside the RSA-OAEP offer plaintext.
    pub fn hash(&self) -> [u8; 48] {
        let mut h = Sha384::new();
        h.update(OFFER_DOMAIN);
        h.update(self.p384_pub);
        h.update(&self.mlkem_ek);
        h.finalize().into()
    }
}

/// Decoded contents of a warm unlock offer (decrypted on the phone by Android Keystore RSA-OAEP).
/// Intentionally does not implement `Debug` so `secret` cannot be logged.
#[derive(Clone, PartialEq, Eq)]
pub struct OfferPlain {
    pub secret: Zeroizing<[u8; 32]>,
    pub epoch: u64,
    pub host_keys_hash: [u8; 48],
}

impl OfferPlain {
    pub fn encode(&self) -> Zeroizing<[u8; OFFER_PLAIN_LEN]> {
        let mut out = Zeroizing::new([0u8; OFFER_PLAIN_LEN]);
        let d = OFFER_DOMAIN.len();
        out[..d].copy_from_slice(OFFER_DOMAIN);
        out[d..d + 32].copy_from_slice(&*self.secret);
        out[d + 32..d + 40].copy_from_slice(&self.epoch.to_be_bytes());
        out[d + 40..d + 88].copy_from_slice(&self.host_keys_hash);
        out
    }

    pub fn decode(bytes: &[u8]) -> Result<Self, WarmError> {
        if bytes.len() != OFFER_PLAIN_LEN {
            return Err(WarmError::BadFormat);
        }
        let d = OFFER_DOMAIN.len();
        if &bytes[..d] != OFFER_DOMAIN {
            return Err(WarmError::BadFormat);
        }
        let mut secret = Zeroizing::new([0u8; 32]);
        secret.copy_from_slice(&bytes[d..d + 32]);
        let epoch = u64::from_be_bytes(bytes[d + 32..d + 40].try_into().map_err(|_| WarmError::BadFormat)?);
        let mut host_keys_hash = [0u8; 48];
        host_keys_hash.copy_from_slice(&bytes[d + 40..d + 88]);
        Ok(Self { secret, epoch, host_keys_hash })
    }
}

/// Encrypted warm unlock reply sent from phone to host (opaque to `keygate-bridge`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ReplyCipher {
    pub ephemeral_pub: [u8; P384_POINT_LEN],
    pub kem_ciphertext: Vec<u8>,
    pub ciphertext: Vec<u8>,
}

/// Decoded warm unlock reply verified by the host.
/// Intentionally does not implement `Debug` so `secret` cannot be logged.
#[derive(Clone, PartialEq, Eq)]
pub struct ReplyPlain {
    pub secret: Zeroizing<[u8; 32]>,
    pub pairing: [u8; 16],
    pub epoch: u64,
    pub time: VaultTime,
}

fn ct_eq(a: &[u8], b: &[u8]) -> bool {
    a.len() == b.len() && std::hint::black_box(a.iter().zip(b).fold(0u8, |acc, (x, y)| acc | (x ^ y))) == 0
}

/// Phone side: seals `(offer.secret, pairing, offer.epoch, time)` to `host_keys` using hybrid
/// ephemeral P-384 ECDH + ML-KEM-1024 + HKDF-SHA384 + AES-256-GCM.
pub fn seal_reply(
    offer: &OfferPlain,
    host_keys: &WarmHostKeys,
    pairing: &[u8; 16],
    nonce: &[u8; 32],
    time: VaultTime,
    ephemeral_p384: &SecretKey,
    kem_seed: Option<&[u8; 32]>,
) -> Result<ReplyCipher, WarmError> {
    host_keys.validate()?;
    if !ct_eq(&host_keys.hash(), &offer.host_keys_hash) {
        return Err(WarmError::BadKey);
    }

    let host_pub = PublicKey::from_sec1_bytes(&host_keys.p384_pub).map_err(|_| WarmError::BadKey)?;
    let phone_point = ephemeral_p384.public_key().to_sec1_point(false);
    let ephemeral_pub: [u8; P384_POINT_LEN] = phone_point.as_bytes().try_into().map_err(|_| WarmError::BadKey)?;
    let ss_p384 = diffie_hellman(ephemeral_p384.to_nonzero_scalar(), host_pub.as_affine());

    let ek_arr: &[u8; MLKEM1024_EK_LEN] = host_keys.mlkem_ek.as_slice().try_into().map_err(|_| WarmError::BadKey)?;
    let ek = EncapsulationKey::<MlKem1024>::new(ek_arr.into()).map_err(|_| WarmError::BadKey)?;
    let (kem_ct, ss_kem) = match kem_seed {
        Some(seed) => ek.encapsulate_deterministic(&B32::from(*seed)),
        None => ek.encapsulate(),
    };
    let kem_ciphertext = kem_ct.as_slice().to_vec();

    let (key, gcm_nonce) = derive_reply_key(ss_kem.as_slice(), ss_p384.raw_secret_bytes().as_slice(), nonce, pairing)?;

    let mut plain = Zeroizing::new([0u8; REPLY_PLAIN_LEN]);
    plain[..32].copy_from_slice(&*offer.secret);
    plain[32..48].copy_from_slice(pairing);
    plain[48..56].copy_from_slice(&offer.epoch.to_be_bytes());
    plain[56..60].copy_from_slice(&(time.hours() as u32).to_be_bytes());

    let aad = reply_aad(&ephemeral_pub, &kem_ciphertext, &offer.host_keys_hash, nonce);
    let cipher = Aes256Gcm::new_from_slice(&*key).map_err(|_| WarmError::Decrypt)?;
    let ciphertext = cipher
        .encrypt(Nonce::from_slice(&gcm_nonce), Payload { msg: &plain[..], aad: &aad })
        .map_err(|_| WarmError::Decrypt)?;
    Ok(ReplyCipher { ephemeral_pub, kem_ciphertext, ciphertext })
}

/// Host side: opens the phone's hybrid reply using the host's ephemeral P-384 + ML-KEM-1024 keys.
pub fn open_reply(
    reply: &ReplyCipher,
    host_p384: &SecretKey,
    host_mlkem: &DecapsulationKey<MlKem1024>,
    pairing: &[u8; 16],
    nonce: &[u8; 32],
) -> Result<ReplyPlain, WarmError> {
    if reply.ciphertext.len() != REPLY_CIPHER_LEN || reply.kem_ciphertext.len() != MLKEM1024_CT_LEN {
        return Err(WarmError::BadFormat);
    }
    let phone_pub = PublicKey::from_sec1_bytes(&reply.ephemeral_pub).map_err(|_| WarmError::BadKey)?;
    let host_point = host_p384.public_key().to_sec1_point(false);
    let host_p384_pub: [u8; P384_POINT_LEN] = host_point.as_bytes().try_into().map_err(|_| WarmError::BadKey)?;
    let host_mlkem_ek = host_mlkem.encapsulation_key().to_bytes().as_slice().to_vec();
    let host_keys = WarmHostKeys { p384_pub: host_p384_pub, mlkem_ek: host_mlkem_ek };
    let host_keys_hash = host_keys.hash();

    let ss_p384 = diffie_hellman(host_p384.to_nonzero_scalar(), phone_pub.as_affine());
    let kem_ct_arr: &[u8; MLKEM1024_CT_LEN] = reply.kem_ciphertext.as_slice().try_into().map_err(|_| WarmError::BadFormat)?;
    let kem_ct = Ciphertext::<MlKem1024>::from(*kem_ct_arr);
    let ss_kem = host_mlkem.decapsulate(&kem_ct);

    let (key, gcm_nonce) = derive_reply_key(ss_kem.as_slice(), ss_p384.raw_secret_bytes().as_slice(), nonce, pairing)?;

    let aad = reply_aad(&reply.ephemeral_pub, &reply.kem_ciphertext, &host_keys_hash, nonce);
    let cipher = Aes256Gcm::new_from_slice(&*key).map_err(|_| WarmError::Decrypt)?;
    let plain = Zeroizing::new(
        cipher
            .decrypt(Nonce::from_slice(&gcm_nonce), Payload { msg: &reply.ciphertext, aad: &aad })
            .map_err(|_| WarmError::Decrypt)?,
    );
    if plain.len() != REPLY_PLAIN_LEN {
        return Err(WarmError::BadFormat);
    }
    let mut secret = Zeroizing::new([0u8; 32]);
    secret.copy_from_slice(&plain[..32]);
    let mut got_pairing = [0u8; 16];
    got_pairing.copy_from_slice(&plain[32..48]);
    if !ct_eq(&got_pairing, pairing) {
        return Err(WarmError::Decrypt);
    }
    let epoch = u64::from_be_bytes(plain[48..56].try_into().map_err(|_| WarmError::BadFormat)?);
    let hours = u32::from_be_bytes(plain[56..60].try_into().map_err(|_| WarmError::BadFormat)?);
    let time = match hours {
        1 => VaultTime::Hour,
        4 => VaultTime::Hours4,
        8 => VaultTime::Hours8,
        20 => VaultTime::Hours20,
        _ => return Err(WarmError::BadDuration),
    };
    Ok(ReplyPlain { secret, pairing: got_pairing, epoch, time })
}

fn reply_aad(phone_pub: &[u8; P384_POINT_LEN], kem_ct: &[u8], host_keys_hash: &[u8; 48], nonce: &[u8; 32]) -> Vec<u8> {
    let mut aad = Vec::with_capacity(REPLY_DOMAIN.len() + P384_POINT_LEN + kem_ct.len() + 48 + 32);
    aad.extend_from_slice(REPLY_DOMAIN);
    aad.extend_from_slice(phone_pub);
    aad.extend_from_slice(kem_ct);
    aad.extend_from_slice(host_keys_hash);
    aad.extend_from_slice(nonce);
    aad
}

fn derive_reply_key(
    ss_kem: &[u8],
    ss_p384: &[u8],
    nonce: &[u8; 32],
    pairing: &[u8; 16],
) -> Result<(Zeroizing<[u8; 32]>, [u8; 12]), WarmError> {
    let mut salt = [0u8; 48];
    salt[..32].copy_from_slice(nonce);
    salt[32..48].copy_from_slice(pairing);
    let mut ikm = Zeroizing::new(Vec::with_capacity(ss_kem.len() + ss_p384.len()));
    ikm.extend_from_slice(ss_kem);
    ikm.extend_from_slice(ss_p384);
    let mut okm = Zeroizing::new([0u8; 44]);
    Hkdf::<Sha384>::new(Some(&salt), &ikm)
        .expand(REPLY_DOMAIN, &mut *okm)
        .map_err(|_| WarmError::Decrypt)?;
    let mut key = Zeroizing::new([0u8; 32]);
    key.copy_from_slice(&okm[..32]);
    let mut gcm_nonce = [0u8; 12];
    gcm_nonce.copy_from_slice(&okm[32..44]);
    Ok((key, gcm_nonce))
}
