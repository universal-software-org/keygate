//! Warm split-secret phone unlock cryptography:
//! - RSA-2048 SPKI DER parsing and RFC 8017 OAEP-SHA256 (MGF1-SHA256) encryption of the offer `(S, host_pub, epoch)`
//!   so keygate can arm offline at each PC Hello Unlock/Refresh without talking to the phone.
//! - Ephemeral P-256 ECDH + HKDF-SHA256 + AES-256-GCM sealing/opening of the phone's unlock/refresh reply
//!   `(S, pairing_id, epoch, hours)` so `keygate-bridge` remains strictly delivery-only.

use aes_gcm::aead::{Aead, KeyInit, Payload};
use aes_gcm::{Aes256Gcm, Nonce};
use p256::ecdh::diffie_hellman;
use p256::elliptic_curve::sec1::ToSec1Point;
use p256::{PublicKey, SecretKey};
use sha2::{Digest, Sha256};
use zeroize::Zeroizing;

use crate::machine::VaultTime;

/// Byte length of an RSA-2048 modulus and ciphertext.
pub const RSA_BYTES: usize = 256;
/// Maximum SPKI DER size we accept for an RSA-2048 public key.
pub const MAX_UNLOCK_SPKI: usize = 320;
/// Size of the offer plaintext: `S` (32) + `host_pub` (65) + `epoch` (8).
pub const OFFER_PLAIN_LEN: usize = 32 + 65 + 8;
/// Size of the reply plaintext: `S` (32) + `pairing` (16) + `epoch` (8) + `hours` (4).
pub const REPLY_PLAIN_LEN: usize = 32 + 16 + 8 + 4;
/// Size of the reply ciphertext: `REPLY_PLAIN_LEN` + 16-byte GCM tag.
pub const REPLY_CIPHER_LEN: usize = REPLY_PLAIN_LEN + 16;

const REPLY_DOMAIN: &[u8] = b"keygate-warm-unlock-reply-v1\0";
const RSA_OID: &[u8] = &[0x06, 0x09, 0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x01];

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum WarmError {
    BadKey,
    BadFormat,
    Decrypt,
    BadDuration,
}

/// Validated RSA-2048 public key (`e = 65537`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Rsa2048PublicKey {
    /// Big-endian 2048-bit modulus (high bit set, odd).
    modulus: [u8; RSA_BYTES],
}

impl Rsa2048PublicKey {
    /// Parses a DER-encoded `SubjectPublicKeyInfo` for an RSA-2048 key with `e = 65537`.
    pub fn from_spki_der(spki: &[u8]) -> Result<Self, WarmError> {
        if spki.len() > MAX_UNLOCK_SPKI {
            return Err(WarmError::BadKey);
        }
        let body = der_tag(spki, 0x30)?;
        let (alg, rest) = der_next(body, 0x30)?;
        // AlgorithmIdentifier: SEQUENCE { OID rsaEncryption, NULL }
        let (oid_body, alg_rest) = der_next_raw(alg)?;
        if oid_body != RSA_OID {
            return Err(WarmError::BadKey);
        }
        if !alg_rest.is_empty() && alg_rest != [0x05, 0x00] {
            return Err(WarmError::BadKey);
        }
        let (bitstr, trailing) = der_next(rest, 0x03)?;
        if !trailing.is_empty() || bitstr.first() != Some(&0x00) {
            return Err(WarmError::BadKey);
        }
        let pkcs1 = der_tag(&bitstr[1..], 0x30)?;
        let (n_bytes, pkcs1_rest) = der_next(pkcs1, 0x02)?;
        let (e_bytes, pkcs1_end) = der_next(pkcs1_rest, 0x02)?;
        if !pkcs1_end.is_empty() {
            return Err(WarmError::BadKey);
        }
        // Require e = 65537 (0x010001).
        if e_bytes != [0x01, 0x00, 0x01] {
            return Err(WarmError::BadKey);
        }
        // Strip single DER sign byte 0x00 if present; require exact 2048-bit modulus (high bit set, odd).
        let n_clean = match n_bytes.strip_prefix(&[0x00]) {
            Some(stripped) if stripped.first().is_some_and(|&b| b & 0x80 != 0) => stripped,
            _ => return Err(WarmError::BadKey),
        };
        if n_clean.len() != RSA_BYTES || (n_clean[RSA_BYTES - 1] & 1) == 0 {
            return Err(WarmError::BadKey);
        }
        let mut modulus = [0u8; RSA_BYTES];
        modulus.copy_from_slice(n_clean);
        Ok(Self { modulus })
    }

    /// Encrypts `msg` (at most 190 bytes) using RSAES-OAEP with SHA-256 and MGF1-SHA256 (`seed` must be 32 random bytes).
    pub fn encrypt_oaep_sha256(&self, msg: &[u8], seed: [u8; 32]) -> Result<[u8; RSA_BYTES], WarmError> {
        let em = oaep_encode_sha256(msg, seed)?;
        Ok(rsa_pub_op_65537(&em, &self.modulus))
    }
}

/// Decoded contents of a warm unlock offer (decrypted on the phone by Android Keystore RSA-OAEP).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct OfferPlain {
    pub secret: [u8; 32],
    pub host_pub: [u8; 65],
    pub epoch: u64,
}

impl OfferPlain {
    pub fn encode(&self) -> [u8; OFFER_PLAIN_LEN] {
        let mut out = [0u8; OFFER_PLAIN_LEN];
        out[..32].copy_from_slice(&self.secret);
        out[32..97].copy_from_slice(&self.host_pub);
        out[97..105].copy_from_slice(&self.epoch.to_be_bytes());
        out
    }

    pub fn decode(bytes: &[u8]) -> Result<Self, WarmError> {
        if bytes.len() != OFFER_PLAIN_LEN {
            return Err(WarmError::BadFormat);
        }
        let mut secret = [0u8; 32];
        secret.copy_from_slice(&bytes[..32]);
        let mut host_pub = [0u8; 65];
        host_pub.copy_from_slice(&bytes[32..97]);
        // Validate SEC1 uncompressed P-256 point.
        PublicKey::from_sec1_bytes(&host_pub).map_err(|_| WarmError::BadFormat)?;
        let epoch = u64::from_be_bytes(bytes[97..105].try_into().map_err(|_| WarmError::BadFormat)?);
        Ok(Self { secret, host_pub, epoch })
    }
}

/// Encrypted warm unlock reply sent from phone to host (opaque to `keygate-bridge`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ReplyCipher {
    pub ephemeral_pub: [u8; 65],
    pub ciphertext: Vec<u8>,
}

/// Decoded warm unlock reply verified by the host.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ReplyPlain {
    pub secret: [u8; 32],
    pub pairing: [u8; 16],
    pub epoch: u64,
    pub time: VaultTime,
}

/// Phone side: seals `(offer.secret, pairing, offer.epoch, time)` to `offer.host_pub` using ephemeral P-256 ECDH + AES-256-GCM.
/// `ephemeral_secret` must be a freshly generated P-256 `SecretKey`.
pub fn seal_reply(
    offer: &OfferPlain,
    pairing: &[u8; 16],
    nonce: &[u8; 32],
    time: VaultTime,
    ephemeral_secret: &SecretKey,
) -> Result<ReplyCipher, WarmError> {
    let host_pub = PublicKey::from_sec1_bytes(&offer.host_pub).map_err(|_| WarmError::BadKey)?;
    let phone_point = ephemeral_secret.public_key().to_sec1_point(false);
    let ephemeral_pub: [u8; 65] = phone_point.as_bytes().try_into().map_err(|_| WarmError::BadKey)?;

    let shared = diffie_hellman(ephemeral_secret.to_nonzero_scalar(), host_pub.as_affine());
    let (key, gcm_nonce) = derive_reply_key(shared.raw_secret_bytes(), nonce, pairing);

    let mut plain = Zeroizing::new([0u8; REPLY_PLAIN_LEN]);
    plain[..32].copy_from_slice(&offer.secret);
    plain[32..48].copy_from_slice(pairing);
    plain[48..56].copy_from_slice(&offer.epoch.to_be_bytes());
    plain[56..60].copy_from_slice(&(time.hours() as u32).to_be_bytes());

    let aad = reply_aad(&ephemeral_pub, &offer.host_pub, nonce);
    let cipher = Aes256Gcm::new_from_slice(&*key).map_err(|_| WarmError::Decrypt)?;
    let ciphertext = cipher
        .encrypt(Nonce::from_slice(&gcm_nonce), Payload { msg: &plain[..], aad: &aad })
        .map_err(|_| WarmError::Decrypt)?;
    Ok(ReplyCipher { ephemeral_pub, ciphertext })
}

/// Host side: opens the phone's reply using the host's ephemeral `host_secret`, verifying `pairing`, `nonce`, and `hours`.
pub fn open_reply(
    reply: &ReplyCipher,
    host_secret: &SecretKey,
    pairing: &[u8; 16],
    nonce: &[u8; 32],
) -> Result<ReplyPlain, WarmError> {
    if reply.ciphertext.len() != REPLY_CIPHER_LEN {
        return Err(WarmError::BadFormat);
    }
    let phone_pub = PublicKey::from_sec1_bytes(&reply.ephemeral_pub).map_err(|_| WarmError::BadKey)?;
    let host_point = host_secret.public_key().to_sec1_point(false);
    let host_pub: [u8; 65] = host_point.as_bytes().try_into().map_err(|_| WarmError::BadKey)?;

    let shared = diffie_hellman(host_secret.to_nonzero_scalar(), phone_pub.as_affine());
    let (key, gcm_nonce) = derive_reply_key(shared.raw_secret_bytes(), nonce, pairing);

    let aad = reply_aad(&reply.ephemeral_pub, &host_pub, nonce);
    let cipher = Aes256Gcm::new_from_slice(&*key).map_err(|_| WarmError::Decrypt)?;
    let plain = Zeroizing::new(
        cipher
            .decrypt(Nonce::from_slice(&gcm_nonce), Payload { msg: &reply.ciphertext, aad: &aad })
            .map_err(|_| WarmError::Decrypt)?,
    );
    if plain.len() != REPLY_PLAIN_LEN {
        return Err(WarmError::BadFormat);
    }
    let mut secret = [0u8; 32];
    secret.copy_from_slice(&plain[..32]);
    let mut got_pairing = [0u8; 16];
    got_pairing.copy_from_slice(&plain[32..48]);
    if got_pairing != *pairing {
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

fn reply_aad(phone_pub: &[u8; 65], host_pub: &[u8; 65], nonce: &[u8; 32]) -> Vec<u8> {
    let mut aad = Vec::with_capacity(REPLY_DOMAIN.len() + 65 + 65 + 32);
    aad.extend_from_slice(REPLY_DOMAIN);
    aad.extend_from_slice(phone_pub);
    aad.extend_from_slice(host_pub);
    aad.extend_from_slice(nonce);
    aad
}

fn derive_reply_key(shared: &[u8], nonce: &[u8; 32], pairing: &[u8; 16]) -> (Zeroizing<[u8; 32]>, [u8; 12]) {
    let mut salt = [0u8; 48];
    salt[..32].copy_from_slice(nonce);
    salt[32..48].copy_from_slice(pairing);
    let okm = hkdf_sha256_44(&salt, shared, REPLY_DOMAIN);
    let mut key = Zeroizing::new([0u8; 32]);
    key.copy_from_slice(&okm[..32]);
    let mut gcm_nonce = [0u8; 12];
    gcm_nonce.copy_from_slice(&okm[32..44]);
    (key, gcm_nonce)
}

/// RFC 5869 HKDF-SHA256 producing 44 bytes (32-byte AES key + 12-byte GCM nonce).
fn hkdf_sha256_44(salt: &[u8], ikm: &[u8], info: &[u8]) -> Zeroizing<[u8; 44]> {
    let prk = hmac_sha256(salt, ikm);
    let t1 = hmac_sha256(&*prk, &[info, &[1]].concat());
    let t2 = hmac_sha256(&*prk, &[&t1[..], info, &[2]].concat());
    let mut out = Zeroizing::new([0u8; 44]);
    out[..32].copy_from_slice(&*t1);
    out[32..44].copy_from_slice(&t2[..12]);
    out
}

fn hmac_sha256(key: &[u8], msg: &[u8]) -> Zeroizing<[u8; 32]> {
    let mut k = Zeroizing::new([0u8; 64]);
    if key.len() > 64 {
        let h = Sha256::digest(key);
        k[..32].copy_from_slice(&h);
    } else {
        k[..key.len()].copy_from_slice(key);
    }
    let mut ipad = Zeroizing::new([0x36u8; 64]);
    let mut opad = Zeroizing::new([0x5cu8; 64]);
    for i in 0..64 {
        ipad[i] ^= k[i];
        opad[i] ^= k[i];
    }
    let mut inner = Sha256::new();
    inner.update(&*ipad);
    inner.update(msg);
    let inner_hash = inner.finalize();
    let mut outer = Sha256::new();
    outer.update(&*opad);
    outer.update(inner_hash);
    let mut out = Zeroizing::new([0u8; 32]);
    out.copy_from_slice(&outer.finalize());
    out
}

// --- Minimal DER helpers for RSA-2048 SubjectPublicKeyInfo ---

fn der_next_raw(input: &[u8]) -> Result<(&[u8], &[u8]), WarmError> {
    if input.len() < 2 {
        return Err(WarmError::BadKey);
    }
    let (len, hdr) = der_len(&input[1..])?;
    let total = 1 + hdr + len;
    if total > input.len() {
        return Err(WarmError::BadKey);
    }
    Ok((&input[..total], &input[total..]))
}

fn der_next(input: &[u8], tag: u8) -> Result<(&[u8], &[u8]), WarmError> {
    if input.first() != Some(&tag) {
        return Err(WarmError::BadKey);
    }
    let (len, hdr) = der_len(&input[1..])?;
    let start = 1 + hdr;
    let end = start.checked_add(len).ok_or(WarmError::BadKey)?;
    if end > input.len() {
        return Err(WarmError::BadKey);
    }
    Ok((&input[start..end], &input[end..]))
}

fn der_tag(input: &[u8], tag: u8) -> Result<&[u8], WarmError> {
    let (body, rest) = der_next(input, tag)?;
    if !rest.is_empty() {
        return Err(WarmError::BadKey);
    }
    Ok(body)
}

fn der_len(input: &[u8]) -> Result<(usize, usize), WarmError> {
    let &first = input.first().ok_or(WarmError::BadKey)?;
    if first & 0x80 == 0 {
        return Ok((first as usize, 1));
    }
    let count = (first & 0x7f) as usize;
    if count == 0 || count > 2 || input.len() < 1 + count {
        return Err(WarmError::BadKey);
    }
    let mut len = 0usize;
    for &b in &input[1..1 + count] {
        len = (len << 8) | b as usize;
    }
    if len < 0x80 || (count == 2 && len < 0x100) {
        return Err(WarmError::BadKey);
    }
    Ok((len, 1 + count))
}

// --- RFC 8017 EME-OAEP (SHA-256, MGF1-SHA256) + 2048-bit RSA public op (e = 65537) ---

fn oaep_encode_sha256(msg: &[u8], seed: [u8; 32]) -> Result<[u8; RSA_BYTES], WarmError> {
    const HLEN: usize = 32;
    const DB_LEN: usize = RSA_BYTES - HLEN - 1; // 223
    if msg.len() > RSA_BYTES - 2 * HLEN - 2 {
        return Err(WarmError::BadFormat);
    }
    let lhash = Sha256::digest(b"");
    let mut db = [0u8; DB_LEN];
    db[..HLEN].copy_from_slice(&lhash);
    let ps_end = DB_LEN - msg.len() - 1;
    db[ps_end] = 0x01;
    db[ps_end + 1..].copy_from_slice(msg);

    let db_mask = mgf1_sha256(&seed, DB_LEN);
    for i in 0..DB_LEN {
        db[i] ^= db_mask[i];
    }
    let seed_mask = mgf1_sha256(&db, HLEN);
    let mut masked_seed = seed;
    for i in 0..HLEN {
        masked_seed[i] ^= seed_mask[i];
    }
    let mut em = [0u8; RSA_BYTES];
    em[0] = 0x00;
    em[1..1 + HLEN].copy_from_slice(&masked_seed);
    em[1 + HLEN..].copy_from_slice(&db);
    Ok(em)
}

fn mgf1_sha256(seed: &[u8], len: usize) -> Vec<u8> {
    let mut out = Vec::with_capacity(len);
    let mut counter = 0u32;
    while out.len() < len {
        let mut h = Sha256::new();
        h.update(seed);
        h.update(counter.to_be_bytes());
        let block = h.finalize();
        let take = (len - out.len()).min(32);
        out.extend_from_slice(&block[..take]);
        counter += 1;
    }
    out
}

/// Computes `m^65537 mod n` for 2048-bit big-endian `m < n` and odd `n` using Montgomery multiplication (32 × u64 limbs).
fn rsa_pub_op_65537(m_be: &[u8; RSA_BYTES], n_be: &[u8; RSA_BYTES]) -> [u8; RSA_BYTES] {
    const L: usize = 32;
    let m = from_be(m_be);
    let n = from_be(n_be);
    // n0_inv = -n[0]^{-1} mod 2^64 (Newton-Raphson)
    let n0_inv = mont_inv(n[0]);
    // R^2 mod n (compute 2^4096 mod n via 4096 modular doublings of 1, or R mod n then 2048 doublings)
    let mut r2 = [0u64; L];
    r2[0] = 1;
    for _ in 0..4096 {
        r2 = add_mod(&r2, &r2, &n);
    }
    let base = mont_mul(&m, &r2, &n, n0_inv);
    // e = 65537 = 2^16 + 1 -> 16 squarings then multiply by base
    let mut acc = base;
    for _ in 0..16 {
        acc = mont_mul(&acc, &acc, &n, n0_inv);
    }
    acc = mont_mul(&acc, &base, &n, n0_inv);
    // Convert out of Montgomery form: multiply by 1.
    let mut one = [0u64; L];
    one[0] = 1;
    let res = mont_mul(&acc, &one, &n, n0_inv);
    to_be(&res)
}

fn from_be(bytes: &[u8; RSA_BYTES]) -> [u64; 32] {
    let mut out = [0u64; 32];
    for i in 0..32 {
        let start = RSA_BYTES - (i + 1) * 8;
        out[i] = u64::from_be_bytes(bytes[start..start + 8].try_into().unwrap());
    }
    out
}

fn to_be(limbs: &[u64; 32]) -> [u8; RSA_BYTES] {
    let mut out = [0u8; RSA_BYTES];
    for i in 0..32 {
        let start = RSA_BYTES - (i + 1) * 8;
        out[start..start + 8].copy_from_slice(&limbs[i].to_be_bytes());
    }
    out
}

fn mont_inv(n0: u64) -> u64 {
    let mut x = 1u64;
    for _ in 0..6 {
        x = x.wrapping_mul(2u64.wrapping_sub(n0.wrapping_mul(x)));
    }
    x.wrapping_neg()
}

fn ge(a: &[u64; 32], b: &[u64; 32]) -> bool {
    for i in (0..32).rev() {
        if a[i] != b[i] {
            return a[i] > b[i];
        }
    }
    true
}

fn sub_raw(a: &[u64; 32], b: &[u64; 32]) -> [u64; 32] {
    let mut out = [0u64; 32];
    let mut borrow = 0u128;
    for i in 0..32 {
        let lhs = a[i] as u128;
        let rhs = b[i] as u128 + borrow;
        if lhs >= rhs {
            out[i] = (lhs - rhs) as u64;
            borrow = 0;
        } else {
            out[i] = ((1u128 << 64) + lhs - rhs) as u64;
            borrow = 1;
        }
    }
    out
}

fn add_mod(a: &[u64; 32], b: &[u64; 32], n: &[u64; 32]) -> [u64; 32] {
    let mut out = [0u64; 32];
    let mut carry = 0u128;
    for i in 0..32 {
        let s = a[i] as u128 + b[i] as u128 + carry;
        out[i] = s as u64;
        carry = s >> 64;
    }
    if carry != 0 || ge(&out, n) {
        sub_raw(&out, n)
    } else {
        out
    }
}

/// CIOS Montgomery multiplication: `a * b * R^{-1} mod n`.
fn mont_mul(a: &[u64; 32], b: &[u64; 32], n: &[u64; 32], n0_inv: u64) -> [u64; 32] {
    let mut t = [0u64; 34];
    for i in 0..32 {
        let mut carry = 0u128;
        for j in 0..32 {
            let v = t[j] as u128 + (a[j] as u128) * (b[i] as u128) + carry;
            t[j] = v as u64;
            carry = v >> 64;
        }
        let v = t[32] as u128 + carry;
        t[32] = v as u64;
        t[33] = (v >> 64) as u64;

        let m = t[0].wrapping_mul(n0_inv);
        let mut carry = ((t[0] as u128) + (m as u128) * (n[0] as u128)) >> 64;
        for j in 1..32 {
            let v = t[j] as u128 + (m as u128) * (n[j] as u128) + carry;
            t[j - 1] = v as u64;
            carry = v >> 64;
        }
        let v = t[32] as u128 + carry;
        t[31] = v as u64;
        t[32] = t[33].wrapping_add((v >> 64) as u64);
        t[33] = 0;
    }
    let mut out = [0u64; 32];
    out.copy_from_slice(&t[..32]);
    if t[32] != 0 || ge(&out, n) {
        sub_raw(&out, n)
    } else {
        out
    }
}
