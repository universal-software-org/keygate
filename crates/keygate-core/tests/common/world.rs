//! Ready-made keys, hosts, requests and proofs for the machine tests.
#![allow(dead_code)]

use std::collections::BTreeMap;
use std::time::Duration;

use super::common::*;
use keygate_core::agent::*;
use keygate_core::approval::{PhoneKey, Request};
use keygate_core::machine::*;
use keygate_core::proof;
use p256::ecdsa::signature::Signer;
use p256::ecdsa::{DerSignature, SigningKey as ApprovalKey};

pub const WALL: u64 = 1_800_000_000;

pub fn secs(n: u64) -> Duration {
    Duration::from_secs(n)
}

/// The time and lock setting of each key.
pub const SETTINGS: [(WindowTime, bool); 3] = [(WindowTime::Hour, false), (WindowTime::Hours20, false), (WindowTime::Hour, true)];

pub fn key_id(k: usize) -> KeyId {
    KeyId::new(blob(&signing_key(10 + k as u8)))
}

/// Server `h`. Key `k` is pinned to server `k`; the last key also to server 0.
pub fn host_id(h: usize) -> HostKey {
    HostKey::new(blob(&signing_key(20 + h as u8)))
}

pub fn pinned(k: usize) -> Vec<HostKey> {
    if k == 2 { vec![host_id(2), host_id(0)] } else { vec![host_id(k)] }
}

/// Whether each key is shared: its windows cover every session.
pub const SHARED: [bool; 3] = [false, true, false];

pub fn policies() -> BTreeMap<KeyId, KeyPolicy> {
    SETTINGS
        .iter()
        .enumerate()
        .map(|(k, &(time, end_on_lock))| (key_id(k), KeyPolicy { pinned: pinned(k), time, end_on_lock, shared: SHARED[k] }))
        .collect()
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Kind {
    /// A login on a connection bound to server `h`.
    Login,
    HostboundLogin,
    /// A login with no `session-bind`.
    Unbound,
    /// SSHSIG data, as for git commit signing.
    NotLogin,
    Forwarded,
    OtherSessionId,
}

/// What the parser makes of a sign request of this kind, on a fresh connection.
pub fn request(k: usize, h: usize, kind: Kind, tag: u32) -> SignRequest {
    let sid = [(tag % 251) as u8 + 1; 32];
    let key = key_id(k);
    let mut conn = Connection::new();
    if kind != Kind::Unbound {
        conn.handle(&bind(&signing_key(20 + h as u8), &sid, kind == Kind::Forwarded));
    }
    let data = match kind {
        Kind::NotLogin => [b"SSHSIG".as_slice(), &tag.to_be_bytes()].concat(),
        Kind::HostboundLogin => userauth(&sid, key.blob(), HOSTBOUND, Some(host_id(h).blob())),
        Kind::OtherSessionId => userauth(&[0; 32], key.blob(), PUBLICKEY, None),
        _ => userauth(&sid, key.blob(), PUBLICKEY, None),
    };
    match conn.handle(&sign_msg(key.blob(), &data)) {
        Incoming::Sign(r) => r,
        other => panic!("{other:?}"),
    }
}

fn session_key(s: usize) -> p384::ecdsa::SigningKey {
    p384::ecdsa::SigningKey::from_slice(&[30 + s as u8; 48]).unwrap()
}

/// A proof by session `s`.
pub fn tag(s: usize, nonce: u8, issued: u64) -> String {
    proof::encode(&session_key(s), &format!("session {s}"), [nonce; 16], issued).unwrap()
}

pub fn session_id(s: usize) -> [u8; 32] {
    *proof::SessionId::from_verifying_key(session_key(s).verifying_key()).as_bytes()
}

/// The approval key of test phone `n`.
fn approval_key(n: u8) -> ApprovalKey {
    ApprovalKey::from_slice(&[40 + n; 32]).unwrap()
}

/// Test phone `n`, as keygate knows it after pairing.
pub fn phone(n: u8) -> Phone {
    let point = approval_key(n).verifying_key().to_sec1_point(false);
    Phone { pairing: [n; 16], key: PhoneKey::from_sec1(point.as_bytes()).unwrap(), allow_warm: false }
}

/// What phone `n` sends after a fingerprint.
pub fn phone_signs(n: u8, request: &Request, choice: Option<WindowTime>) -> Vec<u8> {
    let signature: DerSignature = approval_key(n).sign(&request.signed_bytes(choice));
    signature.as_bytes().to_vec()
}

/// As [`phone_signs`], in version 1 of `docs/APPROVAL.md`, as an older app: another prefix and no byte for sharing.
pub fn old_phone_signs(n: u8, request: &Request, choice: Option<WindowTime>) -> Vec<u8> {
    let v2 = request.signed_bytes(choice);
    let (head, seconds) = v2.split_at(v2.len() - 4);
    let v1 = [b"keygate-phone-approval-v1\0", &head[26..head.len() - 1], seconds].concat();
    let signature: DerSignature = approval_key(n).sign(&v1);
    signature.as_bytes().to_vec()
}

/// The request nonce for request number `n`.
pub fn nonce(n: u32) -> [u8; 32] {
    let mut nonce = [0; 32];
    nonce[..4].copy_from_slice(&n.to_be_bytes());
    nonce
}
