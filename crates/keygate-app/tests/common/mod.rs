//! A PC in miniature: the `state` message as the bridge sends it, built from real agent messages and session proofs.
#![allow(dead_code)]

#[path = "../../../keygate-core/tests/common/mod.rs"]
pub mod wire;

use keygate_app::check::{Clock, Phone};
use keygate_core::proof;
use keygate_wire::phone::{Key, Request, Server, ServerMessage, Vault, encode};
use p256::ecdsa::signature::Signer;
use p256::ecdsa::{DerSignature, SigningKey};
use wire::*;

pub const WALL: u64 = 1_800_000_000;
pub const NOW: u64 = 5_000_000;
pub const CLOCK: Clock = Clock { wall: WALL, now_ms: NOW };
pub const PAIRING: [u8; 16] = [3; 16];

pub fn approval_key() -> SigningKey {
    SigningKey::from_slice(&[5; 32]).unwrap()
}

pub fn phone() -> Phone {
    Phone { pairing: PAIRING, approval: approval_key().verifying_key().to_sec1_point(false).as_bytes().to_vec() }
}

pub fn sign(bytes: &[u8]) -> Vec<u8> {
    let signature: DerSignature = approval_key().sign(bytes);
    signature.as_bytes().to_vec()
}

/// SSH key `k` and the server it is for.
pub fn user(k: u8) -> ed25519_dalek::SigningKey {
    signing_key(10 + k)
}

pub fn host(h: u8) -> ed25519_dalek::SigningKey {
    signing_key(20 + h)
}

pub fn public(k: u8) -> Vec<u8> {
    user(k).verifying_key().as_bytes().to_vec()
}

/// Keys 0 and 1, each pinned to the server of its number.
pub fn keys() -> Vec<Key> {
    let key = |k: u8| Key {
        public: public(k),
        name: format!("key {k}"),
        servers: vec![Server { name: format!("server{k}"), key: blob(&host(k)) }],
    };
    vec![key(0), key(1)]
}

/// The list the app keeps, as it was taken at pairing.
pub fn known() -> String {
    serde_json::to_string(&keys()).unwrap()
}

pub fn tag(session: u8, issued: u64) -> String {
    let sk = p384::ecdsa::SigningKey::from_slice(&[30 + session; 48]).unwrap();
    proof::encode(&sk, "claude T3 1c552e3d", [session; 16], issued).unwrap()
}

/// A login for key `k` to server `h`, with a proof made just now.
pub fn request(k: u8, h: u8) -> Request {
    let sid = [7; 32];
    let key = blob(&user(k));
    Request {
        id: vec![1; 16],
        nonce: vec![2; 32],
        bind: Some(bind(&host(h), &sid, false)),
        sign: sign_msg(&key, &userauth(&sid, &key, PUBLICKEY, None)),
        proof: Some(tag(0, WALL)),
        command: "ssh.exe git@github.com git-upload-pack".into(),
        window: Some(3600),
        shared: false,
        seconds_left: 100,
    }
}

pub fn state(requests: Vec<Request>) -> Vec<u8> {
    state_with(requests, keys())
}

pub fn state_with(requests: Vec<Request>, keys: Vec<Key>) -> Vec<u8> {
    let vault = Vault { unlocked_seconds: Some(500), missing: 0 };
    payload(&ServerMessage::State { vault, requests, keys, refused: None, unlock_seconds: None, endpoints: None, warm: None })
}

pub fn payload(message: &ServerMessage) -> Vec<u8> {
    encode(message).unwrap()[4..].to_vec()
}
