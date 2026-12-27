//! Hand-built agent messages. Keys come from fixed seeds; no agent or server is contacted.
#![allow(dead_code)]

use ed25519_dalek::{Signer, SigningKey};

pub fn put(out: &mut Vec<u8>, s: &[u8]) {
    out.extend((s.len() as u32).to_be_bytes());
    out.extend_from_slice(s);
}

pub fn strings(parts: &[&[u8]]) -> Vec<u8> {
    let mut out = vec![];
    parts.iter().for_each(|p| put(&mut out, p));
    out
}

pub fn signing_key(seed: u8) -> SigningKey {
    SigningKey::from_bytes(&[seed; 32])
}

/// The wire form of an Ed25519 public key.
pub fn blob(key: &SigningKey) -> Vec<u8> {
    strings(&[b"ssh-ed25519", key.verifying_key().as_bytes()])
}

pub fn bind_msg(host_blob: &[u8], sid: &[u8], signature: &[u8], forwarding: bool) -> Vec<u8> {
    let mut m = vec![27];
    put(&mut m, b"session-bind@openssh.com");
    put(&mut m, host_blob);
    put(&mut m, sid);
    put(&mut m, signature);
    m.push(forwarding as u8);
    m
}

pub fn bind(host: &SigningKey, sid: &[u8], forwarding: bool) -> Vec<u8> {
    let sig = strings(&[b"ssh-ed25519", &host.sign(sid).to_bytes()]);
    bind_msg(&blob(host), sid, &sig, forwarding)
}

pub const PUBLICKEY: &[u8] = b"publickey";
pub const HOSTBOUND: &[u8] = b"publickey-hostbound-v00@openssh.com";

/// The data an SSH client asks the agent to sign to log in (RFC 4252 section 7).
pub fn userauth(sid: &[u8], key_blob: &[u8], method: &[u8], host_blob: Option<&[u8]>) -> Vec<u8> {
    let mut d = vec![];
    put(&mut d, sid);
    d.push(50);
    put(&mut d, b"git");
    put(&mut d, b"ssh-connection");
    put(&mut d, method);
    d.push(1);
    put(&mut d, b"ssh-ed25519");
    put(&mut d, key_blob);
    if let Some(h) = host_blob {
        put(&mut d, h);
    }
    d
}

pub fn sign_msg(key_blob: &[u8], data: &[u8]) -> Vec<u8> {
    let mut m = vec![13];
    put(&mut m, key_blob);
    put(&mut m, data);
    m.extend(0u32.to_be_bytes());
    m
}
