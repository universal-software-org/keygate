//! The phone approval, format version 1. See `docs/APPROVAL.md`. Used by keygate to check one and by the app to make one.

use p256::ecdsa::signature::Verifier;
use p256::ecdsa::{DerSignature, VerifyingKey};
use sha2::{Digest, Sha256};

use crate::agent::{HostKey, KeyId};
use crate::machine::WindowTime;

/// Prefix of the signed bytes, so the approval key's signature means nothing anywhere else.
pub const DOMAIN: &[u8] = b"keygate-phone-approval-v1\0";

/// The public half of a paired phone's approval key.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PhoneKey(VerifyingKey);

impl PhoneKey {
    /// From an uncompressed SEC1 point: `04`, x and y, 65 bytes.
    pub fn from_sec1(point: &[u8]) -> Result<PhoneKey, ApprovalError> {
        let uncompressed = point.len() == 65 && point[0] == 4;
        VerifyingKey::from_sec1_bytes(point).ok().filter(|_| uncompressed).map(PhoneKey).ok_or(ApprovalError::Format)
    }
}

/// The request an approval is for.
#[derive(Clone, Copy, Debug)]
pub struct Request<'a> {
    /// Names one pairing, so that nothing signed under an earlier one counts.
    pub pairing: [u8; 16],
    /// Random, made by keygate for this request.
    pub nonce: [u8; 32],
    /// The exact bytes the SSH key is to sign.
    pub data: &'a [u8],
    pub key: &'a KeyId,
    /// `None`: unknown server.
    pub server: Option<&'a HostKey>,
    /// The session's public key. `None`: no valid proof.
    pub session: Option<[u8; 32]>,
}

impl Request<'_> {
    /// What the approval key signs. `choice`: `None` is Once. Every field has a fixed length or says its own.
    pub fn signed_bytes(&self, choice: Option<WindowTime>) -> Vec<u8> {
        let mut out = DOMAIN.to_vec();
        out.extend(self.pairing);
        out.extend(self.nonce);
        out.extend(Sha256::digest(self.data));
        put(&mut out, self.key.blob());
        out.push(self.server.is_some().into());
        if let Some(server) = self.server {
            put(&mut out, server.blob());
        }
        out.push(self.session.is_some().into());
        out.extend(self.session.iter().flatten());
        let seconds = choice.map_or(0, |time| time.duration().as_secs() as u32);
        out.extend(seconds.to_be_bytes());
        out
    }
}

fn put(out: &mut Vec<u8>, s: &[u8]) {
    out.extend((s.len() as u32).to_be_bytes());
    out.extend_from_slice(s);
}

/// An approval whose signature was good. Only [`verify`] makes one. Whether it still counts is the machine's job.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PhoneApproval {
    key: PhoneKey,
    signed: Vec<u8>,
    choice: Option<WindowTime>,
}

impl PhoneApproval {
    /// The key that signed.
    pub fn key(&self) -> &PhoneKey {
        &self.key
    }
    /// The bytes it signed.
    pub fn signed(&self) -> &[u8] {
        &self.signed
    }
    pub fn choice(&self) -> Option<WindowTime> {
        self.choice
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ApprovalError {
    Format,
    Signature,
}

/// Checks a DER signature by `key` over this request and choice.
pub fn verify(
    key: &PhoneKey,
    request: &Request,
    choice: Option<WindowTime>,
    signature: &[u8],
) -> Result<PhoneApproval, ApprovalError> {
    let signature = DerSignature::try_from(signature).map_err(|_| ApprovalError::Format)?;
    let signed = request.signed_bytes(choice);
    key.0.verify(&signed, &signature).map_err(|_| ApprovalError::Signature)?;
    Ok(PhoneApproval { key: key.clone(), signed, choice })
}
