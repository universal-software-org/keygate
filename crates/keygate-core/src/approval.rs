//! The phone approval, format version 2, and version 1 for a key that is not shared. See `docs/APPROVAL.md`. Used by keygate to check one and by the app to make one.

use p256::ecdsa::signature::Verifier;
use p256::ecdsa::{DerSignature, VerifyingKey};
use sha2::{Digest, Sha256};

use crate::agent::{HostKey, KeyId};
use crate::machine::WindowTime;

/// Prefix of the signed bytes, so the approval key's signature means nothing anywhere else. It carries the version.
pub const DOMAIN: &[u8] = b"keygate-phone-approval-v2\0";
/// Version 1 signs nothing about sharing, so it is accepted only for a key that is not shared: older apps keep working there.
const DOMAIN_V1: &[u8] = b"keygate-phone-approval-v1\0";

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
    /// Whether the key is shared: a window covers every session.
    pub shared: bool,
}

impl Request<'_> {
    /// What the approval key signs. `choice`: `None` is Once. Every field has a fixed length or says its own.
    pub fn signed_bytes(&self, choice: Option<WindowTime>) -> Vec<u8> {
        self.bytes(DOMAIN, choice)
    }

    /// The signed bytes keygate accepts for this request and choice: version 2, and version 1 if the key is not shared.
    fn accepted(&self, choice: Option<WindowTime>) -> impl Iterator<Item = Vec<u8>> {
        let v1 = (!self.shared).then(|| self.bytes(DOMAIN_V1, choice));
        [Some(self.signed_bytes(choice)), v1].into_iter().flatten()
    }

    /// Whether `signed` are bytes an approval of this request with this choice may sign.
    pub fn accepts(&self, signed: &[u8], choice: Option<WindowTime>) -> bool {
        self.accepted(choice).any(|bytes| bytes == signed)
    }

    fn bytes(&self, domain: &[u8], choice: Option<WindowTime>) -> Vec<u8> {
        let mut out = domain.to_vec();
        out.extend(self.pairing);
        out.extend(self.nonce);
        out.extend(digest(self.data));
        put(&mut out, self.key.blob());
        out.push(self.server.is_some().into());
        if let Some(server) = self.server {
            put(&mut out, server.blob());
        }
        out.push(self.session.is_some().into());
        out.extend(self.session.iter().flatten());
        if domain == DOMAIN {
            out.push(self.shared.into());
        }
        let seconds = choice.map_or(0, |time| time.duration().as_secs() as u32);
        out.extend(seconds.to_be_bytes());
        out
    }
}

fn digest(data: &[u8]) -> [u8; 32] {
    Sha256::digest(data).into()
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
    let signed = request.accepted(choice).find(|signed| key.0.verify(signed, &signature).is_ok());
    let signed = signed.ok_or(ApprovalError::Signature)?;
    Ok(PhoneApproval { key: key.clone(), signed, choice })
}

#[cfg(kani)]
mod kani_proofs {
    use super::*;

    /// The part of `s` after `n` bytes, which must be `head`.
    fn skip<'a>(s: &'a [u8], head: &[u8]) -> &'a [u8] {
        let (got, rest) = s.split_at(head.len());
        assert!(got == head);
        rest
    }

    /// Every field is there, in order and whole. SHA-256 is left out: that it is the data's hash is for the tests.
    /// Stands in for SHA-256: bytes that are no other field's.
    fn marked_digest(_data: &[u8]) -> [u8; 32] {
        [0xd1; 32]
    }

    /// `with_server` and `with_session` are fixed by the caller, so that every length is known to the checker.
    fn every_field_is_signed(with_server: bool, with_session: bool) {
        let pairing: [u8; 16] = kani::any();
        let nonce: [u8; 32] = kani::any();
        let session: Option<[u8; 32]> = with_session.then(kani::any);
        let key = KeyId::new(vec![kani::any(), kani::any()]);
        let server = with_server.then(|| HostKey::new(vec![kani::any()]));
        let choice = kani::any::<bool>().then(|| WindowTime::ALL[kani::any_where(|i: &usize| *i < WindowTime::ALL.len())]);
        let shared: bool = kani::any();
        let request = Request { pairing, nonce, data: b"data", key: &key, server: server.as_ref(), session, shared };

        let signed = request.signed_bytes(choice);

        let mut s = skip(&signed, DOMAIN);
        s = skip(s, &pairing);
        s = skip(s, &nonce);
        s = skip(s, &[0xd1; 32]);
        s = skip(s, &[0, 0, 0, 2]);
        s = skip(s, key.blob());
        s = skip(s, &[server.is_some().into()]);
        if let Some(server) = &server {
            s = skip(s, &[0, 0, 0, 1]);
            s = skip(s, server.blob());
        }
        s = skip(s, &[session.is_some().into()]);
        if let Some(session) = session {
            s = skip(s, &session);
        }
        s = skip(s, &[u8::from(shared)]);
        let seconds = choice.map_or(0, |time| time.duration().as_secs());
        assert!(s.len() == 4 && u64::from(u32::from_be_bytes([s[0], s[1], s[2], s[3]])) == seconds);
    }

    #[kani::proof]
    #[kani::stub(digest, marked_digest)]
    #[kani::unwind(66)]
    fn signed_bytes_with_server_and_session() {
        every_field_is_signed(true, true);
    }

    #[kani::proof]
    #[kani::stub(digest, marked_digest)]
    #[kani::unwind(66)]
    fn signed_bytes_without_server_or_session() {
        every_field_is_signed(false, false);
    }

    /// The phone's choice is signed in 32 bits, where no offered time is cut off or taken for Once.
    #[kani::proof]
    fn every_window_time_fits() {
        let time = WindowTime::ALL[kani::any_where(|i: &usize| *i < WindowTime::ALL.len())];
        let seconds = time.duration().as_secs();
        assert!(seconds > 0 && u32::try_from(seconds).is_ok());
    }
}
