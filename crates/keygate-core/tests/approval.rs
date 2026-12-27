//! The phone approval format of `docs/APPROVAL.md`. The vectors were made with Python and `openssl` from a throwaway key,
//! so the bytes and the signatures are checked against an independent implementation. The private key was not kept.
use keygate_core::agent::{HostKey, KeyId};
use keygate_core::approval::*;
use keygate_core::machine::WindowTime;

fn hex(s: &str) -> Vec<u8> {
    (0..s.len() / 2).map(|i| u8::from_str_radix(&s[2 * i..2 * i + 2], 16).unwrap()).collect()
}

const PUB: &str = "04cf791407c79a50613a21be31c5e3c4c5f70bfd813329ee0c550b38f690b7b5ecc19dc4f34f76a1be3fed0e1929948fc455003e856f6bd1d261459cc83ec87a36";
/// Every field there is, a window of 1 hour.
const FULL: &str = "6b6579676174652d70686f6e652d617070726f76616c2d7631000101010101010101010101010101010102020202020202020202020202020202020202020202020202020202020202028b7af3b0486686cb88c7e17a92394c48f604129fcb05d663ec1e1e8317286b26000000086b657920626c6f620100000009686f737420626c6f6201030303030303030303030303030303030303030303030303030303030303030300000e10";
/// An unknown server, no session, Once.
const BARE: &str = "6b6579676174652d70686f6e652d617070726f76616c2d7631000101010101010101010101010101010102020202020202020202020202020202020202020202020202020202020202028b7af3b0486686cb88c7e17a92394c48f604129fcb05d663ec1e1e8317286b26000000086b657920626c6f62000000000000";
const SIG_FULL: &str = "3045022100a43819b2e25254dcbe596ded3d03e416e48e424c2a6a6bed1a3322838eabd2af022038d5f0d0418af7f109171c2d78e32d0526925bd03073d9755346c9767559ce4f";
/// With s in the upper half, as Android's keystore may give it.
const SIG_BARE_HIGH: &str = "3045022069f91c4fd60cdc0299e7a2205e119fc7aa064c0b110918186813566f6c4ee40a022100eedeace917e4c8bbb9141e582dba70ccc35155193fc38aed81b97015a75747c3";

struct Parts {
    key: KeyId,
    host: HostKey,
}

impl Parts {
    fn new() -> Parts {
        Parts { key: KeyId::new(b"key blob".to_vec()), host: HostKey::new(b"host blob".to_vec()) }
    }
    fn full(&self) -> Request<'_> {
        Request {
            pairing: [1; 16],
            nonce: [2; 32],
            data: b"login data",
            key: &self.key,
            server: Some(&self.host),
            session: Some([3; 32]),
        }
    }
    fn bare(&self) -> Request<'_> {
        Request { server: None, session: None, ..self.full() }
    }
}

fn phone_key() -> PhoneKey {
    PhoneKey::from_sec1(&hex(PUB)).unwrap()
}

const HOUR: Option<WindowTime> = Some(WindowTime::Hour);

#[test]
fn the_signed_bytes_are_as_documented() {
    let p = Parts::new();
    assert_eq!(p.full().signed_bytes(HOUR), hex(FULL));
    assert_eq!(p.bare().signed_bytes(None), hex(BARE));
}

#[test]
fn good_signatures_verify() {
    let p = Parts::new();
    let full = verify(&phone_key(), &p.full(), HOUR, &hex(SIG_FULL)).unwrap();
    assert_eq!(full.choice(), HOUR);
    let bare = verify(&phone_key(), &p.bare(), None, &hex(SIG_BARE_HIGH)).unwrap();
    assert_eq!(bare.choice(), None);
}

#[test]
fn a_change_to_any_field_breaks_the_signature() {
    let p = Parts::new();
    let other_key = KeyId::new(b"key blo".to_vec());
    let other_host = HostKey::new(b"host bloc".to_vec());
    let changed = [
        Request { pairing: [9; 16], ..p.full() },
        Request { nonce: [9; 32], ..p.full() },
        Request { data: b"login datb", ..p.full() },
        Request { key: &other_key, ..p.full() },
        Request { server: Some(&other_host), ..p.full() },
        Request { server: None, ..p.full() },
        Request { session: Some([9; 32]), ..p.full() },
        Request { session: None, ..p.full() },
    ];
    for r in changed {
        assert_eq!(verify(&phone_key(), &r, HOUR, &hex(SIG_FULL)), Err(ApprovalError::Signature), "{r:?}");
    }
    let others = WindowTime::ALL.map(Some).into_iter().chain([None]).filter(|c| *c != HOUR);
    for choice in others {
        assert_eq!(verify(&phone_key(), &p.full(), choice, &hex(SIG_FULL)), Err(ApprovalError::Signature), "{choice:?}");
    }
}

#[test]
fn no_two_requests_give_the_same_bytes() {
    // Bytes moved from one field into the next must not give the same message.
    let (p, empty) = (Parts::new(), HostKey::new(vec![]));
    let long = KeyId::new(b"key blob\x01".to_vec());
    let short = Request { key: &long, server: None, ..p.full() };
    assert_ne!(short.signed_bytes(None), Request { server: None, ..p.full() }.signed_bytes(None));
    assert_ne!(
        Request { server: Some(&empty), ..p.full() }.signed_bytes(None),
        Request { server: None, ..p.full() }.signed_bytes(None)
    );
    assert_ne!(
        Request { session: Some([0; 32]), ..p.full() }.signed_bytes(None),
        Request { session: None, ..p.full() }.signed_bytes(None)
    );
}

#[test]
fn malformed_keys_and_signatures_are_refused() {
    let p = Parts::new();
    let good = hex(SIG_FULL);
    let trailing = [&good[..], &[0]].concat();
    for bad in [&[][..], &good[..good.len() - 1], &trailing, &[0x30, 0], &[0; 64]] {
        assert_eq!(verify(&phone_key(), &p.full(), HOUR, bad), Err(ApprovalError::Format), "{bad:?}");
    }
    let point = hex(PUB);
    let mut off_curve = point.clone();
    off_curve[64] ^= 1;
    for bad in [&[][..], &[0], &point[..64], &off_curve] {
        assert_eq!(PhoneKey::from_sec1(bad), Err(ApprovalError::Format));
    }
}
