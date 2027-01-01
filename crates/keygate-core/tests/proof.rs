mod common;

use base64ct::{Base64UrlUnpadded as B64, Encoding};
use keygate_core::proof::*;
use p384::ecdsa::SigningKey;

const T: u64 = 1_800_000_000;

fn p384_key(seed: u8) -> SigningKey {
    SigningKey::from_slice(&[seed; 48]).unwrap()
}

fn tag(name: &str) -> String {
    encode(&p384_key(1), name, [3; 16], T).unwrap()
}

#[test]
fn round_trip_and_session() {
    let p = verify(&tag("T3: fix the thing"), T).unwrap();
    assert_eq!(p.session(), SessionId::from_verifying_key(p384_key(1).verifying_key()));
    assert_eq!(p.nonce(), [3; 16]);
    assert_eq!(p.name(), "T3: fix the thing");
    assert_eq!(p.last_valid(), T + LIFETIME_S + SKEW_S);
}

#[test]
fn fits_in_an_ssh_option() {
    let t = tag(&"é \"'\\#=".repeat(8));
    assert!(t.len() <= MAX_TAG_LEN, "len {} > {}", t.len(), MAX_TAG_LEN);
    assert!(t.bytes().all(|b| b.is_ascii_alphanumeric() || b"-_.".contains(&b)), "{t}");
}

#[test]
fn valid_for_30_seconds_with_a_little_skew() {
    assert_eq!((LIFETIME_S, SKEW_S), (30, 5));
    let t = tag("x");
    for ok in [T - SKEW_S, T, T + LIFETIME_S + SKEW_S] {
        assert!(verify(&t, ok).is_ok(), "{ok}");
    }
    assert_eq!(verify(&t, T - SKEW_S - 1), Err(ProofError::Time));
    assert_eq!(verify(&t, T + LIFETIME_S + SKEW_S + 1), Err(ProofError::Time));
    assert_eq!(verify(&t, 0), Err(ProofError::Time));
    assert_eq!(verify(&encode(&p384_key(1), "x", [0; 16], u64::MAX).unwrap(), T), Err(ProofError::Time));
}

#[test]
fn any_change_is_rejected() {
    let t = tag("name");
    for i in 0..t.len() {
        for c in ['A', 'B', '.', '=', ' '] {
            let mut bad: Vec<char> = t.chars().collect();
            if bad[i] == c {
                continue;
            }
            bad[i] = c;
            assert!(verify(&bad.iter().collect::<String>(), T).is_err(), "{i} {c}");
        }
    }
    for bad in ["", "kg2.", "kg2..", "kg1.AA.AA", &t[..t.len() - 1], &format!("{t}A"), &format!("{t}.A"), &"A".repeat(10_000)] {
        assert!(verify(bad, T).is_err(), "{bad}");
    }
}

#[test]
fn signed_with_another_key_or_domain() {
    use p384::ecdsa::signature::Signer;
    let t = tag("n");
    let payload = B64::decode_vec(t.split('.').nth(1).unwrap()).unwrap();
    let forge = |sig: [u8; 96]| format!("kg2.{}.{}", B64::encode_string(&payload), B64::encode_string(&sig));
    let mut message = DOMAIN.to_vec();
    message.extend(&payload);
    let sig1: p384::ecdsa::Signature = p384_key(1).sign(&message);
    let sig2: p384::ecdsa::Signature = p384_key(2).sign(&message);
    let sig_nodomain: p384::ecdsa::Signature = p384_key(1).sign(&payload);
    assert!(verify(&forge(sig1.to_bytes().into()), T).is_ok());
    assert_eq!(verify(&forge(sig2.to_bytes().into()), T), Err(ProofError::Signature));
    assert_eq!(verify(&forge(sig_nodomain.to_bytes().into()), T), Err(ProofError::Signature));
}

#[test]
fn name_is_limited_and_cleaned_for_display() {
    assert!(encode(&p384_key(1), &"a".repeat(MAX_NAME_BYTES), [0; 16], T).is_ok());
    assert_eq!(encode(&p384_key(1), &"a".repeat(MAX_NAME_BYTES + 1), [0; 16], T), Err(ProofError::Format));
    let nasty =
        "a\u{0}b\n\u{1b}\u{7f}\u{85}c\u{202e}\u{202d}\u{2066}\u{2069}\u{200f}\u{61c}d\u{200b}\u{feff}\u{2028}\u{ad}\u{e0041}e";
    assert_eq!(display_name(nasty), "abcde");
    assert_eq!(verify(&tag(nasty), T).unwrap().name(), "abcde");
}
