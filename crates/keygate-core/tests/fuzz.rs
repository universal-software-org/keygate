//! Random and damaged input: nothing panics, and nothing damaged gains permission. `KEYGATE_FUZZ_CASES` sets the count.
mod common;
#[path = "common/fixtures.rs"]
mod fixtures;

use common::*;
use keygate_core::agent::*;
use keygate_core::approval::{self, PhoneKey, Request};
use keygate_core::proof;
use p256::ecdsa::signature::Signer;
use proptest::prelude::*;

const SID: &[u8] = &[7; 32];

fn config() -> ProptestConfig {
    let cases = std::env::var("KEYGATE_FUZZ_CASES").ok().and_then(|v| v.parse().ok()).unwrap_or(3000);
    ProptestConfig { cases, failure_persistence: None, ..ProptestConfig::default() }
}

fn hex(s: &str) -> Vec<u8> {
    (0..s.len() / 2).map(|i| u8::from_str_radix(&s[2 * i..2 * i + 2], 16).unwrap()).collect()
}

fn messages() -> Vec<Vec<u8>> {
    let (key, host) = (blob(&signing_key(1)), signing_key(2));
    vec![
        vec![11],
        bind(&host, SID, false),
        bind(&host, SID, true),
        bind_msg(&hex(fixtures::RSA_HOST), fixtures::SID, &hex(fixtures::RSA_SHA256_SIG), false),
        bind_msg(&hex(fixtures::ECDSA_HOST), fixtures::SID, &hex(fixtures::ECDSA_SIG), false),
        sign_msg(&key, &userauth(SID, &key, PUBLICKEY, None)),
        sign_msg(&key, &userauth(SID, &key, HOSTBOUND, Some(&blob(&host)))),
    ]
}

#[derive(Clone, Debug)]
enum Damage {
    Byte(prop::sample::Index, u8),
    Cut(prop::sample::Index),
    Insert(prop::sample::Index, Vec<u8>),
    /// Overwrite four bytes, to hit the length fields.
    Length(prop::sample::Index, u32),
}

fn damage() -> impl Strategy<Value = Damage> {
    let at = any::<prop::sample::Index>;
    prop_oneof![
        (at(), any::<u8>()).prop_map(|(i, b)| Damage::Byte(i, b)),
        at().prop_map(Damage::Cut),
        (at(), prop::collection::vec(any::<u8>(), 1..20)).prop_map(|(i, v)| Damage::Insert(i, v)),
        (at(), prop_oneof![any::<u32>(), 0..600u32, Just(u32::MAX)]).prop_map(|(i, n)| Damage::Length(i, n)),
    ]
}

fn apply(msg: &mut Vec<u8>, d: &Damage) {
    if msg.is_empty() {
        return;
    }
    match d {
        Damage::Byte(i, b) => {
            let i = i.index(msg.len());
            msg[i] = *b;
        }
        Damage::Cut(i) => msg.truncate(i.index(msg.len())),
        Damage::Insert(i, v) => {
            let i = i.index(msg.len());
            msg.splice(i..i, v.iter().copied());
        }
        Damage::Length(i, n) => {
            let i = i.index(msg.len());
            let end = msg.len().min(i + 4);
            msg.splice(i..end, n.to_be_bytes());
        }
    }
}

fn message() -> impl Strategy<Value = Vec<u8>> {
    let damaged = (0..messages().len(), prop::collection::vec(damage(), 0..4)).prop_map(|(i, ds)| {
        let mut m = messages().swap_remove(i);
        ds.iter().for_each(|d| apply(&mut m, d));
        m
    });
    let random = (prop_oneof![Just(11u8), Just(13), Just(27), any::<u8>()], prop::collection::vec(any::<u8>(), 0..300)).prop_map(
        |(t, mut v)| {
            v.insert(0, t);
            v
        },
    );
    prop_oneof![4 => damaged, 1 => random]
}

proptest! {
    #![proptest_config(config())]

    /// A connection fed anything never panics, and a server it names is one that really signed the session id.
    #[test]
    fn any_messages_on_a_connection(msgs in prop::collection::vec(message(), 1..6)) {
        let hosts = [blob(&signing_key(2)), hex(fixtures::RSA_HOST), hex(fixtures::ECDSA_HOST)];
        let mut c = Connection::new();
        let mut forwarded = false;
        for m in &msgs {
            // a well-formed forwarding bind taints the connection for good
            forwarded |= *m == messages()[2];
            if let Incoming::Sign(r) = c.handle(m) {
                prop_assert!(!(forwarded && r.is_login()));
                prop_assert!(r.server().is_none() || r.is_login());
                if let Some(h) = r.server() {
                    prop_assert!(hosts.iter().any(|k| k == h.blob()));
                }
            }
        }
    }

    #[test]
    fn frame_lengths(prefix in any::<[u8; 4]>()) {
        prop_assert!(frame_len(prefix).is_none_or(|n| (1..=MAX_MESSAGE).contains(&n)));
    }

    #[test]
    fn any_tag_text(tag in prop_oneof!["\\PC{0,400}", "kg1\\.[A-Za-z0-9_-]{0,240}\\.[A-Za-z0-9_-]{0,90}"], wall in any::<u64>()) {
        prop_assert!(proof::verify(&tag, wall).is_err());
    }

    #[test]
    fn any_bytes_as_a_phone_key(point in prop_oneof![
        prop::collection::vec(any::<u8>(), 0..100),
        prop::collection::vec(any::<u8>(), 64).prop_map(|v| [&[4][..], &v].concat()),
    ]) {
        prop_assert!(PhoneKey::from_sec1(&point).is_err());
    }

    /// A damaged or random signature never verifies. (A changed `s` of a good one could be its other half, which is as
    /// good: it is left out.)
    #[test]
    fn any_bytes_as_a_signature(
        damage in prop::collection::vec(damage(), 1..4),
        random in prop::collection::vec(any::<u8>(), 0..100),
        damaged in any::<bool>(),
    ) {
        let phone = p256::ecdsa::SigningKey::from_slice(&[5; 32]).unwrap();
        let key = PhoneKey::from_sec1(phone.verifying_key().to_sec1_point(false).as_bytes()).unwrap();
        let ssh = KeyId::new(vec![1]);
        let request = Request { pairing: [1; 16], nonce: [2; 32], data: b"data", key: &ssh, server: None, session: None, shared: false };
        let good: p256::ecdsa::DerSignature = phone.sign(&request.signed_bytes(None));
        let good = good.as_bytes().to_vec();
        let mut signature = good.clone();
        damage.iter().for_each(|d| apply(&mut signature, d));
        let signature = if damaged { signature } else { random };
        let low = |der: &[u8]| p256::ecdsa::Signature::from_der(der).ok().map(|s| s.normalize_s());
        if low(&signature) != low(&good) {
            prop_assert!(approval::verify(&key, &request, None, &signature).is_err());
        }
    }

    #[test]
    fn any_display_name(name in any::<String>()) {
        let shown = proof::display_name(&name);
        let bad = shown.chars().any(|c| c.is_control() || ('\u{202a}'..='\u{202e}').contains(&c));
        prop_assert!(!bad);
    }
}
