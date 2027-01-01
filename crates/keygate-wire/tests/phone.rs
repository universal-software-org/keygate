//! The phone's side of `docs/BRIDGE.md`: messages, signed bytes and the QR code's text.

use keygate_wire::phone::*;
use keygate_wire::qr::Qr;
use p256::ecdsa::signature::{Signer, Verifier};
use p256::ecdsa::{DerSignature, SigningKey, VerifyingKey};
use proptest::prelude::*;

fn hex(s: &str) -> Vec<u8> {
    (0..s.len() / 2).map(|i| u8::from_str_radix(&s[2 * i..2 * i + 2], 16).unwrap()).collect()
}

fn client() -> Vec<ClientMessage> {
    vec![
        ClientMessage::Auth { signature: vec![1; 70] },
        ClientMessage::Pair {
            secret: vec![2; 32],
            approval: vec![4; 65],
            connection: vec![4; 65],
            name: "Pixel".into(),
            unlock: Some(vec![7; 294]),
        },
        ClientMessage::PairStatus { signature: vec![3; 71] },
        ClientMessage::List {},
        ClientMessage::Approve { id: vec![5; 16], choice: 3600, signature: vec![6; 72] },
        ClientMessage::Deny { id: vec![5; 16] },
        ClientMessage::PushToken { token: "fcm:token".into(), kind: None, env: None },
        ClientMessage::PushToken { token: "a".repeat(64), kind: Some(PushKind::Apns), env: Some(PushEnv::Production) },
        ClientMessage::WarmUnlock {
            epoch: 5,
            ephemeral_pub: vec![4; 97],
            kem_ciphertext: vec![6; 1568],
            ciphertext: vec![9; 76],
        },
        ClientMessage::LockVault {},
    ]
}

fn server() -> Vec<ServerMessage> {
    let request = Request {
        id: vec![1; 16],
        nonce: vec![2; 32],
        bind: None,
        sign: vec![3; 20],
        proof: Some("kg1.a.b".into()),
        command: "ssh.exe tower".into(),
        window: Some(3600),
        shared: true,
        seconds_left: 99,
    };
    let key = Key { public: vec![4; 32], name: "tower".into(), servers: vec![Server { name: "tower".into(), key: vec![5; 51] }] };
    let refused = Some(Refused { key: vec![4; 32], locked: true, seconds_ago: 3 });
    let vault = Vault { unlocked_seconds: Some(100), missing: 1 };
    vec![
        ServerMessage::Hello { challenge: vec![7; 32] },
        ServerMessage::Ok {},
        ServerMessage::Pairing { state: PairState::Waiting, pairing: None },
        ServerMessage::Pairing { state: PairState::Confirmed, pairing: Some(vec![8; 16]) },
        ServerMessage::State {
            vault: vault.clone(),
            requests: vec![request.clone()],
            keys: vec![key.clone()],
            refused: refused.clone(),
            unlock_seconds: Some(90),
            endpoints: None,
            warm: None,
        },
        ServerMessage::State {
            vault,
            requests: vec![request],
            keys: vec![key],
            refused,
            unlock_seconds: None,
            endpoints: Some(vec!["192.168.1.5:7390".into(), "pc.local:7390".into()]),
            warm: Some(WarmOffer {
                epoch: 3,
                ciphertext: vec![8; 256],
                host_p384_pub: vec![4; 97],
                host_mlkem_ek: vec![5; 1568],
                nonce: vec![9; 32],
                seconds_left: 7200,
            }),
        },
        ServerMessage::Result { outcome: Outcome::NotAccepted },
        ServerMessage::Error { error: ErrorCode::Denied },
    ]
}

#[test]
fn every_message_comes_back_as_it_was_sent() {
    for message in client() {
        let frame = encode(&message).unwrap();
        assert_eq!(decode::<ClientMessage>(&frame[4..]), Ok(message));
    }
    for message in server() {
        let frame = encode(&message).unwrap();
        assert_eq!(decode::<ServerMessage>(&frame[4..]), Ok(message));
    }
}

#[test]
fn the_messages_look_as_documented() {
    let text = |m: &ClientMessage| String::from_utf8(encode(m).unwrap()[4..].to_vec()).unwrap();
    assert_eq!(text(&ClientMessage::List {}), r#"{"type":"list","v":1}"#);
    assert_eq!(text(&ClientMessage::Deny { id: vec![0; 16] }), r#"{"id":"AAAAAAAAAAAAAAAAAAAAAA==","type":"deny","v":1}"#);
    let outcome = encode(&ServerMessage::Result { outcome: Outcome::NotAccepted }).unwrap();
    assert_eq!(&outcome[4..], br#"{"outcome":"not_accepted","type":"result","v":1}"#);
}

#[test]
fn a_request_from_an_older_bridge_is_for_a_key_that_is_not_shared() {
    let old = r#"{"type":"state","v":1,"vault":{"unlocked_seconds":null,"missing":0},"requests":[{"id":"AQ==","nonce":"Ag==","bind":null,"sign":"Aw==","proof":null,"command":"ssh","window":null,"seconds_left":5}],"keys":[],"refused":null,"unlock_seconds":null,"endpoints":null}"#;
    let Ok(ServerMessage::State { requests, .. }) = decode::<ServerMessage>(old.as_bytes()) else { panic!("not read") };
    assert!(!requests[0].shared);
}

#[test]
fn every_truncation_unknown_version_field_or_type_is_refused() {
    for message in client() {
        let frame = encode(&message).unwrap();
        for length in 0..frame.len() - 4 {
            assert!(decode::<ClientMessage>(&frame[4..4 + length]).is_err());
        }
    }
    for bad in [
        r#"{"type":"list"}"#,
        r#"{"type":"list","v":2}"#,
        r#"{"type":"list","v":"1"}"#,
        r#"{"type":"list","v":1,"more":0}"#,
        r#"{"type":"deny","v":1,"id":"AAAA","more":0}"#,
        r#"{"type":"deny","v":1}"#,
        r#"{"type":"deny","v":1,"id":"not base64"}"#,
        r#"{"type":"deny","v":1,"id":5}"#,
        r#"{"type":"nothing","v":1}"#,
        r#"[1]"#,
        r#"{"type":"list","v":1} x"#,
    ] {
        assert!(decode::<ClientMessage>(bad.as_bytes()).is_err(), "{bad}");
    }
    assert!(decode::<ClientMessage>(&[b'['; 10_000]).is_err());
}

#[test]
fn a_message_over_its_limit_is_not_written() {
    assert!(encode(&ClientMessage::PushToken { token: "x".repeat(MAX_CLIENT), kind: None, env: None }).is_err());
    assert!(encode(&ServerMessage::Hello { challenge: vec![0; MAX_SERVER] }).is_err());
}

/// Made with `openssl` from a throwaway key: see `docs/BRIDGE.md`.
const PUBLIC: &str = "046814c9463e8f6f09584703e2920aa142045e38d4831fcd016c7079a859f9d9e7630b377ff256a2f32cc24d3647bc75e923a544fa818fcf62d339170b34abc416";
const CONNECT: &str = "6b6579676174652d70686f6e652d636f6e6e6563742d7631000101010101010101010101010101010101010101010101010101010101010101020202020202020202020202020202020303030303030303030303030303030303030303030303030303030303030303";
const CONNECT_SIGNATURE: &str = "3046022100a1b631b531be3b82ca4dd6fa4bcfa2d0a9c5e4df39841d07835d4689ad3cc45c0221009cc3cc80abbf1c654bcff74a4f419c790d496cdf478927090309026aa887fe4e";
const STATUS: &str = "6b6579676174652d70686f6e652d706169722d7374617475732d76310001010101010101010101010101010101010101010101010101010101010101010303030303030303030303030303030303030303030303030303030303030303";
const STATUS_SIGNATURE: &str = "304502205f79078dff9c37d4d62125130bf766bfd3fcc25fe3ce9c6067b5d2f308bb7283022100e0beb123c8746d0aa2076da7ff9b04689b61909c08908a6ba71a69dbd369ce38";

#[test]
fn the_signed_bytes_are_as_documented() {
    let key = VerifyingKey::from_sec1_bytes(&hex(PUBLIC)).unwrap();
    let check = |bytes: Vec<u8>, expected: &str, signature: &str| {
        assert_eq!(bytes, hex(expected));
        key.verify(&bytes, &DerSignature::try_from(hex(signature).as_slice()).unwrap()).unwrap();
    };
    check(connect_bytes(&[1; 32], &[2; 16], &[3; 32]), CONNECT, CONNECT_SIGNATURE);
    check(pair_status_bytes(&[1; 32], &[3; 32]), STATUS, STATUS_SIGNATURE);
    // What a phone signs with a key of its own also verifies.
    let own = SigningKey::from_slice(&[9; 32]).unwrap();
    let signature: DerSignature = own.sign(&connect_bytes(&[1; 32], &[2; 16], &[3; 32]));
    assert!(own.verifying_key().verify(&hex(CONNECT), &signature).is_ok());
}

#[test]
fn the_qr_text_is_as_documented_and_nothing_else_is_read() {
    let qr = Qr {
        endpoints: vec![keygate_wire::qr::Endpoint::parse("100.64.0.1:7390").unwrap()],
        fingerprint: [0xfb; 32],
        secret: [1; 32],
    };
    let text =
        "keygate-pair-1|100.64.0.1:7390|-_v7-_v7-_v7-_v7-_v7-_v7-_v7-_v7-_v7-_v7-_s|AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQE";
    assert_eq!(qr.text(), text);
    assert_eq!(Qr::parse(text), Some(qr));
    for length in 0..text.len() {
        assert_eq!(Qr::parse(&text[..length]), None, "{length}");
    }
    for bad in [text.replace("pair-1", "pair-9"), format!("{text}|"), format!("{text}A"), text.replace("100.64.0.1", "host")] {
        assert_eq!(Qr::parse(&bad), None, "{bad}");
    }
}

proptest! {
    #![proptest_config(ProptestConfig {
        cases: std::env::var("KEYGATE_CASES").ok().and_then(|c| c.parse().ok()).unwrap_or(2000),
        failure_persistence: None,
        ..ProptestConfig::default()
    })]

    #[test]
    fn garbage_never_panics(bytes in proptest::collection::vec(any::<u8>(), 0..400), text in ".{0,200}") {
        let _ = decode::<ClientMessage>(&bytes);
        let _ = decode::<ServerMessage>(&bytes);
        let _ = decode::<ClientMessage>(text.as_bytes());
        let _ = Qr::parse(&text);
        let _ = Qr::parse(&format!("keygate-pair-1|{text}"));
    }
}
