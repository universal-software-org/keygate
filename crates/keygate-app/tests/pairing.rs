//! The QR code, the pairing code and the frames, against the vectors of `docs/BRIDGE.md` and `docs/VAULT.md`.

mod common;

use common::*;
use keygate_app::net::{self, Reply};
use keygate_app::{list, pairing};
use keygate_wire::phone::*;

const QR: &str =
    "keygate-pair-1|100.64.0.1:7390|-_v7-_v7-_v7-_v7-_v7-_v7-_v7-_v7-_v7-_v7-_s|AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQE";

fn point(fill: u8) -> Vec<u8> {
    let mut p = vec![fill; 65];
    p[0] = 4;
    p
}

fn conn_point(fill: u8) -> Vec<u8> {
    let mut p = vec![fill; 97];
    p[0] = 4;
    p
}

fn hex(s: &str) -> Vec<u8> {
    (0..s.len() / 2).map(|i| u8::from_str_radix(&s[2 * i..2 * i + 2], 16).unwrap()).collect()
}

#[test]
fn the_documented_qr_code_is_read() {
    let invite = pairing::parse(QR).unwrap();
    assert_eq!((invite.address.as_str(), invite.port), ("100.64.0.1", 7390));
    assert_eq!(invite.fingerprint, [0xfb; 32]);
    assert_eq!(invite.secret, [1; 32]);
}

#[test]
fn another_text_is_not_a_pairing_code() {
    for text in ["", "https://example.org", &QR.replace("pair-1", "pair-9"), &format!("{QR}|x"), &QR[..QR.len() - 1]] {
        assert!(pairing::parse(text).is_err(), "{text}");
    }
    assert!(pairing::parse(&"k".repeat(100_000)).is_err());
}

#[test]
fn multi_endpoint_v2_qr_is_parsed() {
    let v2 = QR.replace("pair-1|100.64.0.1:7390", "pair-2|10.20.0.1:7390,pc.example.net:8443,[fd00::1]:7390");
    let invite = pairing::parse(&v2).unwrap();
    assert_eq!((invite.address.as_str(), invite.port), ("10.20.0.1", 7390));
    assert_eq!(invite.endpoints.len(), 3);
    assert_eq!(invite.endpoints[1].host, "pc.example.net");
    assert_eq!(invite.endpoints[2].host, "fd00::1");
}

#[test]
fn the_pairing_code_is_the_documented_one() {
    let encode = |fill| <base64ct::Base64UrlUnpadded as base64ct::Encoding>::encode_string(&[fill; 32]);
    let qr = format!("keygate-pair-1|100.64.0.1:4000|{}|{}", encode(9), encode(1));
    let code = pairing::code(&qr, &point(2), &conn_point(3), "Pixel").unwrap();
    assert_eq!(code.len(), 14);
    assert_eq!(code.as_bytes()[4], b'-');
    assert_eq!(code.as_bytes()[9], b'-');
}

#[test]
fn the_pair_message_carries_the_secret_and_both_keys() {
    let frame = pairing::message(QR, &point(2), &conn_point(3), "Pixel").unwrap();
    let message: ClientMessage = decode(&frame[4..]).unwrap();
    let wanted = ClientMessage::Pair {
        secret: vec![1; 32],
        approval: point(2),
        connection: conn_point(3),
        name: "Pixel".into(),
        unlock: None,
    };
    assert_eq!(message, wanted);
}

#[test]
fn a_phone_name_over_256_bytes_and_a_point_of_another_length_are_refused() {
    assert!(pairing::message(QR, &point(2), &conn_point(3), &"é".repeat(129)).is_err());
    assert!(pairing::message(QR, &point(2)[1..], &conn_point(3), "Pixel").is_err());
    assert!(pairing::message(QR, &point(2), &point(3), "Pixel").is_err());
    assert!(pairing::code(QR, &point(2), &[], "Pixel").is_err());
}

#[test]
fn the_connection_key_signs_the_documented_bytes() {
    let auth = "6b6579676174652d70686f6e652d636f6e6e6563742d7631000101010101010101010101010101010101010101010101010101010101010101020202020202020202020202020202020303030303030303030303030303030303030303030303030303030303030303";
    let status = "6b6579676174652d70686f6e652d706169722d7374617475732d76310001010101010101010101010101010101010101010101010101010101010101010303030303030303030303030303030303030303030303030303030303030303";
    assert_eq!(net::connect_bytes(&[1; 32], &[2; 16], &[3; 32]).unwrap(), hex(auth));
    assert_eq!(net::pair_status_bytes(&[1; 32], &[3; 32]).unwrap(), hex(status));
    assert!(net::connect_bytes(&[1; 31], &[2; 16], &[3; 32]).is_err());
    assert!(net::pair_status_bytes(&[1; 32], &[3; 33]).is_err());
}

#[test]
fn replies_of_the_bridge_are_read() {
    let read = |m: ServerMessage| net::reply(&payload(&m));
    assert_eq!(read(ServerMessage::Hello { challenge: vec![9; 32] }), Ok(Reply::Hello { challenge: vec![9; 32] }));
    assert_eq!(read(ServerMessage::Ok {}), Ok(Reply::Ok));
    assert_eq!(read(ServerMessage::Result { outcome: Outcome::Gone }), Ok(Reply::Outcome(Outcome::Gone)));
    assert_eq!(read(ServerMessage::Error { error: ErrorCode::Denied }), Ok(Reply::Denied));
    let confirmed = ServerMessage::Pairing { state: PairState::Confirmed, pairing: Some(vec![3; 16]) };
    assert_eq!(read(confirmed), Ok(Reply::Pairing { state: PairState::Confirmed, pairing: Some(vec![3; 16]) }));
}

#[test]
fn a_confirmation_without_a_pairing_id_is_not_one() {
    let read = |state, pairing| net::reply(&payload(&ServerMessage::Pairing { state, pairing }));
    assert!(read(PairState::Confirmed, None).is_err());
    assert!(read(PairState::Confirmed, Some(vec![1; 5])).is_err());
    assert!(read(PairState::Waiting, Some(vec![1; 16])).is_err());
}

#[test]
fn another_version_and_no_json_are_unreadable() {
    assert!(net::reply(br#"{"v":2,"type":"ok"}"#).is_err());
    assert!(net::reply(b"ok").is_err());
    assert!(net::reply(br#"{"v":1,"type":"result","outcome":"approved"}"#).is_err());
}

#[test]
fn changes_to_keys_and_servers_are_told() {
    let old = keys();
    assert_eq!(list::changes(&old, &old), Vec::<String>::new());
    let mut new = keys();
    new[0].servers[0].name = "other".into();
    new.pop();
    let lines = list::changes(&old, &new).join("\n");
    assert!(lines.contains("New: key 0 → server other (SHA256:"), "{lines}");
    assert!(lines.contains("Gone: key 0 → server server0 (SHA256:"), "{lines}");
    assert!(lines.contains("Gone: Key key 1 (SHA256:"), "{lines}");
    assert!(!lines.contains("New: Key key 0"), "{lines}");
}

#[test]
fn a_changed_server_key_under_the_same_name_is_told_with_its_fingerprint() {
    let mut new = keys();
    new[0].servers[0].key = wire::blob(&host(9));
    let lines = list::changes(&keys(), &new);
    let wanted = format!("New: key 0 → server server0 ({})", list::fingerprint(&wire::blob(&host(9))));
    assert!(lines.contains(&wanted), "{lines:?}");
}

#[test]
fn a_stored_list_that_cannot_be_read_is_not_an_empty_one() {
    assert!(list::parse("not json").is_err());
    assert!(list::parse("").unwrap().is_empty());
}
