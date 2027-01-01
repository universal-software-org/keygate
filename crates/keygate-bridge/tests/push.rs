//! Pushes, against a local stand-in for Google's hosts.

mod common;

use std::thread;
use std::time::Duration;

use common::phone::Phone;
use common::push::{Server, service_account};
use common::*;
use keygate_bridge::Endpoints;
use keygate_wire::ipc::{self, FromBridge, ToBridge};
use keygate_wire::phone::*;
use ring::signature::{RSA_PKCS1_2048_8192_SHA256, UnparsedPublicKey};

const TOKEN: &str = "device-token:APA91-secret";
const WAITING: &str = r#"{"message":{"android":{"priority":"HIGH","ttl":""#;
/// The same push, for something that has ended: it may wait until the phone is awake.
const ENDED: &str = r#"{"message":{"android":{"priority":"NORMAL","ttl":""#;

fn ask(n: u8, left_ms: u32) -> ToBridge {
    ToBridge::Ask(ipc::Ask {
        id: [n; 16],
        nonce: [2; 32],
        bind: Some(vec![3; 40]),
        sign: vec![4; 90],
        proof: Some("kg1.a.b".into()),
        command: "ssh.exe tower".into(),
        window: 3600,
        shared: true,
        left_ms,
    })
}

struct Rig {
    bridge: Bridge,
    phone: Phone,
    server: Server,
}

/// A paired bridge; `account`: with the credential file.
fn rig(name: &str, account: bool) -> Rig {
    let server = Server::start();
    let dir = temp(name);
    if account {
        service_account(&dir);
    }
    let mut config = config(0);
    config.endpoints = Endpoints::local(&server.url);
    let mut bridge = Bridge::start(dir, config);
    let phone = bridge.pair();
    Rig { bridge, phone, server }
}

fn register(rig: &Rig) {
    let answer = rig.phone.ask(ClientMessage::PushToken { token: TOKEN.into(), kind: None, env: None });
    assert_eq!(answer, Some(ServerMessage::Ok {}));
}

/// The `ttl` in seconds of a send whose body is otherwise exactly the one message there is.
fn ttl(body: &str) -> u64 {
    ttl_of(WAITING, body)
}

fn ttl_of(start: &str, body: &str) -> u64 {
    let rest = body.strip_prefix(start).unwrap_or_else(|| panic!("{body}"));
    let (ttl, rest) = rest.split_once('s').unwrap();
    assert_eq!(rest, format!(r#""}},"data":{{"keygate":"waiting"}},"token":"{TOKEN}"}}}}"#));
    ttl.parse().unwrap()
}

#[test]
fn a_request_sends_a_push_that_says_only_that_something_waits() {
    let mut rig = rig("push", true);
    register(&rig);
    rig.bridge.send(ask(1, 42_000));
    let sends = rig.server.wait_sends(1);
    assert_eq!(sends.len(), 1);
    assert_eq!(sends[0].path, "/v1/projects/keygate-test/messages:send");
    assert_eq!(sends[0].authorization, "Bearer access-0");
    assert!(matches!(ttl(&sends[0].body), 40..=42));

    // The token is cached.
    rig.bridge.send(ask(2, 90_000));
    let sends = rig.server.wait_sends(2);
    assert_eq!(sends[1].authorization, "Bearer access-0");
    assert_eq!(rig.server.got().iter().filter(|g| g.path == "/token").count(), 1);
}

#[test]
fn the_token_is_asked_for_with_a_jwt_that_the_accounts_key_signed() {
    let mut rig = rig("jwt", true);
    register(&rig);
    rig.bridge.send(ask(1, 42_000));
    rig.server.wait_sends(1);
    let request = &rig.server.got()[0];
    let assertion = request.body.split("assertion=").nth(1).unwrap().split('&').next().unwrap();
    assert!(request.body.contains("grant_type=urn%3Aietf%3Aparams%3Aoauth%3Agrant-type%3Ajwt-bearer"), "{}", request.body);
    let (signed, signature) = assertion.rsplit_once('.').unwrap();
    let (header, claims) = signed.split_once('.').unwrap();
    use base64ct::{Base64UrlUnpadded, Encoding};
    let text = |part: &str| String::from_utf8(Base64UrlUnpadded::decode_vec(part).unwrap()).unwrap();
    assert_eq!(text(header), r#"{"alg":"RS256","typ":"JWT"}"#);
    let claims: serde_json::Value = serde_json::from_str(&text(claims)).unwrap();
    assert_eq!(claims["iss"], "push@keygate-test.iam");
    assert_eq!(claims["scope"], "https://www.googleapis.com/auth/firebase.messaging");
    assert_eq!(claims["aud"], "https://oauth2.googleapis.com/token");
    assert_eq!(claims["exp"].as_u64().unwrap() - claims["iat"].as_u64().unwrap(), 3600);

    let account = std::fs::read_to_string(rig.bridge.dir.join("push-service-account.json")).unwrap();
    let account: serde_json::Value = serde_json::from_str(&account).unwrap();
    let public = common::push::public_key(account["private_key"].as_str().unwrap());
    let signature = Base64UrlUnpadded::decode_vec(signature).unwrap();
    UnparsedPublicKey::new(&RSA_PKCS1_2048_8192_SHA256, public).verify(signed.as_bytes(), &signature).unwrap();
}

#[test]
fn without_the_file_or_a_token_nothing_is_sent_and_keygate_is_told() {
    let mut without_token = rig("no-token", true);
    without_token.bridge.wait_push(false);
    without_token.bridge.send(ask(1, 42_000));
    assert_eq!(without_token.server.wait_sends(0).len(), 0);
    register(&without_token);
    without_token.bridge.wait_push(true);

    let mut disabled = rig("relay-off", false);
    std::fs::write(disabled.bridge.dir.join("push-relay.txt"), "off\n").unwrap();
    disabled.bridge.wait_push(false);
    register(&disabled);
    disabled.bridge.send(ask(1, 42_000));
    assert_eq!(disabled.server.wait_sends(0).len(), 0);
    assert!(disabled.phone.requests().len() == 1, "the rest works");
    // Adding a service account overrides push-relay.txt.
    service_account(&disabled.bridge.dir);
    disabled.bridge.wait_push(true);
}

#[test]
fn without_a_service_account_pushes_go_to_the_default_relay() {
    let mut rig = rig("default-relay", false);
    rig.bridge.wait_push(false);
    register(&rig);
    rig.bridge.wait_push(true);
    rig.server.then(204, "");
    rig.bridge.send(ask(1, 42_000));
    let sends = rig.server.wait_sends(1);
    assert_eq!(sends.len(), 1);
    assert_eq!(sends[0].path, "/v1/wake");
    assert_eq!(sends[0].authorization, "");
    let body: serde_json::Value = serde_json::from_str(&sends[0].body).unwrap();
    assert_eq!(body["kind"], "fcm");
    assert_eq!(body["token"], TOKEN);
    assert_eq!(body["quiet"], false);
    assert!(matches!(body["ttl"].as_u64(), Some(40..=42)));
}

#[test]
fn malformed_override_files_fail_closed_and_never_fall_back_to_relay() {
    let mut bad_account = rig("bad-account", false);
    std::fs::write(bad_account.bridge.dir.join("push-service-account.json"), "{not valid json").unwrap();
    register(&bad_account);
    bad_account.bridge.wait_push(false);
    bad_account.bridge.send(ask(1, 42_000));
    assert_eq!(bad_account.server.wait_sends(0).len(), 0);

    let mut bad_relay = rig("bad-relay", false);
    std::fs::write(bad_relay.bridge.dir.join("push-relay.txt"), "https://user:pass@relay.example/v1/wake\n").unwrap();
    register(&bad_relay);
    bad_relay.bridge.wait_push(false);
    bad_relay.bridge.send(ask(1, 42_000));
    assert_eq!(bad_relay.server.wait_sends(0).len(), 0);
}

#[test]
fn relay_unregistered_forgets_only_with_expected_body_and_wrong_app_marks_not_ready() {
    let mut rig = rig("relay-errors", false);
    register(&rig);
    rig.bridge.wait_push(true);

    // Bare 410 without expected JSON body must NOT forget the token.
    rig.server.then(410, "{}");
    rig.bridge.send(ask(1, 42_000));
    rig.server.wait_sends(1);
    assert!(rig.bridge.dir.join("push-token").exists());

    // 410 with {"error":"unregistered"} forgets the token.
    rig.server.then(410, r#"{"error":"unregistered"}"#);
    rig.bridge.send(ask(2, 42_000));
    rig.bridge.wait_push(false);
    assert!(!rig.bridge.dir.join("push-token").exists());

    // 422 with {"error":"wrong_app"} keeps push not ready until token changes.
    register(&rig);
    rig.bridge.wait_push(true);
    rig.server.then(422, r#"{"error":"wrong_app"}"#);
    rig.bridge.send(ask(3, 42_000));
    rig.bridge.wait_push(false);

    // Re-registering a fresh token clears the rejected flag.
    let answer = rig.phone.ask(ClientMessage::PushToken { token: "fresh-token".into(), kind: None, env: None });
    assert_eq!(answer, Some(ServerMessage::Ok {}));
    rig.bridge.wait_push(true);
}

#[test]
fn apns_tokens_round_trip_to_the_relay_with_kind_and_env() {
    let mut rig = rig("apns-relay", false);
    let hex_tok = "ab".repeat(32);
    // Missing env or non-hex token is rejected.
    assert_eq!(
        rig.phone.ask(ClientMessage::PushToken { token: hex_tok.clone(), kind: Some(PushKind::Apns), env: None }),
        Some(ServerMessage::Error { error: ErrorCode::Bad })
    );
    assert_eq!(
        rig.phone.ask(ClientMessage::PushToken {
            token: "not-hex".into(),
            kind: Some(PushKind::Apns),
            env: Some(PushEnv::Production)
        }),
        Some(ServerMessage::Error { error: ErrorCode::Bad })
    );

    assert_eq!(
        rig.phone.ask(ClientMessage::PushToken {
            token: hex_tok.clone(),
            kind: Some(PushKind::Apns),
            env: Some(PushEnv::Sandbox)
        }),
        Some(ServerMessage::Ok {})
    );
    rig.bridge.wait_push(true);
    rig.server.then(204, "");
    rig.bridge.send(ask(1, 42_000));
    let sends = rig.server.wait_sends(1);
    assert_eq!(sends.len(), 1);
    assert_eq!(sends[0].path, "/v1/wake");
    let body: serde_json::Value = serde_json::from_str(&sends[0].body).unwrap();
    assert_eq!(body["kind"], "apns");
    assert_eq!(body["env"], "sandbox");
    assert_eq!(body["token"], hex_tok);
}

#[test]
fn a_send_is_tried_again_only_on_errors_that_pass() {
    let mut rig = rig("retry", true);
    register(&rig);
    rig.server.then(503, "{}");
    rig.server.then(500, "{}");
    rig.bridge.send(ask(1, 42_000));
    assert_eq!(rig.server.wait_sends(3).len(), 3);

    for (n, status) in [(10, 400), (11, 403), (12, 429)] {
        let before = rig.server.sends().len();
        rig.server.then(status, "{}");
        rig.bridge.send(ask(n, 42_000));
        assert_eq!(rig.server.wait_sends(before + 1).len(), before + 1, "{status}");
    }
    // Not for ever.
    let before = rig.server.sends().len();
    (0..6).for_each(|_| rig.server.then(503, "{}"));
    rig.bridge.send(ask(3, 42_000));
    assert_eq!(rig.server.wait_sends(before + 3).len(), before + 3);
}

#[test]
fn an_access_token_that_is_not_taken_is_replaced() {
    let mut rig = rig("unauthorized", true);
    register(&rig);
    rig.server.then(401, "{}");
    rig.bridge.send(ask(1, 42_000));
    let sends = rig.server.wait_sends(2);
    assert_eq!((sends[0].authorization.as_str(), sends[1].authorization.as_str()), ("Bearer access-0", "Bearer access-1"));
}

#[test]
fn no_push_outlives_its_request() {
    let mut rig = rig("expiring", true);
    register(&rig);
    rig.bridge.send(ask(1, 700));
    assert_eq!(rig.server.wait_sends(0).len(), 0, "under a second left");
}

#[test]
fn a_token_that_fcm_reports_as_gone_is_dropped() {
    let mut rig = rig("unregistered", true);
    rig.bridge.wait_push(false);
    register(&rig);
    rig.bridge.wait_push(true);
    rig.server.then(404, r#"{"error":{"code":404,"status":"NOT_FOUND","details":[{"errorCode":"UNREGISTERED"}]}}"#);
    rig.bridge.send(ask(1, 42_000));
    rig.bridge.wait_push(false);
    rig.bridge.send(ask(2, 42_000));
    assert_eq!(rig.server.wait_sends(1).len(), 1);
    assert!(!rig.bridge.dir.join("push-token").exists());

    // Another 404 keeps it.
    register(&rig);
    rig.server.then(404, "{}");
    rig.bridge.send(ask(3, 42_000));
    rig.server.wait_sends(2);
    rig.bridge.send(ask(4, 42_000));
    assert_eq!(rig.server.wait_sends(3).len(), 3);
}

#[test]
fn a_token_registered_while_the_old_one_is_reported_gone_stays() {
    let mut rig = rig("replaced", true);
    register(&rig);
    rig.server.slow(Duration::from_millis(300));
    rig.server.then(404, r#"{"error":{"details":[{"errorCode":"UNREGISTERED"}]}}"#);
    rig.bridge.send(ask(1, 42_000));
    while rig.server.sends().is_empty() {
        thread::sleep(Duration::from_millis(5));
    }
    let answer = rig.phone.ask(ClientMessage::PushToken { token: "newer".into(), kind: None, env: None });
    assert_eq!(answer, Some(ServerMessage::Ok {}));
    thread::sleep(Duration::from_millis(500));
    rig.bridge.send(ask(2, 42_000));
    let sends = rig.server.wait_sends(2);
    assert!(sends.len() == 2 && sends[1].body.contains("newer"));
}

#[test]
fn a_redirect_is_not_followed() {
    let mut rig = rig("redirect", true);
    register(&rig);
    for status in [302, 307, 308] {
        rig.server.then(status, "{}");
    }
    (1..=3).for_each(|n| rig.bridge.send(ask(n, 42_000)));
    rig.server.wait_sends(3);
    assert!(rig.server.got().iter().all(|g| g.path != "/elsewhere"));
}

#[test]
fn a_token_that_cannot_be_one_is_not_taken() {
    let rig = rig("bad-token", true);
    for token in [String::new(), "a b".into(), "a\r\nX: b".into(), "ü".into(), "a".repeat(4097)] {
        let answer = rig.phone.ask(ClientMessage::PushToken { token, kind: None, env: None });
        assert_eq!(answer, Some(ServerMessage::Error { error: ErrorCode::Bad }));
    }
    assert!(!rig.bridge.dir.join("push-token").exists());
}

#[test]
fn a_refusal_for_the_vault_sends_the_same_push_once_in_a_while() {
    let mut rig = rig("refused", true);
    register(&rig);
    rig.bridge.send(ToBridge::NotInVault { key: [8; 32], locked: true });
    rig.bridge.send(ToBridge::NotInVault { key: [8; 32], locked: true });
    rig.bridge.send(ToBridge::NotInVault { key: [9; 32], locked: false });
    let sends = rig.server.wait_sends(1);
    assert_eq!(sends.len(), 1);
    assert!(ttl(&sends[0].body) <= 100);
}

#[test]
fn the_token_is_kept_for_this_pairing_only() {
    let mut rig = rig("kept", true);
    register(&rig);
    let dir = rig.bridge.dir.clone();
    rig.bridge.stop();
    let restart = |pairing: [u8; 16], server: &Server| {
        let mut config = config(0);
        config.endpoints = Endpoints::local(&server.url);
        let mut bridge = Bridge::start(dir.clone(), config);
        let connection = common::phone::connection_point(6).try_into().unwrap();
        bridge.send(ToBridge::Phone(Some(ipc::Phone { pairing, connection })));
        bridge.send(ask(1, 42_000));
        bridge
    };
    let server = Server::start();
    let bridge = restart(PAIRING, &server);
    assert_eq!(server.wait_sends(1).len(), 1);
    drop(bridge);
    let server = Server::start();
    let _bridge = restart([9; 16], &server);
    thread::sleep(Duration::from_millis(300));
    assert_eq!(server.sends().len(), 0);
}

/// A paired bridge with a registered token.
fn ready(name: &str) -> Rig {
    let rig = rig(name, true);
    register(&rig);
    rig
}

fn closed(n: u8, signed: bool) -> ToBridge {
    ToBridge::Closed { id: [n; 16], signed }
}

fn vault(open: bool) -> ToBridge {
    ToBridge::Vault { open_secs: open.then_some(3600), missing: 0 }
}

#[test]
fn an_ask_to_unlock_sends_the_push_of_a_request_each_time() {
    let mut rig = ready("unlock-push");
    rig.bridge.send(ToBridge::AskUnlock);
    let sends = rig.server.wait_sends(1);
    assert!(matches!(ttl(&sends[0].body), 98..=100));
    // Another request: it is not held back as refusals are.
    rig.bridge.send(ToBridge::AskUnlock);
    assert_eq!(rig.server.wait_sends(2).len(), 2);
}

#[test]
fn a_request_that_is_answered_elsewhere_sends_a_quiet_push() {
    let mut rig = ready("closed-push");
    rig.bridge.send(ask(1, 42_000));
    rig.server.wait_sends(1);
    rig.bridge.send(closed(1, true));
    let sends = rig.server.wait_sends(2);
    assert_eq!(sends.len(), 2);
    assert!(ttl_of(ENDED, &sends[1].body) <= 42);
    // Not twice, and not for what was never asked.
    rig.bridge.send(closed(1, true));
    rig.bridge.send(closed(7, false));
    assert_eq!(rig.server.wait_sends(2).len(), 2);
}

#[test]
fn what_the_phone_answered_itself_sends_no_second_push() {
    let mut rig = ready("answered-push");
    rig.bridge.send(ask(1, 42_000));
    rig.server.wait_sends(1);
    let phone = rig.phone.clone();
    let sent = thread::spawn(move || phone.deny(&[1; 16]));
    assert_eq!(rig.bridge.receive(), FromBridge::Deny { id: [1; 16] });
    rig.bridge.send(closed(1, false));
    assert_eq!(sent.join().unwrap(), Some(Outcome::Refused));
    assert_eq!(rig.server.wait_sends(1).len(), 1);

    // An answer that keygate did not take is none: closed at the PC later, the phone is told.
    rig.bridge.send(ask(2, 42_000));
    rig.server.wait_sends(2);
    let phone = rig.phone.clone();
    let approval = ClientMessage::Approve { id: vec![2; 16], choice: 0, signature: vec![6; 70] };
    let sent = thread::spawn(move || phone.ask(approval));
    rig.bridge.receive();
    rig.bridge.send(ToBridge::NotAccepted { id: [2; 16] });
    sent.join().unwrap();
    rig.bridge.send(closed(2, true));
    assert_eq!(rig.server.wait_sends(3).len(), 3);
}

#[test]
fn an_unlock_that_leaves_nothing_for_the_phone_sends_a_quiet_push() {
    let mut rig = ready("unlocked-push");
    rig.bridge.send(ToBridge::AskUnlock);
    rig.server.wait_sends(1);
    rig.bridge.send(vault(true));
    let sends = rig.server.wait_sends(2);
    assert_eq!(sends.len(), 2);
    ttl_of(ENDED, &sends[1].body);

    // With the request asked first, as keygate does, its own push says it.
    rig.bridge.send(ToBridge::AskUnlock);
    rig.server.wait_sends(3);
    rig.bridge.send(ask(1, 42_000));
    rig.bridge.send(vault(true));
    let sends = rig.server.wait_sends(4);
    assert_eq!(sends.len(), 4);
    ttl(&sends[3].body);
    // And an unlock with nothing asked says nothing.
    rig.bridge.send(vault(true));
    assert_eq!(rig.server.wait_sends(4).len(), 4);
}
