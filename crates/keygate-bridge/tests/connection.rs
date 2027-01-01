//! Who is told anything, and the limits on connections.

mod common;

use std::io::{Read, Write};
use std::net::TcpStream;
use std::time::{Duration, Instant};

use common::phone::{Phone, Session, connection_key, connection_sign};
use common::*;
use keygate_wire::ipc::{self, ToBridge};
use keygate_wire::phone::*;

fn paired(name: &str) -> (Bridge, Phone) {
    let mut bridge = Bridge::start(temp(name), config(0));
    let phone = bridge.pair();
    bridge.send(ask(1));
    (bridge, phone)
}

fn ask(n: u8) -> ToBridge {
    ToBridge::Ask(ipc::Ask {
        id: [n; 16],
        nonce: [2; 32],
        bind: None,
        sign: vec![4; 90],
        proof: None,
        command: "ssh.exe tower".into(),
        window: 0,
        shared: false,
        left_ms: 100_000,
    })
}

fn denied(answer: Option<ServerMessage>) -> bool {
    answer == Some(ServerMessage::Error { error: ErrorCode::Denied })
}

/// An auth with what `change` makes of the right bytes, signed by `seed`.
fn auth(phone: &Phone, seed: u8, change: impl Fn([u8; 32], [u8; 16], [u8; 32]) -> Vec<u8>) -> Option<ServerMessage> {
    let mut session = phone.connect().unwrap();
    let signed = change(session.challenge, phone.pairing, phone.fingerprint);
    session.ask(&ClientMessage::Auth { signature: connection_sign(&connection_key(seed), &signed) })
}

fn right(challenge: [u8; 32], pairing: [u8; 16], fingerprint: [u8; 32]) -> Vec<u8> {
    connect_bytes(&challenge, &pairing, &fingerprint)
}

#[test]
fn only_the_paired_phones_signature_over_this_connections_challenge_counts() {
    let (_bridge, phone) = paired("auth");
    assert_eq!(auth(&phone, phone.connection, right), Some(ServerMessage::Ok {}));
    // Another key: also the phone's approval key.
    assert!(denied(auth(&phone, 9, right)));
    assert!(denied(auth(&phone, phone.approval, right)));
    // Another challenge, pairing, certificate or purpose.
    assert!(denied(auth(&phone, phone.connection, |_, p, f| right([0; 32], p, f))));
    assert!(denied(auth(&phone, phone.connection, |c, _, f| right(c, [4; 16], f))));
    assert!(denied(auth(&phone, phone.connection, |c, p, _| right(c, p, [4; 32]))));
    assert!(denied(auth(&phone, phone.connection, |c, _, f| pair_status_bytes(&c, &f))));

    // A signature that was good once, on another connection.
    let mut first = phone.connect().unwrap();
    let signature = connection_sign(&connection_key(phone.connection), &right(first.challenge, phone.pairing, phone.fingerprint));
    let message = ClientMessage::Auth { signature };
    assert_eq!(first.ask(&message), Some(ServerMessage::Ok {}));
    let mut second = phone.connect().unwrap();
    assert_ne!(first.challenge, second.challenge);
    assert!(denied(second.ask(&message)));
}

#[test]
fn nothing_is_told_before_authentication() {
    let (_bridge, phone) = paired("unauthenticated");
    for message in [
        ClientMessage::List {},
        ClientMessage::Deny { id: vec![1; 16] },
        ClientMessage::Approve { id: vec![1; 16], choice: 0, signature: vec![1; 70] },
        ClientMessage::PushToken { token: "t".into(), kind: None, env: None },
    ] {
        let mut session = phone.connect().unwrap();
        assert!(denied(session.ask(&message)), "{message:?}");
        assert_eq!(session.ask(&ClientMessage::List {}), None, "the connection stays open");
    }
}

#[test]
fn a_bridge_with_no_phone_and_no_pairing_tells_nothing() {
    let mut bridge = Bridge::start(temp("no-phone"), config(0));
    let qr = bridge.open_pairing();
    bridge.send(ToBridge::EndPairing);
    bridge.send(ask(1));
    let phone = Phone::new(&qr);
    std::thread::sleep(Duration::from_millis(100));
    assert!(denied(auth(&phone, phone.connection, right)));
    assert!(denied(phone.connect().unwrap().ask(&phone.pair_message(&SECRET, "Pixel"))));
    assert!(bridge.nothing());
}

#[test]
fn a_removed_phone_is_not_answered_any_more_also_on_a_connection_it_has() {
    let (mut bridge, phone) = paired("removed");
    let mut session = phone.authenticated().unwrap();
    assert!(matches!(session.ask(&ClientMessage::List {}), Some(ServerMessage::State { .. })));
    bridge.send(ToBridge::Phone(None));
    std::thread::sleep(Duration::from_millis(100));
    assert!(denied(session.ask(&ClientMessage::List {})) || session.ask(&ClientMessage::List {}).is_none());
    assert!(phone.authenticated().is_none());
}

fn silent(phone: &Phone) -> TcpStream {
    TcpStream::connect(phone.address).unwrap()
}

/// Whether the other side closed it.
fn closed(stream: &mut TcpStream, within: Duration) -> bool {
    stream.set_read_timeout(Some(within)).unwrap();
    match stream.read(&mut [0; 64]) {
        Ok(0) => true,
        Ok(_) => false,
        Err(e) => !matches!(e.kind(), std::io::ErrorKind::WouldBlock | std::io::ErrorKind::TimedOut),
    }
}

#[test]
fn silent_and_slow_connections_are_closed_at_the_deadline() {
    let mut limits = config(0);
    limits.limits.connection = Duration::from_millis(500);
    let mut bridge = Bridge::start(temp("slow"), limits);
    let phone = bridge.pair();
    let mut quiet = silent(&phone);
    assert!(closed(&mut quiet, Duration::from_secs(3)));
    // A byte now and then keeps each read alive, not the connection.
    let mut slow = silent(&phone);
    let start = Instant::now();
    while start.elapsed() < Duration::from_secs(3) && slow.write_all(&[0x16]).is_ok() {
        std::thread::sleep(Duration::from_millis(100));
    }
    assert!(start.elapsed() < Duration::from_secs(3), "still open");
    // Also after the hello, and after authentication.
    let mut session = phone.connect().unwrap();
    std::thread::sleep(Duration::from_millis(800));
    assert_eq!(session.ask(&ClientMessage::List {}), None);
    let mut session = phone.authenticated().unwrap();
    std::thread::sleep(Duration::from_millis(800));
    assert_eq!(session.ask(&ClientMessage::List {}), None);
}

#[test]
fn an_oversized_or_malformed_message_ends_the_connection() {
    let (_bridge, phone) = paired("oversized");
    let mut session = phone.connect().unwrap();
    session.send(&(MAX_CLIENT as u32 + 1).to_be_bytes()).unwrap();
    assert_eq!(session.receive(), None);
    let mut session = phone.connect().unwrap();
    session.send(&[0, 0, 0, 2, b'{', b'}']).unwrap();
    assert_eq!(session.receive(), Some(ServerMessage::Error { error: ErrorCode::Bad }));
    assert!(phone.authenticated().is_some());
}

#[test]
fn many_idle_connections_do_not_keep_the_phone_out() {
    let (_bridge, phone) = paired("crowd");
    let mut idle: Vec<TcpStream> = (0..40).map(|_| silent(&phone)).collect();
    assert!(phone.authenticated().is_some());
    // Only the newest are kept.
    assert!(idle.iter_mut().take(32).all(|s| closed(s, Duration::from_secs(2))));
}

#[test]
fn failures_are_slowed_down_and_the_phone_is_not() {
    let (_bridge, phone) = paired("failures");
    let fail = || {
        let start = Instant::now();
        assert!(denied(auth(&phone, 9, right)));
        start.elapsed()
    };
    let penalty = Duration::from_millis(300);
    assert!((0..5).map(|_| fail()).all(|took| took < penalty));
    assert!(fail() >= penalty);
    let start = Instant::now();
    assert!(phone.authenticated().is_some());
    assert!(start.elapsed() < penalty);
}

#[test]
fn a_connection_asks_a_few_things_and_no_more() {
    let (_bridge, phone) = paired("requests-per-connection");
    let mut session = phone.authenticated().unwrap();
    let answered = (0..20).take_while(|_| session.ask(&ClientMessage::List {}).is_some()).count();
    assert_eq!(answered, 8);
}

#[test]
fn only_tls_1_3_is_spoken() {
    let (_bridge, phone) = paired("tls");
    assert!(Session::open_with(phone.address, phone.fingerprint, &rustls::version::TLS12).is_none());
    assert!(phone.connect().is_some());
}

#[test]
fn tls_uses_post_quantum_kex_and_p384_cert() {
    let (_bridge, phone) = paired("tls-pq-p384");
    let session = phone.connect().expect("TLS 1.3 connection");
    assert_eq!(session.negotiated_kx_group(), Some(rustls::NamedGroup::X25519MLKEM768));
    assert_eq!(session.negotiated_cipher_suite(), Some(rustls::CipherSuite::TLS13_AES_256_GCM_SHA384));
    let cert = session.peer_cert_der().expect("peer certificate");
    // DER OID for secp384r1 (1.3.132.0.34)
    let p384_oid: &[u8] = &[0x06, 0x05, 0x2b, 0x81, 0x04, 0x00, 0x22];
    assert!(cert.windows(p384_oid.len()).any(|w| w == p384_oid), "certificate must use P-384");
}

#[test]
fn aes_128_only_client_is_rejected() {
    let (_bridge, phone) = paired("tls-no-aes128");
    let mut provider = rustls::crypto::aws_lc_rs::default_provider();
    provider.cipher_suites.retain(|s| s.suite() == rustls::CipherSuite::TLS13_AES_128_GCM_SHA256);
    assert!(
        Session::open_with_provider(phone.address, phone.fingerprint, &rustls::version::TLS13, std::sync::Arc::new(provider))
            .is_none()
    );
}

#[test]
fn a_fifth_connection_of_the_phone_closes_its_oldest() {
    let (_bridge, phone) = paired("five");
    let mut sessions: Vec<_> = (0..5).map(|_| phone.authenticated().unwrap()).collect();
    let answers: Vec<bool> = sessions.iter_mut().map(|s| s.ask(&ClientMessage::List {}).is_some()).collect();
    assert_eq!(answers, [false, true, true, true, true]);
}

#[test]
fn the_next_phone_does_not_see_what_waited_for_the_last() {
    let (mut bridge, mut phone) = paired("next");
    assert_eq!(phone.requests().len(), 1);
    bridge.send(ToBridge::Phone(None));
    phone.pairing = [8; 16];
    let connection = common::phone::connection_point(phone.connection).try_into().unwrap();
    bridge.send(ToBridge::Phone(Some(ipc::Phone { pairing: phone.pairing, connection })));
    let list = (0..100).find_map(|_| {
        std::thread::sleep(Duration::from_millis(10));
        phone.list()
    });
    assert!(matches!(list, Some(ServerMessage::State { requests, .. }) if requests.is_empty()));
}
