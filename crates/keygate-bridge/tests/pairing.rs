//! Pairing: the secret, the certificate, and what the phone is told.

mod common;

use std::thread;
use std::time::Duration;

use common::phone::Phone;
use common::*;
use keygate_wire::ipc::{self, FromBridge, Reach, ToBridge};
use keygate_wire::phone::*;

fn settle() {
    thread::sleep(Duration::from_millis(100));
}

#[test]
fn the_secret_pairs_once_and_only_while_the_pairing_is_open() {
    let mut bridge = Bridge::start(temp("secret"), config(0));
    let qr = bridge.open_pairing();
    let phone = Phone::new(&qr);
    let mut wrong = SECRET;
    wrong[31] ^= 1;
    assert_eq!(phone.pair(&wrong, "Pixel"), None);
    assert_eq!(phone.pair(&SECRET[..31], "Pixel"), None);
    // Nor do broken keys or a name without end use it up.
    let message = ClientMessage::Pair { secret: SECRET.into(), approval: vec![4; 64], connection: vec![4; 65], name: "a".into() };
    assert!(matches!(phone.connect().unwrap().ask(&message), Some(ServerMessage::Error { .. })));
    assert_eq!(phone.pair(&SECRET, &"x".repeat(300)), None);
    assert!(bridge.nothing());

    assert_eq!(phone.pair(&SECRET, "Pixel"), Some(PairState::Waiting));
    let FromBridge::Pair(attempt) = bridge.receive() else { panic!() };
    assert_eq!((attempt.secret, attempt.fingerprint), (SECRET.to_vec(), qr.fingerprint.to_vec()));
    assert_eq!((attempt.address, attempt.name.as_str()), (keygate_wire::qr::format_endpoints(&qr.endpoints), "Pixel"));
    assert_eq!((attempt.approval, attempt.connection), (common::phone::point(5), common::phone::point(6)));
    // Once.
    assert_eq!(Phone { connection: 8, ..phone.clone() }.pair(&SECRET, "Other"), None);
    assert!(bridge.nothing());
}

#[test]
fn a_secret_after_its_time_or_after_the_end_pairs_nothing() {
    let mut bridge = Bridge::start(temp("late"), config(0));
    bridge.send(ToBridge::StartPairing { secret: SECRET, left_ms: 200 });
    let FromBridge::Listening { fingerprint, address, .. } = bridge.receive() else { panic!() };
    let phone = Phone::new(&keygate_wire::qr::Qr {
        endpoints: keygate_wire::qr::parse_endpoints(&address).unwrap(),
        fingerprint,
        secret: SECRET,
    });
    thread::sleep(Duration::from_millis(300));
    assert_eq!(phone.pair(&SECRET, "Pixel"), None);

    let qr = bridge.open_pairing();
    bridge.send(ToBridge::EndPairing);
    settle();
    assert_eq!(Phone::new(&qr).pair(&SECRET, "Pixel"), None);
    assert!(bridge.nothing());
}

#[test]
fn the_phone_learns_whether_the_user_confirmed() {
    let mut bridge = Bridge::start(temp("status"), config(0));
    let qr = bridge.open_pairing();
    let mut phone = Phone::new(&qr);
    assert_eq!(phone.pair_status(), None, "nothing was sent yet");
    phone.pair(&SECRET, "Pixel").unwrap();
    bridge.receive();
    assert_eq!(phone.pair_status(), Some(PairState::Waiting));
    // Only the phone that sent the keys is told.
    assert_eq!(Phone { connection: 8, ..phone.clone() }.pair_status(), None);
    bridge.send(ToBridge::EndPairing);
    settle();
    assert_eq!(phone.pair_status(), Some(PairState::Refused));

    let qr = bridge.open_pairing();
    let mut phone = Phone::new(&qr);
    phone.pair(&SECRET, "Pixel").unwrap();
    bridge.receive();
    // Another phone's keys in keygate's answer do not confirm this one.
    bridge.send(ToBridge::Phone(Some(ipc::Phone { pairing: PAIRING, connection: [4; 65] })));
    settle();
    assert_eq!(phone.pair_status(), Some(PairState::Waiting));
    let connection = common::phone::point(6).try_into().unwrap();
    bridge.send(ToBridge::Phone(Some(ipc::Phone { pairing: PAIRING, connection })));
    bridge.send(ToBridge::EndPairing);
    settle();
    assert_eq!(phone.pair_status(), Some(PairState::Confirmed));
    assert_eq!(phone.pairing, PAIRING);
    assert!(phone.authenticated().is_some());
}

#[test]
fn each_pairing_has_a_certificate_of_its_own_which_a_restart_keeps() {
    let dir = temp("certificate");
    let port = free_port();
    let mut bridge = Bridge::start(dir.clone(), config(port));
    let first = bridge.open_pairing().fingerprint;
    bridge.send(ToBridge::EndPairing);
    let phone = bridge.pair();
    assert_ne!(phone.fingerprint, first);
    bridge.stop();
    drop(bridge);

    let mut bridge = Bridge::start(dir.clone(), config(port));
    let connection = common::phone::point(6).try_into().unwrap();
    bridge.send(ToBridge::Phone(Some(ipc::Phone { pairing: PAIRING, connection })));
    settle();
    assert!(phone.authenticated().is_some(), "the phone pins the certificate");
    // Removing the phone removes it.
    bridge.send(ToBridge::Phone(None));
    settle();
    assert!(!dir.join("bridge-cert").exists());
}

#[test]
fn the_qr_code_has_what_tailscale_says_and_follows_it() {
    let tailnet = Tailnet::default();
    *tailnet.address.lock().unwrap() = None;
    let mut config = config(0);
    config.network = Box::new(tailnet.clone());
    let mut bridge = Bridge::start(temp("tailnet"), config);
    bridge.send(ToBridge::StartPairing { secret: SECRET, left_ms: 120_000 });
    let listening = |bridge: &Bridge| match bridge.receive() {
        FromBridge::Listening { address, reach, .. } => (address, reach),
        other => panic!("{other:?}"),
    };
    assert_eq!(listening(&bridge), (String::new(), Reach::NoTailscale));
    *tailnet.forwarded.lock().unwrap() = false;
    *tailnet.address.lock().unwrap() = Some([100, 82, 1, 2].into());
    let (address, reach) = listening(&bridge);
    assert!(address.starts_with("100.82.1.2:") && reach == Reach::NotForwarded, "{address}");
    *tailnet.forwarded.lock().unwrap() = true;
    assert_eq!(listening(&bridge), (address, Reach::Forwarded));
    assert!(bridge.nothing(), "only changes are told");
}

#[test]
fn a_taken_port_is_reported() {
    let other = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let mut bridge = Bridge::start(temp("taken"), config(other.local_addr().unwrap().port()));
    bridge.send(ToBridge::StartPairing { secret: SECRET, left_ms: 120_000 });
    assert!(matches!(bridge.receive(), FromBridge::Listening { reach: Reach::PortTaken, .. }));
    drop(other);
    assert!(matches!(bridge.receive(), FromBridge::Listening { reach: Reach::Forwarded, .. }));
}

#[test]
fn configured_endpoints_work_without_tailscale() {
    let tailnet = Tailnet::default();
    *tailnet.address.lock().unwrap() = None;
    let mut cfg = config(0);
    cfg.network = Box::new(tailnet);
    let dir = temp("endpoints-file");
    std::fs::write(
        dir.join("endpoints.txt"),
        "# WireGuard + DNS + IPv6\n10.20.0.1:7390\nPC.Example.Net:8443\n[fd00::1]:7390\n",
    )
    .unwrap();
    let mut bridge = Bridge::start(dir, cfg);
    bridge.send(ToBridge::StartPairing { secret: SECRET, left_ms: 120_000 });
    match bridge.receive() {
        FromBridge::Listening { address, reach, .. } => {
            assert_eq!(address, "10.20.0.1:7390,pc.example.net:8443,[fd00::1]:7390");
            assert_eq!(reach, Reach::Forwarded);
        }
        other => panic!("{other:?}"),
    }
}
