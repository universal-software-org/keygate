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
    let message = ClientMessage::Pair {
        secret: SECRET.into(),
        approval: vec![4; 64],
        connection: vec![4; 65],
        name: "a".into(),
        unlock: None,
    };
    assert!(matches!(phone.connect().unwrap().ask(&message), Some(ServerMessage::Error { .. })));
    assert_eq!(phone.pair(&SECRET, &"x".repeat(300)), None);
    assert!(bridge.nothing());

    assert_eq!(phone.pair(&SECRET, "Pixel"), Some(PairState::Waiting));
    let FromBridge::Pair(attempt) = bridge.receive() else { panic!() };
    assert_eq!((attempt.secret, attempt.fingerprint), (SECRET.to_vec(), qr.fingerprint.to_vec()));
    assert_eq!((attempt.address, attempt.name.as_str()), (keygate_wire::qr::format_endpoints(&qr.endpoints), "Pixel"));
    assert_eq!((attempt.approval, attempt.connection), (common::phone::point(5), common::phone::connection_point(6)));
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
    bridge.send(ToBridge::Phone(Some(ipc::Phone { pairing: PAIRING, connection: [4; 97] })));
    settle();
    assert_eq!(phone.pair_status(), Some(PairState::Waiting));
    let connection = common::phone::connection_point(6).try_into().unwrap();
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
    let connection = common::phone::connection_point(6).try_into().unwrap();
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
    assert_eq!(listening(&bridge), (String::new(), Reach::NeedsSetup));
    *tailnet.forwarded.lock().unwrap() = true;
    *tailnet.address.lock().unwrap() = Some([100, 82, 1, 2].into());
    let (address, reach) = listening(&bridge);
    assert!(address.starts_with("100.82.1.2:") && reach == Reach::Ready, "{address} {reach:?}");
    assert!(bridge.nothing(), "only changes are told");
}

#[test]
fn a_taken_port_is_reported() {
    let other = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let mut bridge = Bridge::start(temp("taken"), config(other.local_addr().unwrap().port()));
    bridge.send(ToBridge::StartPairing { secret: SECRET, left_ms: 120_000 });
    assert!(matches!(bridge.receive(), FromBridge::Listening { reach: Reach::PortTaken, .. }));
    drop(other);
    assert!(matches!(bridge.receive(), FromBridge::Listening { reach: Reach::Ready, .. }));
}

#[test]
fn configured_endpoints_work_without_tailscale_and_invalid_file_reports_error() {
    let tailnet = Tailnet::default();
    *tailnet.address.lock().unwrap() = None;
    let mut cfg = config(0);
    cfg.network = Box::new(tailnet);
    let dir = temp("endpoints-file");
    std::fs::write(
        dir.join("endpoints.txt"),
        "\u{feff}# WireGuard + DNS + IPv6\n10.20.0.1:7390\nPC.Example.Net:8443\n[fd00::1]:7390\n",
    )
    .unwrap();
    let mut bridge = Bridge::start(dir.clone(), cfg);
    bridge.send(ToBridge::StartPairing { secret: SECRET, left_ms: 120_000 });
    match bridge.receive() {
        FromBridge::Listening { address, reach, transports, .. } => {
            assert_eq!(address, "10.20.0.1:7390,pc.example.net:8443,[fd00::1]:7390");
            assert_eq!(reach, Reach::Ready);
            assert_eq!(transports, vec![keygate_wire::ipc::Transport::Manual]);
        }
        other => panic!("{other:?}"),
    }
    // Atomically replace endpoints.txt so the bridge never reads a half-truncated empty file.
    let tmp = dir.join("endpoints.txt.tmp");
    std::fs::write(&tmp, "10.20.0.1:7390\nnot valid\n").unwrap();
    std::fs::rename(&tmp, dir.join("endpoints.txt")).unwrap();
    match bridge.receive() {
        FromBridge::Listening { reach, hints, .. } => {
            assert_eq!(reach, Reach::ManualInvalid);
            assert_eq!(hints, vec![keygate_wire::ipc::NetHint::ManualInvalid { line: 2 }]);
        }
        other => panic!("{other:?}"),
    }
}

/// End-to-end verification of all 3 persisted ConnectModes (`auto`, `vpn`, `custom`):
/// real bridge listener -> QR -> pinned TLS 1.3 Pair -> Confirm -> Auth -> List (`state.endpoints`).
#[test]
fn all_three_connect_modes_work_end_to_end() {
    use keygate_bridge::{AdapterInfo, AdapterKind, NetSnapshot, Network, NetworkCategory, ServeStatus};
    use std::net::Ipv4Addr;

    struct DualNet;
    impl Network for DualNet {
        fn address(&mut self) -> Option<Ipv4Addr> {
            Some(Ipv4Addr::new(100, 82, 101, 53))
        }
        fn forwards(&mut self, _: u16, _: u16) -> bool {
            true
        }
        fn snapshot(&mut self, _: u16, _: u16) -> NetSnapshot {
            NetSnapshot {
                adapters: vec![
                    AdapterInfo {
                        if_index: 12,
                        friendly_name: "Wi-Fi".into(),
                        description: "Intel Wi-Fi".into(),
                        kind: AdapterKind::Wifi,
                        is_up: true,
                        hardware: true,
                        connector_present: true,
                        is_bluetooth: false,
                        is_transition_tunnel: false,
                        has_gateway: true,
                        metric: 30,
                        mac: vec![0xe0, 0xc9, 0x32, 0x6d, 0x8c, 0x29],
                        category: NetworkCategory::Private,
                        ipv4s: vec![Ipv4Addr::new(192, 168, 51, 14)],
                    },
                    AdapterInfo {
                        if_index: 23,
                        friendly_name: "Tailscale".into(),
                        description: "Tailscale Tunnel".into(),
                        kind: AdapterKind::PropVirtual,
                        is_up: true,
                        hardware: false,
                        connector_present: false,
                        is_bluetooth: false,
                        is_transition_tunnel: false,
                        has_gateway: false,
                        metric: 5,
                        mac: vec![],
                        category: NetworkCategory::Private,
                        ipv4s: vec![Ipv4Addr::new(100, 82, 101, 53)],
                    },
                ],
                mdns_hostname: Some("NORMANDY".into()),
                tailscale_serve: ServeStatus::Ours,
                legacy_tailscale_ip: None,
            }
        }
    }

    for (mode, expect_transports, expect_count) in [
        ("auto\n", vec![ipc::Transport::Lan, ipc::Transport::Tailscale, ipc::Transport::Mdns], 3usize),
        ("vpn\n", vec![ipc::Transport::Tailscale], 1usize),
        ("custom\n", vec![ipc::Transport::Manual], 1usize),
    ] {
        let dir = temp(&format!("e2e-mode-{}", mode.trim()));
        std::fs::write(dir.join("bridge-mode.txt"), mode).unwrap();
        let probe = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let port = probe.local_addr().unwrap().port();
        drop(probe);
        if mode.trim() == "custom" {
            std::fs::write(dir.join("endpoints.txt"), format!("127.0.0.1:{port}\n")).unwrap();
        }
        let mut cfg = config(port);
        cfg.network = Box::new(DualNet);
        let mut bridge = Bridge::start(dir, cfg);
        bridge.send(ToBridge::StartPairing { secret: SECRET, left_ms: 120_000 });
        let FromBridge::Listening { fingerprint, address, reach, transports, .. } = bridge.receive() else {
            panic!("expected Listening for mode {mode}");
        };
        assert_eq!(reach, Reach::Ready, "mode={mode}");
        assert_eq!(transports, expect_transports, "mode={mode}");
        let eps = keygate_wire::qr::parse_endpoints(&address).unwrap();
        assert_eq!(eps.len(), expect_count, "mode={mode} address={address}");

        // Connect to the bridge's loopback listener (simulating Tailscale serve or local connect) and complete full pair + auth + list.
        let connect_qr = keygate_wire::qr::Qr {
            endpoints: vec![keygate_wire::qr::Endpoint { host: "127.0.0.1".into(), port }],
            fingerprint,
            secret: SECRET,
        };
        let mut phone = Phone::new(&connect_qr);
        assert_eq!(phone.pair(&SECRET, "Pixel"), Some(PairState::Waiting), "mode={mode}");
        let FromBridge::Pair(attempt) = bridge.receive() else { panic!() };
        assert_eq!(attempt.address, address, "attempt must cover the exact advertised QR address");
        bridge.send(ToBridge::Phone(Some(ipc::Phone { pairing: [7; 16], connection: attempt.connection.try_into().unwrap() })));
        settle();
        assert_eq!(phone.pair_status(), Some(PairState::Confirmed));
        phone.pairing = [7; 16];
        let Some(ServerMessage::State { endpoints, .. }) = phone.list() else {
            panic!("expected authenticated State for mode {mode}");
        };
        let got_eps = endpoints.expect("state must carry refreshed endpoints");
        assert_eq!(got_eps.len(), expect_count, "mode={mode} got_eps={got_eps:?}");
    }
}
