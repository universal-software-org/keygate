//! What the phone is shown, and what becomes of its answers. keygate's part is played here.

mod common;

use std::thread;
use std::time::Duration;

use common::phone::Phone;
use common::*;
use keygate_wire::ipc::{self, FromBridge, ToBridge};
use keygate_wire::phone::*;

fn paired(name: &str) -> (Bridge, Phone) {
    let mut bridge = Bridge::start(temp(name), config(0));
    let phone = bridge.pair();
    (bridge, phone)
}

fn ask(n: u8, left_ms: u32) -> ipc::Ask {
    ipc::Ask {
        id: [n; 16],
        nonce: [2; 32],
        bind: Some(vec![3; 40]),
        sign: vec![4; 90],
        proof: Some("kg1.a.b".into()),
        command: "ssh.exe tower".into(),
        window: 3600,
        shared: true,
        left_ms,
    }
}

/// Lets the bridge read what was sent before.
fn settle() {
    thread::sleep(Duration::from_millis(100));
}

fn state(phone: &Phone) -> (Vault, Vec<Request>, Vec<Key>, Option<Refused>) {
    match phone.list() {
        Some(ServerMessage::State { vault, requests, keys, refused, .. }) => (vault, requests, keys, refused),
        other => panic!("{other:?}"),
    }
}

#[test]
fn the_list_holds_what_keygate_said() {
    let (mut bridge, phone) = paired("list");
    assert_eq!(state(&phone), (Vault { unlocked_seconds: None, missing: 0 }, vec![], vec![], None));

    bridge.send(ToBridge::Ask(ask(1, 99_500)));
    bridge.send(ToBridge::Ask(ipc::Ask { bind: None, proof: None, window: 0, shared: false, ..ask(2, 50_000) }));
    bridge.send(ToBridge::Vault { open_secs: Some(7200), missing: 1 });
    let server = ipc::Server { name: "tower".into(), key: vec![5; 51] };
    bridge.send(ToBridge::Keys(vec![ipc::KeyInfo { public: [8; 32], name: "tower key".into(), servers: vec![server] }]));
    bridge.send(ToBridge::NotInVault { key: [8; 32], locked: false });
    settle();

    let (vault, requests, keys, refused) = state(&phone);
    assert!(matches!(vault.unlocked_seconds, Some(7198..=7200)) && vault.missing == 1, "{vault:?}");
    let first = Request {
        id: vec![1; 16],
        nonce: vec![2; 32],
        bind: Some(vec![3; 40]),
        sign: vec![4; 90],
        proof: Some("kg1.a.b".into()),
        command: "ssh.exe tower".into(),
        window: Some(3600),
        shared: true,
        seconds_left: requests[0].seconds_left,
    };
    assert_eq!(requests[0], first);
    assert!(matches!(first.seconds_left, 98..=100));
    let second = &requests[1];
    assert_eq!((second.id[0], second.window, second.bind.clone(), second.shared, requests.len()), (2, None, None, false, 2));
    assert_eq!(keys[0].servers, [Server { name: "tower".into(), key: vec![5; 51] }]);
    assert_eq!((keys[0].public.clone(), keys[0].name.as_str()), (vec![8; 32], "tower key"));
    assert!(matches!(refused, Some(Refused { locked: false, seconds_ago: 0..=2, .. })));
}

#[test]
fn a_request_whose_time_is_over_is_not_listed() {
    let (mut bridge, phone) = paired("expired");
    bridge.send(ToBridge::Ask(ask(1, 300)));
    settle();
    assert_eq!(phone.requests().len(), 1);
    thread::sleep(Duration::from_millis(400));
    assert!(phone.requests().is_empty());
}

/// Sends an approval of request `n` on a thread of its own, and checks what keygate would get.
fn approve(bridge: &Bridge, phone: &Phone, n: u8) -> thread::JoinHandle<Option<ServerMessage>> {
    let phone = phone.clone();
    let approval = ClientMessage::Approve { id: vec![n; 16], choice: 900, signature: vec![6; 70] };
    let sent = thread::spawn(move || phone.ask(approval));
    assert_eq!(bridge.receive(), FromBridge::Approve { id: [n; 16], choice: 900, signature: vec![6; 70] });
    sent
}

fn outcome(answer: Option<ServerMessage>) -> Outcome {
    match answer {
        Some(ServerMessage::Result { outcome }) => outcome,
        other => panic!("{other:?}"),
    }
}

#[test]
fn the_phone_learns_what_became_of_its_approval() {
    let (mut bridge, phone) = paired("outcomes");
    for n in 1..=4 {
        bridge.send(ToBridge::Ask(ask(n, 100_000)));
    }
    settle();
    let sent = approve(&bridge, &phone, 1);
    bridge.send(ToBridge::Closed { id: [1; 16], signed: true });
    assert_eq!(outcome(sent.join().unwrap()), Outcome::Signed);

    let sent = approve(&bridge, &phone, 2);
    bridge.send(ToBridge::Closed { id: [2; 16], signed: false });
    assert_eq!(outcome(sent.join().unwrap()), Outcome::Refused);

    let sent = approve(&bridge, &phone, 3);
    bridge.send(ToBridge::NotAccepted { id: [3; 16] });
    assert_eq!(outcome(sent.join().unwrap()), Outcome::NotAccepted);
    // It still waits, and an earlier "not accepted" does not answer the next try.
    let sent = approve(&bridge, &phone, 3);
    thread::sleep(Duration::from_millis(100));
    bridge.send(ToBridge::Closed { id: [3; 16], signed: true });
    assert_eq!(outcome(sent.join().unwrap()), Outcome::Signed);

    // keygate says nothing.
    let sent = approve(&bridge, &phone, 4);
    assert_eq!(outcome(sent.join().unwrap()), Outcome::NoAnswer);
}

#[test]
fn closed_and_unknown_requests_are_gone_without_asking_keygate() {
    let (mut bridge, phone) = paired("gone");
    bridge.send(ToBridge::Ask(ask(1, 100_000)));
    bridge.send(ToBridge::Closed { id: [1; 16], signed: true });
    settle();
    for id in [vec![1; 16], vec![9; 16], vec![1; 3]] {
        let approval = ClientMessage::Approve { id: id.clone(), choice: 0, signature: vec![6; 70] };
        assert_eq!(outcome(phone.ask(approval)), Outcome::Gone);
        assert_eq!(phone.deny(&id), Some(Outcome::Gone));
    }
    assert!(phone.requests().is_empty());
    assert!(bridge.nothing());
}

#[test]
fn a_denial_goes_to_keygate() {
    let (mut bridge, phone) = paired("deny");
    bridge.send(ToBridge::Ask(ask(1, 100_000)));
    settle();
    let denier = phone.clone();
    let sent = thread::spawn(move || denier.deny(&[1; 16]));
    assert_eq!(bridge.receive(), FromBridge::Deny { id: [1; 16] });
    bridge.send(ToBridge::Closed { id: [1; 16], signed: false });
    assert_eq!(sent.join().unwrap(), Some(Outcome::Refused));
}

#[test]
fn a_signature_too_long_to_be_one_is_not_accepted() {
    let (mut bridge, phone) = paired("long-signature");
    bridge.send(ToBridge::Ask(ask(1, 100_000)));
    settle();
    let approval = ClientMessage::Approve { id: vec![1; 16], choice: 0, signature: vec![6; 200] };
    assert_eq!(outcome(phone.ask(approval)), Outcome::NotAccepted);
    assert!(bridge.nothing());
}

#[test]
fn a_broken_message_from_keygate_ends_the_bridge() {
    let (mut bridge, phone) = paired("broken-pipe");
    bridge.stop();
    assert!(phone.connect().is_none(), "still listening");
}

/// What the phone is told about a request that waits for the unlock: the seconds it is still worth saying.
fn unlock(phone: &Phone) -> Option<u32> {
    match phone.list() {
        Some(ServerMessage::State { unlock_seconds, .. }) => unlock_seconds,
        other => panic!("{other:?}"),
    }
}

#[test]
fn a_phone_that_connects_later_hears_that_a_request_waits_for_the_unlock() {
    let (mut bridge, phone) = paired("unlock-told");
    assert_eq!(unlock(&phone), None);
    bridge.send(ToBridge::AskUnlock);
    // keygate says that the vault is closed after this, and again for other things.
    bridge.send(ToBridge::Vault { open_secs: None, missing: 0 });
    settle();
    assert!(matches!(unlock(&phone), Some(98..=100)));
    assert!(phone.requests().is_empty(), "nothing about the request");

    bridge.send(ToBridge::Vault { open_secs: Some(3600), missing: 0 });
    settle();
    assert_eq!(unlock(&phone), None, "unlocked");
}

#[test]
fn the_ask_to_unlock_ends_after_its_time() {
    let mut config = config(0);
    config.limits.unlock = Duration::from_millis(600);
    let mut bridge = Bridge::start(temp("unlock-time"), config);
    let phone = bridge.pair();
    bridge.send(ToBridge::AskUnlock);
    settle();
    assert_eq!(unlock(&phone), Some(1));
    thread::sleep(Duration::from_millis(700));
    assert_eq!(unlock(&phone), None);
}

#[test]
fn the_ask_to_unlock_is_for_the_phone_that_was_paired_then() {
    let (mut bridge, mut phone) = paired("unlock-phone");
    let connection: [u8; 97] = common::phone::connection_point(phone.connection).try_into().unwrap();
    bridge.send(ToBridge::AskUnlock);
    // keygate may say which phone there is again.
    bridge.send(ToBridge::Phone(Some(ipc::Phone { pairing: PAIRING, connection })));
    settle();
    assert!(unlock(&phone).is_some());
    bridge.send(ToBridge::Phone(Some(ipc::Phone { pairing: [9; 16], connection })));
    settle();
    phone.pairing = [9; 16];
    assert_eq!(unlock(&phone), None);
}

#[test]
fn a_request_that_is_denied_at_the_locked_pc_ends_the_ask_to_unlock() {
    let (mut bridge, phone) = paired("unlock-over");
    bridge.send(ToBridge::AskUnlock);
    settle();
    assert!(unlock(&phone).is_some());
    bridge.send(ToBridge::UnlockOver);
    settle();
    assert_eq!(unlock(&phone), None);
}

#[test]
fn a_refusal_with_the_vault_and_the_screen_locked_ends_the_ask_to_unlock() {
    let (mut bridge, phone) = paired("unlock-refused");
    bridge.send(ToBridge::AskUnlock);
    // The screen locked: keygate refused what waited.
    bridge.send(ToBridge::NotInVault { key: [8; 32], locked: true });
    settle();
    assert_eq!(unlock(&phone), None);
}

#[test]
fn a_request_sent_without_a_paired_phone_is_dropped() {
    let mut bridge = Bridge::start(temp("ask-unpaired"), config(0));
    bridge.send(ToBridge::Ask(ask(1, 100_000)));
    settle();
    let phone = bridge.pair();
    assert!(phone.requests().is_empty());
}
