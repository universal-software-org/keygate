//! What the app shows of a request, what it offers and what it signs.

mod common;

use common::wire::*;
use common::*;
use keygate_app::check::{self, Shown, View};
use keygate_core::agent::{Connection, Incoming};
use keygate_core::approval::{self, PhoneKey};
use keygate_core::machine::WindowTime;
use keygate_wire::phone::{ClientMessage, Request, ServerMessage, Vault, decode};

fn shown(request: Request) -> Shown {
    let state = check::state(&common::state(vec![request]), &known(), &phone(), CLOCK).unwrap();
    state.requests.into_iter().next().unwrap()
}

fn view(request: Request) -> (i64, View) {
    shown(request).view.unwrap()
}

fn refused(request: Request) -> &'static str {
    shown(request).view.unwrap_err()
}

/// [`request`] as it is listed when `left` of its 100 seconds remain. A request of its own, as tests share the store.
fn aged(left: u32) -> Request {
    let proof = Some(tag(0, WALL - u64::from(100 - left)));
    Request { id: vec![100 + left as u8; 16], proof, seconds_left: left, ..request(0, 0) }
}

const WINDOWS: [u32; 5] = [900, 3600, 14400, 28800, 72000];

#[test]
fn a_good_login_is_shown_with_what_was_checked() {
    let (_, view) = view(request(0, 0));
    assert_eq!(view.server.as_deref(), Some("server0"));
    assert_eq!(view.key, "key 0");
    let session = view.session.unwrap();
    assert!(session.starts_with("claude T3 1c552e3d ["), "{session}");
    assert_eq!(view.command, "ssh.exe git@github.com git-upload-pack");
    assert_eq!(view.choices, [&[0][..], &WINDOWS].concat());
    assert_eq!(view.window, Some(3600));
    assert!(!view.shared);
}

/// What keygate would build from its own row, from the same messages.
fn pc_accepts(request: &Request, session: Option<[u8; 32]>, choice: u32, signature: &[u8]) -> bool {
    let mut connection = Connection::new();
    request.bind.iter().for_each(|b| drop(connection.handle(b)));
    let Incoming::Sign(login) = connection.handle(&request.sign) else { panic!() };
    let row = approval::Request {
        pairing: PAIRING,
        nonce: request.nonce[..].try_into().unwrap(),
        data: login.data(),
        key: login.key(),
        server: login.server(),
        session,
        shared: request.shared,
    };
    let key = PhoneKey::from_sec1(&phone().approval).unwrap();
    let choice = WindowTime::ALL.into_iter().find(|t| t.duration().as_secs() == u64::from(choice));
    approval::verify(&key, &row, choice, signature).is_ok()
}

#[test]
fn what_is_signed_for_every_choice_is_what_keygate_accepts() {
    let request = request(0, 0);
    let session = *keygate_core::proof::verify(request.proof.as_ref().unwrap(), WALL).unwrap().session().as_bytes();
    let (handle, view) = view(request.clone());
    for choice in view.choices {
        let signature = sign(&check::signed_bytes(handle, choice, NOW).unwrap());
        assert!(pc_accepts(&request, Some(session), choice, &signature), "{choice}");
        let frame = check::approve(handle, choice, &signature).unwrap();
        let message: ClientMessage = decode(&frame[4..]).unwrap();
        assert_eq!(message, ClientMessage::Approve { id: request.id.clone(), choice, signature });
    }
}

#[test]
fn a_shared_keys_request_says_so_and_is_signed_as_shared() {
    let request = Request { id: vec![9; 16], shared: true, ..request(0, 0) };
    let session = *keygate_core::proof::verify(request.proof.as_ref().unwrap(), WALL).unwrap().session().as_bytes();
    let (handle, view) = view(request.clone());
    assert!(view.shared);
    let signature = sign(&check::signed_bytes(handle, 3600, NOW).unwrap());
    assert!(pc_accepts(&request, Some(session), 3600, &signature));
    let unshared = Request { shared: false, ..request };
    assert!(!pc_accepts(&unshared, Some(session), 3600, &signature));
}

#[test]
fn a_signature_for_another_choice_or_of_another_key_is_not_sent() {
    let (handle, _) = view(request(0, 0));
    let once = sign(&check::signed_bytes(handle, 0, NOW).unwrap());
    assert!(check::approve(handle, 3600, &once).is_err());
    assert!(check::approve(handle, 0, &[0x30, 0]).is_err());
}

#[test]
fn a_choice_that_was_not_offered_is_not_signed() {
    let (handle, _) = view(Request { window: None, ..request(0, 0) });
    assert!(check::signed_bytes(handle, 0, NOW).is_ok());
    for choice in WINDOWS {
        assert!(check::signed_bytes(handle, choice, NOW).is_err(), "{choice}");
    }
    let (handle, _) = view(Request { id: vec![9; 16], ..request(0, 0) });
    assert!(check::signed_bytes(handle, 1234, NOW).is_err());
}

#[test]
fn nothing_is_signed_once_the_request_has_run_out() {
    let (handle, _) = view(aged(20));
    assert!(check::signed_bytes(handle, 0, NOW + 19_999).is_ok());
    assert!(check::signed_bytes(handle, 0, NOW + 20_000).is_err());
}

#[test]
fn a_request_that_the_pc_sends_again_gets_no_more_time() {
    let request = Request { nonce: vec![77; 32], ..request(0, 0) };
    let at = |now_ms| {
        let payload = common::state_with(vec![request.clone()], keys());
        let state = check::state(&payload, &known(), &phone(), check::Clock { now_ms, ..CLOCK }).unwrap();
        state.requests[0].view.as_ref().unwrap().0
    };
    let handle = at(CLOCK.now_ms);
    let end = CLOCK.now_ms + u64::from(request.seconds_left) * 1000;
    assert_eq!(at(end - 1000), handle);
    assert!(check::signed_bytes(handle, 0, end - 1).is_ok());
    assert!(check::signed_bytes(handle, 0, end).is_err());
}

#[test]
fn a_time_left_beyond_the_rows_100_seconds_is_not_believed() {
    // A request of its own: the store keeps the earlier deadline, so another test's would hide a later one.
    let endless = Request { id: vec![201; 16], seconds_left: u32::MAX, ..request(0, 0) };
    let (handle, _) = view(endless.clone());
    assert!(check::signed_bytes(handle, 0, NOW + 100_000).is_err());
    assert_eq!(shown(endless).seconds_left, 100);
}

#[test]
fn a_changed_session_id_is_refused() {
    let other = [8; 32];
    let key = blob(&user(0));
    let changed = Request { sign: sign_msg(&key, &userauth(&other, &key, PUBLICKEY, None)), ..request(0, 0) };
    assert!(refused(changed).contains("login"));
}

#[test]
fn a_forwarded_connection_is_refused() {
    let forwarded = Request { bind: Some(bind(&host(0), &[7; 32], true)), ..request(0, 0) };
    assert!(refused(forwarded).contains("forwarded"));
}

#[test]
fn a_server_proof_that_does_not_verify_is_refused() {
    let signature = strings(&[b"ssh-ed25519", &[0; 64]]);
    let forged = Request { bind: Some(bind_msg(&blob(&host(0)), &[7; 32], &signature, false)), ..request(0, 0) };
    assert!(refused(forged).contains("server"));
}

#[test]
fn what_is_not_an_ssh_login_is_refused() {
    let key = blob(&user(0));
    assert!(refused(Request { sign: sign_msg(&key, b"tag v1.0"), ..request(0, 0) }).contains("login"));
    assert!(refused(Request { sign: vec![11], ..request(0, 0) }).contains("login"));
}

#[test]
fn a_login_with_a_key_the_app_does_not_know_is_refused() {
    assert!(refused(request(2, 0)).contains("key"));
}

#[test]
fn a_server_that_is_not_on_the_apps_list_is_unknown_and_once_only() {
    let request = request(0, 5);
    let (handle, view) = view(request.clone());
    assert_eq!((view.server, view.choices, view.window), (None, vec![0], None));
    assert!(view.fingerprint.unwrap().starts_with("SHA256:"));
    let session = *keygate_core::proof::verify(request.proof.as_ref().unwrap(), WALL).unwrap().session().as_bytes();
    // The server still goes into the signed bytes, as keygate has it.
    let signature = sign(&check::signed_bytes(handle, 0, NOW).unwrap());
    assert!(pc_accepts(&request, Some(session), 0, &signature));
}

#[test]
fn a_server_of_another_key_is_unknown_for_this_one() {
    assert_eq!(view(request(0, 1)).1.server, None);
}

#[test]
fn a_newly_added_key_or_server_in_state_is_adopted_immediately() {
    let mut told = keys();
    told[0].servers[0].key = blob(&host(5));
    let payload = common::state_with(vec![request(0, 5)], told);
    let state = check::state(&payload, "", &phone(), CLOCK).unwrap();
    assert_eq!(state.requests[0].view.as_ref().unwrap().1.server.as_deref(), Some("server0"));
    assert!(state.changes.is_empty());
}

#[test]
fn an_unproven_server_is_unknown_and_once_only() {
    let (_, view) = view(Request { bind: None, ..request(0, 0) });
    assert_eq!((view.server, view.fingerprint, view.choices), (None, None, vec![0]));
}

#[test]
fn without_a_session_proof_only_once_is_offered() {
    let (handle, view) = view(Request { proof: None, window: None, ..request(0, 0) });
    assert_eq!((view.session, view.choices), (None, vec![0]));
    assert!(check::signed_bytes(handle, 3600, NOW).is_err());
}

#[test]
fn a_window_that_the_pc_offers_without_a_session_proof_is_not_offered() {
    let (_, view) = view(Request { proof: None, ..request(0, 0) });
    assert_eq!((view.choices, view.window), (vec![0], None));
}

#[test]
fn a_proof_is_judged_at_the_time_the_request_arrived() {
    // Made 90 seconds ago, for a request that has 10 of its 100 seconds left.
    let old = aged(10);
    assert!(view(old).1.session.is_some());
}

#[test]
fn an_expired_proof_is_no_session() {
    // Long expired, and just too old even for a phone whose clock is half a minute off.
    for issued in [WALL - 200, WALL - 80] {
        let expired = Request { proof: Some(tag(0, issued)), window: None, ..request(0, 0) };
        let (_, view) = view(expired);
        assert_eq!((view.session, view.choices), (None, vec![0]), "{issued}");
    }
}

#[test]
fn a_proof_keygate_took_but_the_app_cannot_is_refused() {
    // keygate offers a window only with a good proof, so here one of the two is wrong, and they would sign different bytes.
    let expired = Request { proof: Some(tag(0, WALL - 200)), ..request(0, 0) };
    assert!(refused(expired).contains("session"));
    let broken = Request { proof: Some("kg1.AAAA.BBBB".into()), ..request(0, 0) };
    assert!(refused(broken).contains("session"));
}

#[test]
fn reported_text_cannot_disguise_itself() {
    let command = format!("ssh.exe a\u{202e}b\nServer: github.com{}", "x".repeat(5000));
    let (_, view) = view(Request { command, ..request(0, 0) });
    assert!(view.command.starts_with("ssh.exe ab Server: github.com"), "{}", &view.command[..40]);
    assert!(view.command.chars().count() <= check::MAX_COMMAND + 1);
    assert!(view.command.ends_with('…'));
}

#[test]
fn the_same_request_keeps_its_handle_and_a_changed_one_gets_another() {
    let (first, _) = view(request(0, 0));
    // The same request a minute later: the proof is the same, the time left is not.
    let later = Request { seconds_left: 40, ..request(0, 0) };
    let clock = check::Clock { wall: WALL + 60, ..CLOCK };
    let state = check::state(&common::state(vec![later]), &known(), &phone(), clock).unwrap();
    assert_eq!(state.requests[0].view.as_ref().unwrap().0, first);
    // A change that is shown, and one that only what is signed has.
    for changed in [Request { command: "ssh.exe other".into(), ..request(0, 0) }, Request { nonce: vec![9; 32], ..request(0, 0) }]
    {
        assert_ne!(view(changed).0, first);
    }
}

#[test]
fn a_handle_that_was_never_given_signs_nothing() {
    assert!(check::signed_bytes(i64::MAX, 0, NOW).is_err());
    assert!(check::approve(-1, 0, &sign(b"x")).is_err());
}

#[test]
fn ids_of_a_wrong_length_are_refused() {
    assert!(shown(Request { nonce: vec![1; 31], ..request(0, 0) }).view.is_err());
    assert!(shown(Request { id: vec![1; 15], ..request(0, 0) }).view.is_err());
}

#[test]
fn the_ask_to_unlock_is_passed_on_and_never_longer_than_a_row() {
    for (said, shown) in [(None, None), (Some(40), Some(40)), (Some(9999), Some(100))] {
        let message = ServerMessage::State {
            vault: Vault { unlocked_seconds: None, missing: 0 },
            requests: vec![],
            keys: keys(),
            refused: None,
            unlock_seconds: said,
            endpoints: None,
            warm: None,
        };
        let state = check::state(&payload(&message), &known(), &phone(), CLOCK).unwrap();
        assert_eq!(state.unlock_seconds, shown);
    }
}

/// A bridge from before the field, and one without anything to ask.
#[test]
fn a_state_without_the_ask_to_unlock_is_read() {
    let old = br#"{"v":1,"type":"state","vault":{"unlocked_seconds":null,"missing":0},"requests":[],"keys":[],"refused":null}"#;
    assert_eq!(check::state(old, &known(), &phone(), CLOCK).unwrap().unlock_seconds, None);
}

#[test]
fn a_request_that_is_asked_again_under_a_new_name_is_shown_and_signed_anew() {
    let first = aged(50);
    let again = Request { id: vec![9; 16], ..first.clone() };
    let (old, _) = view(first);
    let (new, _) = view(again.clone());
    assert_ne!(old, new);
    let signature = sign(&check::signed_bytes(new, 0, NOW).unwrap());
    let frame = check::approve(new, 0, &signature).unwrap();
    let message: ClientMessage = decode(&frame[4..]).unwrap();
    assert_eq!(message, ClientMessage::Approve { id: again.id, choice: 0, signature });
}
