//! Bytes from anywhere give an answer or an error, never a panic, and nothing to sign that was not checked.

mod common;

use common::*;
use keygate_app::{check, net, pairing};
use keygate_wire::phone::Request;
use proptest::prelude::*;

fn bytes() -> impl Strategy<Value = Vec<u8>> {
    proptest::collection::vec(any::<u8>(), 0..600)
}

/// A real message with a few bytes changed, inserted or cut off.
fn damaged(good: Vec<u8>) -> impl Strategy<Value = Vec<u8>> {
    let changes = proptest::collection::vec((any::<proptest::sample::Index>(), any::<u8>()), 1..6);
    (changes, any::<proptest::sample::Index>(), any::<bool>()).prop_map(move |(changes, cut, truncate)| {
        let mut out = good.clone();
        for (at, byte) in changes {
            let at = at.index(out.len());
            out[at] = byte;
        }
        if truncate {
            out.truncate(cut.index(out.len()));
        }
        out
    })
}

fn read(payload: &[u8]) {
    let _ = net::reply(payload);
    if let Ok(state) = check::state(payload, &known(), &phone(), CLOCK) {
        let adopted: Vec<keygate_wire::phone::Key> = serde_json::from_str(&state.list).unwrap_or_default();
        for shown in state.requests {
            let Ok((handle, view)) = shown.view else { continue };
            // Whatever is shown came from the checks: a named server is one of the verified key list's servers.
            assert!(view.server.iter().all(|s| {
                if state.changes.is_empty() {
                    s == "server0" || s == "server1"
                } else {
                    adopted.iter().any(|k| k.servers.iter().any(|srv| srv.name == *s))
                }
            }));
            let _ = check::signed_bytes(handle, view.choices[0], NOW);
        }
    }
}

fn with(change: impl Fn(&mut Request)) -> Vec<u8> {
    let mut request = request(0, 0);
    change(&mut request);
    state(vec![request])
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(400))]

    #[test]
    fn random_bytes(payload in bytes(), text in "\\PC{0,300}") {
        read(&payload);
        let _ = pairing::parse(&text);
        let _ = pairing::code(&text, &payload, &payload, &text);
        let _ = check::state(&state(vec![]), &text, &phone(), CLOCK);
    }

    #[test]
    fn damaged_state(payload in damaged(state(vec![request(0, 0)]))) {
        read(&payload);
    }

    #[test]
    fn damaged_request_fields(sign in damaged(request(0, 0).sign), bind in damaged(request(0, 0).bind.unwrap()),
                              tag in "kg1\\.[A-Za-z0-9_-]{0,200}\\.[A-Za-z0-9_-]{0,100}", left in any::<u32>()) {
        read(&with(|r| r.sign = sign.clone()));
        read(&with(|r| r.bind = Some(bind.clone())));
        read(&with(|r| r.proof = Some(tag.clone())));
        read(&with(|r| r.seconds_left = left));
    }

    #[test]
    fn a_login_of_random_bytes_is_never_shown(data in bytes()) {
        let key = wire::blob(&user(0));
        let payload = with(|r| r.sign = wire::sign_msg(&key, &data));
        let state = check::state(&payload, &known(), &phone(), CLOCK).unwrap();
        prop_assert!(state.requests[0].view.is_err());
    }
}
