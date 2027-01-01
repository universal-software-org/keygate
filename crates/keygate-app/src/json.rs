//! What Rust hands to Kotlin, as JSON. `android/app/src/test/resources/state.json` is one such text, checked from both
//! sides so that neither can drift alone.

use base64ct::{Base64, Encoding};
use keygate_wire::phone::{Outcome, PairState};
use serde_json::{Value, json};

use crate::check::{Shown, State};
use crate::net::Reply;
use crate::pairing::Invite;

fn bytes(b: &[u8]) -> String {
    Base64::encode_string(b)
}

pub fn invite(invite: &Invite) -> Value {
    json!({
        "address": invite.address,
        "port": invite.port,
        "endpoints": invite.endpoints.iter().map(|e| json!({"host": e.host, "port": e.port})).collect::<Vec<_>>(),
        "fingerprint": bytes(&invite.fingerprint),
    })
}

pub fn reply(reply: &Reply) -> Value {
    match reply {
        Reply::Hello { challenge } => json!({"type": "hello", "challenge": bytes(challenge)}),
        Reply::Ok => json!({"type": "ok"}),
        Reply::Pairing { state, pairing } => {
            let state = match state {
                PairState::Waiting => "waiting",
                PairState::Confirmed => "confirmed",
                PairState::Refused => "refused",
            };
            json!({"type": "pairing", "state": state, "pairing": pairing.as_deref().map(bytes)})
        }
        Reply::Outcome(outcome) => {
            let outcome = match outcome {
                Outcome::Signed => "signed",
                Outcome::Refused => "refused",
                Outcome::Gone => "gone",
                Outcome::NotAccepted => "not_accepted",
                Outcome::NoAnswer => "no_answer",
            };
            json!({"type": "result", "outcome": outcome})
        }
        Reply::Denied => json!({"type": "denied"}),
        Reply::Bad => json!({"type": "bad"}),
        Reply::State => json!({"type": "state"}),
    }
}

fn request(shown: &Shown) -> Value {
    let mut out = json!({"id": bytes(&shown.id), "seconds_left": shown.seconds_left});
    match &shown.view {
        Err(why) => out["invalid"] = json!(why),
        Ok((handle, view)) => {
            out["handle"] = json!(handle);
            out["server"] = json!(view.server);
            out["fingerprint"] = json!(view.fingerprint);
            out["key"] = json!(view.key);
            out["session"] = json!(view.session);
            out["command"] = json!(view.command);
            out["choices"] = json!(view.choices);
            out["window"] = json!(view.window);
            out["shared"] = json!(view.shared);
        }
    }
    out
}

pub fn state(state: &State) -> Value {
    let refused = state.refused.as_ref();
    let mut out = json!({
        "unlocked_seconds": state.unlocked_seconds,
        "missing": state.missing,
        "unlock_seconds": state.unlock_seconds,
        "requests": state.requests.iter().map(request).collect::<Vec<_>>(),
        "refused": refused.map(|r| json!({"key": r.key, "locked": r.locked, "seconds_ago": r.seconds_ago})),
        "list": state.list,
        "changes": state.changes,
    });
    if !state.endpoints.is_empty() {
        out["endpoints"] = json!(state.endpoints.iter().map(|e| json!({"host": e.host, "port": e.port})).collect::<Vec<_>>());
    }
    if let Some(warm) = &state.warm {
        out["warm"] = json!({
            "epoch": warm.epoch,
            "ciphertext": bytes(&warm.ciphertext),
            "host_p384_pub": bytes(&warm.host_p384_pub),
            "host_mlkem_ek": bytes(&warm.host_mlkem_ek),
            "nonce": bytes(&warm.nonce),
            "seconds_left": warm.seconds_left,
        });
    }
    out
}
