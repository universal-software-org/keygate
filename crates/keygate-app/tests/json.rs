//! The text Kotlin reads. The same file is parsed by the app's unit tests; `BLESS=1 cargo test` writes it again.

mod common;

use common::*;
use keygate_app::{check, json};
use keygate_wire::phone::{Refused, Request, ServerMessage, Vault};

#[test]
fn the_state_text_is_the_one_the_app_is_tested_with() {
    let unknown = Request { id: vec![2; 16], window: None, ..request(0, 5) };
    let bad = Request { id: vec![3; 16], seconds_left: 60, ..request(2, 0) };
    let vault = Vault { unlocked_seconds: Some(500), missing: 1 };
    let refused = Some(Refused { key: public(1), locked: true, seconds_ago: 12 });
    let requests = vec![Request { shared: true, ..request(0, 0) }, unknown, bad];
    let message =
        ServerMessage::State { vault, requests, keys: keys(), refused, unlock_seconds: Some(90), endpoints: None, warm: None };
    let state = check::state(&payload(&message), &known(), &phone(), CLOCK).unwrap();
    let mut value = json::state(&state);
    // Handles count up across the process; the file holds fixed ones.
    value["requests"][0]["handle"] = 11.into();
    value["requests"][1]["handle"] = 12.into();
    let text = format!("{}\n", serde_json::to_string_pretty(&value).unwrap());
    let file = concat!(env!("CARGO_MANIFEST_DIR"), "/../../android/app/src/test/resources/state.json");
    if std::env::var_os("BLESS").is_some() {
        std::fs::write(file, &text).unwrap();
    }
    assert_eq!(std::fs::read_to_string(file).unwrap(), text);
}
