//! The Rust half of the Android app. It reads the QR code and the bridge's messages, checks a request with the same code
//! that keygate uses and builds every byte the app's keys sign. The Kotlin half shows what comes out of here, keeps the
//! keys and moves frames; it parses nothing of the protocol itself. See `docs/APP.md`.
//!
//! Nothing that comes from the bridge or the QR code is believed: bad input gives a [`Refusal`], and no panic crosses
//! into Java (`jni.rs`).

pub mod check;
pub mod data;
#[cfg(feature = "jni")]
pub mod jni;
pub mod json;
pub mod list;
pub mod look;
pub mod model;
pub mod net;
pub mod notices;
pub mod pairing;
pub mod tap_guard;
pub mod texts;

/// Why something was not accepted, in words the app can show.
pub type Refusal = &'static str;

/// Text from outside as the app shows it: one line, nothing that reorders or hides, and not endless.
pub fn clean(text: &str, max: usize) -> String {
    let line = keygate_core::proof::display_name(&text.replace(['\r', '\n', '\t', '\u{85}'], " "));
    let mut shown: String = line.chars().take(max).collect();
    if line.chars().nth(max).is_some() {
        shown.push('…');
    }
    shown
}
