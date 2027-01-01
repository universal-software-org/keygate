//! Data types shared across the mobile view/state model and FFI boundary (Android Kotlin / future iOS SwiftUI).

use serde::{Deserialize, Serialize};

pub use crate::texts::{Ending, Outcome, Refusal, Trouble};

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Endpoint {
    pub host: String,
    pub port: u16,
}

/// What the app keeps of its pairing. `id`, `fingerprint`, and `approval` are base64-encoded bytes.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Pairing {
    pub id: String,
    pub address: String,
    pub port: u16,
    pub fingerprint: String,
    pub approval: String,
    #[serde(default)]
    pub list: String,
    #[serde(default)]
    pub endpoints: Vec<Endpoint>,
}

/// What the QR code says. `fingerprint` is base64-encoded bytes.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Invite {
    pub qr: String,
    pub address: String,
    pub port: u16,
    pub fingerprint: String,
    #[serde(default)]
    pub endpoints: Vec<Endpoint>,
}

/// A waiting request as `check.rs` judged it. `id` is base64-encoded bytes.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Request {
    pub id: String,
    #[serde(rename = "secondsLeft")]
    pub seconds_left: u32,
    #[serde(default)]
    pub invalid: Option<String>,
    #[serde(default)]
    pub handle: i64,
    #[serde(default)]
    pub server: Option<String>,
    #[serde(default)]
    pub fingerprint: Option<String>,
    #[serde(default)]
    pub key: String,
    #[serde(default)]
    pub session: Option<String>,
    #[serde(default)]
    pub command: String,
    #[serde(default)]
    pub choices: Vec<u32>,
    #[serde(default)]
    pub window: Option<u32>,
    #[serde(default)]
    pub shared: bool,
}

/// Armed warm phone-unlock offer in a snapshot. Binary fields are base64-encoded bytes.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct WarmOffer {
    pub epoch: u64,
    pub ciphertext: String,
    #[serde(rename = "hostP384Pub", default)]
    pub host_p384_pub: String,
    #[serde(rename = "hostMlkemEk", default)]
    pub host_mlkem_ek: String,
    pub nonce: String,
    #[serde(rename = "secondsLeft")]
    pub seconds_left: u32,
}

/// One answer to `list`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Snapshot {
    #[serde(rename = "unlockedSeconds")]
    pub unlocked_seconds: Option<u32>,
    #[serde(default)]
    pub missing: u32,
    #[serde(default)]
    pub requests: Vec<Request>,
    #[serde(default)]
    pub refused: Option<Refusal>,
    #[serde(default)]
    pub list: String,
    #[serde(default)]
    pub changes: Vec<String>,
    #[serde(rename = "unlockAsked", default)]
    pub unlock_asked: Option<u32>,
    #[serde(default)]
    pub endpoints: Vec<Endpoint>,
    #[serde(default)]
    pub warm: Option<WarmOffer>,
}
