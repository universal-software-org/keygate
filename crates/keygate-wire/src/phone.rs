//! Between the phone and the bridge, inside TLS: frames of JSON. The format is described in `docs/BRIDGE.md`; the app can
//! use this module or be written from that document alone.

use serde::de::DeserializeOwned;
use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::{WireError, frame};

pub const VERSION: u64 = 1;
/// The largest message of the phone.
pub const MAX_CLIENT: usize = 16 * 1024;
/// The largest message of the bridge.
pub const MAX_SERVER: usize = 2 * 1024 * 1024;

const CONNECT_DOMAIN: &[u8] = b"keygate-phone-connect-v1\0";
const PAIR_STATUS_DOMAIN: &[u8] = b"keygate-phone-pair-status-v1\0";

/// What the connection key signs to show requests and answer them. All three have a fixed length.
pub fn connect_bytes(challenge: &[u8; 32], pairing: &[u8; 16], fingerprint: &[u8; 32]) -> Vec<u8> {
    [CONNECT_DOMAIN, challenge, pairing, fingerprint].concat()
}

/// What it signs to ask what became of its pairing, before it knows the pairing id.
pub fn pair_status_bytes(challenge: &[u8; 32], fingerprint: &[u8; 32]) -> Vec<u8> {
    [PAIR_STATUS_DOMAIN, challenge, fingerprint].concat()
}

/// Binary fields are standard base64 with padding.
mod base64 {
    use base64ct::{Base64, Encoding};
    use serde::de::Error;
    use serde::{Deserialize, Deserializer, Serializer};

    pub fn serialize<S: Serializer>(bytes: &[u8], to: S) -> Result<S::Ok, S::Error> {
        to.serialize_str(&Base64::encode_string(bytes))
    }

    pub fn deserialize<'a, D: Deserializer<'a>>(from: D) -> Result<Vec<u8>, D::Error> {
        Base64::decode_vec(&String::deserialize(from)?).map_err(|_| D::Error::custom("not base64"))
    }

    pub mod option {
        use super::*;

        pub fn serialize<S: Serializer>(bytes: &Option<Vec<u8>>, to: S) -> Result<S::Ok, S::Error> {
            match bytes {
                Some(bytes) => super::serialize(bytes, to),
                None => to.serialize_none(),
            }
        }

        pub fn deserialize<'a, D: Deserializer<'a>>(from: D) -> Result<Option<Vec<u8>>, D::Error> {
            let text = Option::<String>::deserialize(from)?;
            text.map(|t| Base64::decode_vec(&t).map_err(|_| D::Error::custom("not base64"))).transpose()
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case", deny_unknown_fields)]
pub enum ClientMessage {
    Auth {
        #[serde(with = "base64")]
        signature: Vec<u8>,
    },
    /// Only while a pairing is open: the QR code's secret and the phone's public keys.
    Pair {
        #[serde(with = "base64")]
        secret: Vec<u8>,
        #[serde(with = "base64")]
        approval: Vec<u8>,
        #[serde(with = "base64")]
        connection: Vec<u8>,
        name: String,
        #[serde(default, skip_serializing_if = "Option::is_none", with = "base64::option")]
        unlock: Option<Vec<u8>>,
    },
    PairStatus {
        #[serde(with = "base64")]
        signature: Vec<u8>,
    },
    List {},
    Approve {
        #[serde(with = "base64")]
        id: Vec<u8>,
        /// The window in seconds, 0 for Once.
        choice: u32,
        #[serde(with = "base64")]
        signature: Vec<u8>,
    },
    Deny {
        #[serde(with = "base64")]
        id: Vec<u8>,
    },
    PushToken {
        token: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        kind: Option<PushKind>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        env: Option<PushEnv>,
    },
    /// Encrypted warm unlock/refresh reply (opaque to the bridge).
    WarmUnlock {
        epoch: u64,
        #[serde(with = "base64")]
        ephemeral_pub: Vec<u8>,
        #[serde(with = "base64")]
        kem_ciphertext: Vec<u8>,
        #[serde(with = "base64")]
        ciphertext: Vec<u8>,
    },
    /// Request soft "Lock now" from the paired phone.
    LockVault {},
}

/// Which push service a phone's token belongs to. Omitted on the wire for legacy FCM clients.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PushKind {
    #[default]
    Fcm,
    Apns,
}

/// Which APNs environment an iOS device token belongs to.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PushEnv {
    Production,
    Sandbox,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PairState {
    /// The user has not confirmed yet.
    Waiting,
    Confirmed,
    Refused,
}

/// What became of an approval or a denial.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Outcome {
    Signed,
    Refused,
    /// The request was not waiting any more.
    Gone,
    /// keygate did not take the approval; the request still waits.
    NotAccepted,
    /// keygate did not say in time.
    NoAnswer,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ErrorCode {
    /// Not authenticated, a wrong secret, or no pairing open. Nothing more is said.
    Denied,
    /// Not a message that counts here.
    Bad,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Vault {
    /// `None`: locked.
    pub unlocked_seconds: Option<u32>,
    /// Keys that the open vault does not offer.
    pub missing: u32,
}

/// Armed warm phone-unlock offer forwarded opaquely by the bridge.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct WarmOffer {
    pub epoch: u64,
    #[serde(with = "base64")]
    pub ciphertext: Vec<u8>,
    #[serde(with = "base64")]
    pub host_p384_pub: Vec<u8>,
    #[serde(with = "base64")]
    pub host_mlkem_ek: Vec<u8>,
    #[serde(with = "base64")]
    pub nonce: Vec<u8>,
    pub seconds_left: u32,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Request {
    #[serde(with = "base64")]
    pub id: Vec<u8>,
    #[serde(with = "base64")]
    pub nonce: Vec<u8>,
    #[serde(with = "base64::option")]
    pub bind: Option<Vec<u8>>,
    #[serde(with = "base64")]
    pub sign: Vec<u8>,
    pub proof: Option<String>,
    pub command: String,
    /// The window to offer first. `None`: Once only.
    pub window: Option<u32>,
    /// Whether the key is shared: a window covers every session. An older bridge does not say, and has no shared keys.
    #[serde(default)]
    pub shared: bool,
    pub seconds_left: u32,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Server {
    pub name: String,
    #[serde(with = "base64")]
    pub key: Vec<u8>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Key {
    /// The Ed25519 public key.
    #[serde(with = "base64")]
    pub public: Vec<u8>,
    pub name: String,
    pub servers: Vec<Server>,
}

/// The latest request that was refused because the vault did not offer its key.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Refused {
    #[serde(with = "base64")]
    pub key: Vec<u8>,
    /// The vault was locked; otherwise it lacked this key.
    pub locked: bool,
    pub seconds_ago: u32,
}

#[allow(clippy::large_enum_variant)]
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum ServerMessage {
    /// First on every connection.
    Hello {
        #[serde(with = "base64")]
        challenge: Vec<u8>,
    },
    Ok {},
    Pairing {
        state: PairState,
        /// Once confirmed.
        #[serde(with = "base64::option")]
        pairing: Option<Vec<u8>>,
    },
    State {
        vault: Vault,
        requests: Vec<Request>,
        keys: Vec<Key>,
        refused: Option<Refused>,
        /// A request waits at the PC for the vault to be unlocked: how long that is still so. Nothing is said about the
        /// request. An app from before this field ignores it, and a bridge from before it leaves it out.
        unlock_seconds: Option<u32>,
        /// Current advertised endpoints of the bridge, so paired phones can refresh their hints after DHCP/IP changes.
        /// Omitted when empty or unknown; older apps ignore unknown fields.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        endpoints: Option<Vec<String>>,
        /// Armed warm phone-unlock offer, when enabled and armed. Omitted when disarmed; older apps ignore unknown fields.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        warm: Option<WarmOffer>,
    },
    Result {
        outcome: Outcome,
    },
    Error {
        error: ErrorCode,
    },
}

/// The whole frame: the message as JSON, with `"v":1`.
pub fn encode<T: Serialize + Limit>(message: &T) -> Result<Vec<u8>, WireError> {
    let mut value = serde_json::to_value(message).map_err(|_| WireError::Format)?;
    value.as_object_mut().ok_or(WireError::Format)?.insert("v".into(), VERSION.into());
    let text = serde_json::to_vec(&value).map_err(|_| WireError::Format)?;
    if text.len() > T::MAX {
        return Err(WireError::TooLarge);
    }
    Ok(frame(&text))
}

/// From a frame's payload.
pub fn decode<T: DeserializeOwned + Limit>(payload: &[u8]) -> Result<T, WireError> {
    if payload.len() > T::MAX {
        return Err(WireError::TooLarge);
    }
    let mut value: Value = serde_json::from_slice(payload).map_err(|_| WireError::Format)?;
    match value.as_object_mut().and_then(|o| o.remove("v")) {
        Some(version) if version.as_u64() == Some(VERSION) => {}
        Some(_) => return Err(WireError::Version),
        None => return Err(WireError::Format),
    }
    serde_json::from_value(value).map_err(|_| WireError::Format)
}

/// The size limit of a direction.
pub trait Limit {
    const MAX: usize;
}

impl Limit for ClientMessage {
    const MAX: usize = MAX_CLIENT;
}

impl Limit for ServerMessage {
    const MAX: usize = MAX_SERVER;
}
