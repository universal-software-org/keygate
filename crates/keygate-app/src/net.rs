//! The frames of `docs/BRIDGE.md`, built and read with keygate-wire.

use keygate_wire::phone::{ClientMessage, ErrorCode, Outcome, PairState, ServerMessage, decode, encode};

use crate::Refusal;

pub const UNREADABLE: Refusal = "The PC sent something this app cannot read.";
pub const MAX_FRAME: usize = keygate_wire::phone::MAX_SERVER;

fn frame(message: &ClientMessage) -> Result<Vec<u8>, Refusal> {
    encode(message).map_err(|_| "The message is too large.")
}

pub fn auth(signature: &[u8]) -> Result<Vec<u8>, Refusal> {
    frame(&ClientMessage::Auth { signature: signature.to_vec() })
}

pub fn pair_status(signature: &[u8]) -> Result<Vec<u8>, Refusal> {
    frame(&ClientMessage::PairStatus { signature: signature.to_vec() })
}

pub fn list() -> Result<Vec<u8>, Refusal> {
    frame(&ClientMessage::List {})
}

pub fn deny(id: &[u8]) -> Result<Vec<u8>, Refusal> {
    frame(&ClientMessage::Deny { id: id.to_vec() })
}

pub fn push_token(token: &str) -> Result<Vec<u8>, Refusal> {
    frame(&ClientMessage::PushToken { token: token.into(), kind: None, env: None })
}

pub(crate) fn approve(id: &[u8], choice: u32, signature: &[u8]) -> Result<Vec<u8>, Refusal> {
    frame(&ClientMessage::Approve { id: id.to_vec(), choice, signature: signature.to_vec() })
}

/// What the connection key signs to authenticate.
pub fn connect_bytes(challenge: &[u8], pairing: &[u8], fingerprint: &[u8]) -> Result<Vec<u8>, Refusal> {
    let (challenge, pairing, fingerprint) = (exact(challenge)?, exact(pairing)?, exact(fingerprint)?);
    Ok(keygate_wire::phone::connect_bytes(&challenge, &pairing, &fingerprint))
}

/// What it signs to ask what became of its pairing.
pub fn pair_status_bytes(challenge: &[u8], fingerprint: &[u8]) -> Result<Vec<u8>, Refusal> {
    Ok(keygate_wire::phone::pair_status_bytes(&exact(challenge)?, &exact(fingerprint)?))
}

fn exact<const N: usize>(bytes: &[u8]) -> Result<[u8; N], Refusal> {
    bytes.try_into().map_err(|_| UNREADABLE)
}

/// What the bridge answered. A `state` is read by [`crate::check::state`] instead.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Reply {
    Hello { challenge: Vec<u8> },
    Ok,
    Pairing { state: PairState, pairing: Option<Vec<u8>> },
    Outcome(Outcome),
    Denied,
    Bad,
    State,
}

pub fn reply(payload: &[u8]) -> Result<Reply, Refusal> {
    Ok(match decode(payload).map_err(|_| UNREADABLE)? {
        ServerMessage::Hello { challenge } => Reply::Hello { challenge },
        ServerMessage::Ok {} => Reply::Ok,
        ServerMessage::Pairing { state, pairing } => {
            if pairing.as_ref().is_some_and(|p| p.len() != 16) || (state == PairState::Confirmed) != pairing.is_some() {
                return Err(UNREADABLE);
            }
            Reply::Pairing { state, pairing }
        }
        ServerMessage::Result { outcome } => Reply::Outcome(outcome),
        ServerMessage::Error { error: ErrorCode::Denied } => Reply::Denied,
        ServerMessage::Error { error: ErrorCode::Bad } => Reply::Bad,
        ServerMessage::State { .. } => Reply::State,
    })
}
