//! What pairing needs: the QR code, the code both screens compare and the message with the phone's two keys.

use keygate_core::pairing::{self, Attempt};
use keygate_wire::ipc::MAX_NAME;
use keygate_wire::phone::{ClientMessage, encode};
use keygate_wire::qr::{Endpoint, Qr};

use crate::Refusal;

const NOT_A_CODE: Refusal = "This is not a Keygate pairing code.";
const MAX_QR: usize = 512;

/// What the QR code says.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Invite {
    pub address: String,
    pub port: u16,
    pub endpoints: Vec<Endpoint>,
    pub fingerprint: [u8; 32],
    pub secret: [u8; 32],
}

pub fn parse(text: &str) -> Result<Invite, Refusal> {
    let qr = read(text)?.0;
    let first = &qr.endpoints[0];
    Ok(Invite {
        address: first.host.clone(),
        port: first.port,
        endpoints: qr.endpoints,
        fingerprint: qr.fingerprint,
        secret: qr.secret,
    })
}

/// The parsed code, and the address as written in it, which goes into the pairing code.
fn read(text: &str) -> Result<(Qr, &str), Refusal> {
    let qr = Some(text).filter(|t| t.len() <= MAX_QR).and_then(Qr::parse).ok_or(NOT_A_CODE)?;
    let address = text.split('|').nth(1).ok_or(NOT_A_CODE)?;
    Ok((qr, address))
}

fn attempt(qr: &str, approval: &[u8], connection: &[u8], name: &str, unlock: Option<&[u8]>) -> Result<Attempt, Refusal> {
    let (qr, address) = read(qr)?;
    if approval.len() != 65 || connection.len() != keygate_core::warm::P384_POINT_LEN {
        return Err("The phone's keys are not of the right kind.");
    }
    if name.len() > MAX_NAME {
        return Err("The phone's name is too long.");
    }
    let unlock = match unlock {
        None => None,
        Some(bytes) => {
            if keygate_core::warm::Rsa2048PublicKey::from_spki_der(bytes).is_err() {
                return Err("The phone's unlock key is not of the right kind.");
            }
            Some(bytes.to_vec())
        }
    };
    Ok(Attempt {
        secret: qr.secret.to_vec(),
        fingerprint: qr.fingerprint.to_vec(),
        address: address.into(),
        approval: approval.to_vec(),
        connection: connection.to_vec(),
        name: name.into(),
        unlock,
    })
}

/// The 12 characters the user compares with the PC's.
pub fn code(qr: &str, approval: &[u8], connection: &[u8], name: &str) -> Result<String, Refusal> {
    attempt(qr, approval, connection, name, None).map(|a| pairing::code(&a))
}

/// The 12 characters the user compares with the PC's, including an opt-in warm unlock key.
pub fn code_with_unlock(
    qr: &str,
    approval: &[u8],
    connection: &[u8],
    name: &str,
    unlock: Option<&[u8]>,
) -> Result<String, Refusal> {
    attempt(qr, approval, connection, name, unlock).map(|a| pairing::code(&a))
}

/// The `pair` frame.
pub fn message(qr: &str, approval: &[u8], connection: &[u8], name: &str) -> Result<Vec<u8>, Refusal> {
    message_with_unlock(qr, approval, connection, name, None)
}

/// The `pair` frame, optionally carrying the phone's RSA-2048 warm unlock public key.
pub fn message_with_unlock(
    qr: &str,
    approval: &[u8],
    connection: &[u8],
    name: &str,
    unlock: Option<&[u8]>,
) -> Result<Vec<u8>, Refusal> {
    let a = attempt(qr, approval, connection, name, unlock)?;
    let message =
        ClientMessage::Pair { secret: a.secret, approval: a.approval, connection: a.connection, name: a.name, unlock: a.unlock };
    encode(&message).map_err(|_| "The message is too large.")
}
