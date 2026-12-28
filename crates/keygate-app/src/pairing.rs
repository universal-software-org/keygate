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

fn attempt(qr: &str, approval: &[u8], connection: &[u8], name: &str) -> Result<Attempt, Refusal> {
    let (qr, address) = read(qr)?;
    if approval.len() != 65 || connection.len() != 65 {
        return Err("The phone's keys are not of the right kind.");
    }
    if name.len() > MAX_NAME {
        return Err("The phone's name is too long.");
    }
    Ok(Attempt {
        secret: qr.secret.to_vec(),
        fingerprint: qr.fingerprint.to_vec(),
        address: address.into(),
        approval: approval.to_vec(),
        connection: connection.to_vec(),
        name: name.into(),
    })
}

/// The 12 characters the user compares with the PC's.
pub fn code(qr: &str, approval: &[u8], connection: &[u8], name: &str) -> Result<String, Refusal> {
    attempt(qr, approval, connection, name).map(|a| pairing::code(&a))
}

/// The `pair` frame.
pub fn message(qr: &str, approval: &[u8], connection: &[u8], name: &str) -> Result<Vec<u8>, Refusal> {
    let a = attempt(qr, approval, connection, name)?;
    let message = ClientMessage::Pair { secret: a.secret, approval: a.approval, connection: a.connection, name: a.name };
    encode(&message).map_err(|_| "The message is too large.")
}
