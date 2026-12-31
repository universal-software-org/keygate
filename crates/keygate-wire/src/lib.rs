//! The two message formats around the bridge, with no I/O of their own and nothing of Windows: between keygate and its
//! bridge ([`ipc`]), and between the bridge and the phone ([`phone`], [`qr`]). See `docs/BRIDGE.md`.
//!
//! Whoever reads them believes nothing they say: keygate checks approvals and pairing codes itself.
#![forbid(unsafe_code)]

use std::io::{ErrorKind, Read};

mod codec;
pub mod ipc;
#[cfg(feature = "phone")]
pub mod phone;
pub mod qr;
pub mod ui;

/// The port of the bridge: on 127.0.0.1, and on the tailnet when `tailscale serve` forwards it.
pub const PORT: u16 = 7390;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum WireError {
    /// Not a message of this format.
    Format,
    /// Of a version this program does not speak.
    Version,
    /// Over a limit.
    TooLarge,
}

/// One frame: a length of 4 bytes, big-endian, then that many bytes. `Ok(None)`: the other side closed between frames.
/// A length over `limit` is refused before anything is read or reserved for it.
pub fn read_frame(from: &mut impl Read, limit: usize) -> Result<Option<Vec<u8>>, WireError> {
    let mut prefix = [0; 4];
    let mut got = 0;
    while got < prefix.len() {
        match from.read(&mut prefix[got..]) {
            Ok(0) if got == 0 => return Ok(None),
            Ok(0) => return Err(WireError::Format),
            Ok(n) => got += n,
            Err(e) if e.kind() == ErrorKind::Interrupted => {}
            Err(_) => return Err(WireError::Format),
        }
    }
    let length = u32::from_be_bytes(prefix) as usize;
    if length > limit {
        return Err(WireError::TooLarge);
    }
    let mut payload = vec![0; length];
    from.read_exact(&mut payload).map_err(|_| WireError::Format)?;
    Ok(Some(payload))
}

/// `payload` with its length in front.
pub fn frame(payload: &[u8]) -> Vec<u8> {
    let mut out = (payload.len() as u32).to_be_bytes().to_vec();
    out.extend_from_slice(payload);
    out
}

#[cfg(kani)]
mod kani_proofs {
    use super::*;

    /// Any bytes from the other side: no more than `limit` is taken for a frame, and it is exactly what was announced.
    #[kani::proof]
    #[kani::unwind(10)]
    fn read_frame_keeps_to_the_limit() {
        let store: [u8; 7] = kani::any();
        let len: usize = kani::any_where(|n: &usize| *n <= 7);
        let limit: usize = kani::any_where(|n: &usize| *n <= 3);
        let mut from = &store[..len];
        match read_frame(&mut from, limit) {
            Ok(Some(payload)) => {
                assert!(payload.len() <= limit && from.len() == len - 4 - payload.len());
                assert!(frame(&payload) == store[..4 + payload.len()]);
            }
            Ok(None) => assert!(len == 0),
            Err(WireError::TooLarge) => assert!(u32::from_be_bytes([store[0], store[1], store[2], store[3]]) as usize > limit),
            Err(e) => assert!(e == WireError::Format && len > 0),
        }
    }
}
