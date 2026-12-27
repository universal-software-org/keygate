//! The text of the QR code that pairs a phone.

use std::net::SocketAddrV4;

use base64ct::{Base64UrlUnpadded, Encoding};

/// Names the format and its version.
const PREFIX: &str = "keygate-pair-1";

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Qr {
    /// The PC's Tailscale address and the port.
    pub address: SocketAddrV4,
    /// SHA-256 of the bridge's certificate, which the phone pins.
    pub fingerprint: [u8; 32],
    /// Valid once, for two minutes.
    pub secret: [u8; 32],
}

impl Qr {
    pub fn text(&self) -> String {
        let encode = Base64UrlUnpadded::encode_string;
        format!("{PREFIX}|{}|{}|{}", self.address, encode(&self.fingerprint), encode(&self.secret))
    }

    pub fn parse(text: &str) -> Option<Qr> {
        let mut parts = text.split('|');
        let mut part = || parts.next();
        let (prefix, address, fingerprint, secret) = (part()?, part()?, part()?, part()?);
        let bytes = |text: &str| <[u8; 32]>::try_from(Base64UrlUnpadded::decode_vec(text).ok()?).ok();
        let qr = Qr { address: address.parse().ok()?, fingerprint: bytes(fingerprint)?, secret: bytes(secret)? };
        (prefix == PREFIX && part().is_none()).then_some(qr)
    }
}
