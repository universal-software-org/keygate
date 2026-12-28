//! Linux agent implementation: FIDO2 `hmac-secret` gate, `systemd-logind` lock detection,
//! and headless/desktop approval controller with the 500 ms waiting guard.
#![forbid(unsafe_code)]

pub mod fido2;
pub mod lock;
pub mod ui;

#[cfg(feature = "fake-hello")]
pub mod fake;
