//! Experimental macOS agent for Keygate.
//!
//! Marked experimental because unsigned builds do not receive Apple Keychain app-bound key
//! isolation or hardened-runtime memory protection. Uses FIDO2 `hmac-secret` (via `libfido2`)
//! and fail-closed Darwin console/screen-lock detection.
#![forbid(unsafe_code)]

pub mod lock;
