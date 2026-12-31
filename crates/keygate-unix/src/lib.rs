//! Shared Unix transport, peer session identity, clock, hardening, and bridge spawning for Linux and macOS.
#![deny(unsafe_op_in_unsafe_fn)]
#![cfg_attr(not(unix), allow(unused))]

#[cfg(unix)]
pub mod child;
#[cfg(unix)]
pub mod clock;
#[cfg(unix)]
pub mod session;
#[cfg(unix)]
pub mod socket;
#[cfg(unix)]
pub mod sys;
#[cfg(unix)]
pub mod ui;
