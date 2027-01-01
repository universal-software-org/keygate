//! The part of keygate that decides what gets signed. No I/O, no clock, no randomness: all of them come in as arguments.
#![forbid(unsafe_code)]

pub mod agent;
pub mod approval;
pub mod machine;
pub mod pairing;
pub mod proof;
pub mod warm;
