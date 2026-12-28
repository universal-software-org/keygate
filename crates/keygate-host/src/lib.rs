//! Everything keygate.exe decides, with no Win32 in it: the key store, what is read from a client's command line, and the
//! glue between `keygate_core` and the outside world.
#![forbid(unsafe_code)]

pub mod bridge;
pub mod broker;
pub mod cli;
pub mod client;
pub mod cmdline;
pub mod commands;
pub mod files;
pub mod forms;
pub mod hosts;
pub mod import;
pub mod main_window;
pub use keygate_core::pairing;
pub mod store;
pub mod style;
pub mod text;
pub mod update;
pub mod vault;
pub mod version;
pub mod waiting;
