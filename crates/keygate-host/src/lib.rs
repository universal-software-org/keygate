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
pub mod ui_runner;
pub mod ui_supervisor;
pub mod update;
pub mod vault;
pub mod version;
pub mod waiting;

#[cfg(kani)]
pub(crate) mod kani_helpers {
    /// Std's UTF-8 check is outside the proofs, which are far too slow with it: here text is ASCII, and kept byte for byte.
    pub(crate) fn ascii(bytes: Vec<u8>) -> Result<String, std::string::FromUtf8Error> {
        let mut text = String::with_capacity(bytes.len());
        for b in bytes {
            kani::assume(b.is_ascii());
            text.push(char::from(b));
        }
        Ok(text)
    }

    pub(crate) fn check_reader_bounds<'a, R, E: PartialEq>(
        mut reader: R,
        format_err: E,
        rem: impl Fn(&R) -> usize,
        take: impl Fn(&mut R, usize) -> Result<&'a [u8], E>,
        text: impl Fn(&mut R) -> Result<String, E>,
    ) {
        let n: usize = kani::any();
        match take(&mut reader, n) {
            Ok(head) => assert!(n <= 8 && head.len() == n && rem(&reader) == 8 - n),
            Err(_) => assert!(n > 8 && rem(&reader) == 8),
        }
        let before = rem(&reader);
        match text(&mut reader) {
            Ok(s) => assert!(s.len() + 4 + rem(&reader) == before),
            Err(e) => assert!(e == format_err),
        }
    }
}
