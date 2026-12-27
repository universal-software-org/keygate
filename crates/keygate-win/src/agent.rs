//! `keygate-agent.exe`: keygate as a windowed program, so that running it needs no console and no launcher to hide one.
#![windows_subsystem = "windows"]
#![deny(unsafe_op_in_unsafe_fn)]

#[cfg(windows)]
mod win;

#[cfg(windows)]
fn main() -> std::process::ExitCode {
    win::main(true)
}

#[cfg(not(windows))]
fn main() {}
