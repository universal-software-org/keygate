#![deny(unsafe_op_in_unsafe_fn)]

#[cfg(windows)]
mod win;

#[cfg(windows)]
fn main() -> std::process::ExitCode {
    win::main(false)
}

#[cfg(not(windows))]
fn main() {
    eprintln!("keygate runs on Windows; build it with --target x86_64-pc-windows-gnu");
}
