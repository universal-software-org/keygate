//! `keygate-ssh`: stands in front of Windows `ssh.exe`, `scp.exe` and `sftp.exe` and adds the session proof.
#![deny(unsafe_op_in_unsafe_fn)]
// For WSL only: it is part of the workspace, which is also built for Windows.
#![cfg_attr(not(target_os = "linux"), allow(unused))]

#[cfg(target_os = "linux")]
mod client;
/// Real process trees for the unit tests.
#[cfg(all(test, target_os = "linux"))]
#[path = "../tests/common/session.rs"]
#[allow(dead_code)]
mod fake;
#[cfg(target_os = "linux")]
mod helper;
#[cfg(target_os = "linux")]
mod place;
#[cfg(target_os = "linux")]
mod session;
#[cfg(target_os = "linux")]
mod sys;
#[cfg(target_os = "linux")]
mod tag;
#[cfg(target_os = "linux")]
mod wrapper;

#[cfg(not(target_os = "linux"))]
fn main() {
    eprintln!("keygate-ssh is for WSL; on Windows the program is keygate.exe");
}

#[cfg(target_os = "linux")]
use std::ffi::OsString;
#[cfg(target_os = "linux")]
use std::path::Path;
#[cfg(target_os = "linux")]
use std::process::ExitCode;

#[cfg(target_os = "linux")]
fn main() -> ExitCode {
    let args: Vec<OsString> = std::env::args_os().collect();
    let name = args.first().and_then(|a| Path::new(a).file_name()).and_then(|n| n.to_str()).unwrap_or_default();
    match name {
        "ssh.exe" | "scp.exe" | "sftp.exe" => wrapper::run(name, &args),
        _ if args.len() == 2 && (args[1] == "--version" || args[1] == "-V") => {
            let ver = option_env!("KEYGATE_BUILD_VERSION").filter(|s| !s.is_empty()).unwrap_or(env!("CARGO_PKG_VERSION"));
            match option_env!("KEYGATE_BUILD_COMMIT").filter(|s| !s.is_empty()) {
                Some(commit) => println!("keygate-ssh {ver} ({commit})"),
                None => println!("keygate-ssh {ver}"),
            }
            ExitCode::SUCCESS
        }
        _ if args.get(1).is_some_and(|a| a == "helper") => helper::run(&args[2..]),
        _ => {
            eprintln!("keygate-ssh: call it through a symlink named ssh.exe, scp.exe or sftp.exe");
            ExitCode::from(2)
        }
    }
}
