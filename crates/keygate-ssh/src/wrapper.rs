//! Called as `ssh.exe`, `scp.exe` or `sftp.exe`: becomes the real one, with a session proof in front of the arguments.

use std::ffi::OsString;
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::time::Duration;

use crate::{client, sys, tag};

/// OpenSSH for Windows (winget/MSI) first, then Windows' built-in OpenSSH.
const PROGRAMS: [&str; 2] = ["/mnt/c/Program Files/OpenSSH", "/mnt/c/Windows/System32/OpenSSH"];
/// The longest a command waits for its proof.
const LIMIT: Duration = Duration::from_secs(1);

fn resolve(name: &str, override_dir: Option<PathBuf>, defaults: &[&Path]) -> PathBuf {
    if let Some(folder) = override_dir.filter(|p| p.is_absolute()) {
        return folder.join(name);
    }
    defaults.iter().map(|d| d.join(name)).find(|p| p.is_file()).unwrap_or_else(|| defaults[0].join(name))
}

pub fn run(name: &str, args: &[OsString]) -> ExitCode {
    let folder = std::env::var_os("KEYGATE_SSH_DIR").map(PathBuf::from);
    let defaults = [Path::new(PROGRAMS[0]), Path::new(PROGRAMS[1])];
    let program = resolve(name, folder, &defaults);
    let debug = std::env::var_os("KEYGATE_DEBUG").is_some();
    let same = |p: &PathBuf| std::fs::canonicalize(p).ok();
    if same(&program).is_some_and(|p| Some(p) == same(&"/proc/self/exe".into())) {
        eprintln!("keygate-ssh: {} is keygate-ssh itself", program.display());
        return ExitCode::from(127);
    }
    let mut command = args.to_vec();
    let parsed = tag::parse(name, &args[1..]);
    if !parsed.given_tag {
        match proof() {
            Ok(proof) => {
                command.splice(1..1, ["-o".into(), format!("Tag={proof}").into()]);
            }
            Err(why) if debug => eprintln!("keygate-ssh: no session proof: {why}"),
            Err(_) => {}
        }
    }
    if parsed.detach_tty_stdin {
        sys::detach_tty_stdin();
    }
    let error = sys::exec(program.as_os_str(), &command);
    eprintln!("keygate-ssh: cannot run {}: {error}", program.display());
    ExitCode::from(127)
}

/// Whatever hangs (a frozen helper, a stuck file system), the program starts after [`LIMIT`].
fn proof() -> Result<String, String> {
    let (send, receive) = std::sync::mpsc::channel();
    let worker = std::thread::Builder::new().spawn(move || send.send(client::proof()));
    worker.map_err(|e| e.to_string())?;
    receive.recv_timeout(LIMIT).unwrap_or_else(|_| Err("no answer in time".into()))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn resolves_override_then_first_existing_default() {
        let base = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join(format!("../../.work/t/w{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&base);
        let (first, second, custom) = (base.join("first"), base.join("second"), base.join("custom"));
        std::fs::create_dir_all(&second).unwrap();
        std::fs::write(second.join("ssh.exe"), b"").unwrap();
        // Falls back to second default when first does not contain ssh.exe.
        assert_eq!(resolve("ssh.exe", None, &[&first, &second]), second.join("ssh.exe"));
        // Uses first once present.
        std::fs::create_dir_all(&first).unwrap();
        std::fs::write(first.join("ssh.exe"), b"").unwrap();
        assert_eq!(resolve("ssh.exe", None, &[&first, &second]), first.join("ssh.exe"));
        // Absolute override always wins; relative override is ignored.
        let abs = custom.canonicalize().unwrap_or_else(|_| PathBuf::from("/tmp/custom-ssh"));
        assert_eq!(resolve("ssh.exe", Some(abs.clone()), &[&first, &second]), abs.join("ssh.exe"));
        assert_eq!(resolve("ssh.exe", Some(PathBuf::from("relative")), &[&first, &second]), first.join("ssh.exe"));
        let _ = std::fs::remove_dir_all(&base);
    }
}
