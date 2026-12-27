//! Everything but the added tag reaches the real program as it was, and comes back as it was.

#![cfg(target_os = "linux")]

mod common;

use std::ffi::OsStr;
use std::io::{BufRead, BufReader, Read, Write};
use std::os::unix::ffi::OsStrExt;
use std::process::{Command, Stdio};

use common::{Fixture, run};

const ARGS: &str = r#"printf '%s\0' "$@""#;

fn args(out: &[u8]) -> Vec<Vec<u8>> {
    out.split(|&b| b == 0).map(<[u8]>::to_vec).collect::<Vec<_>>().split_last().unwrap().1.to_vec()
}

#[test]
fn arguments_arrive_byte_for_byte() {
    let f = Fixture::new();
    let given: [&[u8]; 6] = [b"git@host", b"", b"a b'\"", b"\xff\xfe", b"--", b"-o"];
    let out = run(f.plain("ssh.exe", ARGS).args(given.map(OsStr::from_bytes)));
    assert_eq!(args(&out.stdout), given.map(<[u8]>::to_vec));
    assert!(out.stderr.is_empty(), "{:?}", out.stderr);
}

#[test]
fn each_name_runs_its_own_program() {
    let f = Fixture::new();
    for name in ["ssh.exe", "scp.exe", "sftp.exe"] {
        let out = run(&mut f.plain(name, "echo $STUB_NAME"));
        assert_eq!(String::from_utf8_lossy(&out.stdout), format!("{name}\n"));
    }
}

#[test]
fn streams_exit_code_directory_and_environment() {
    let f = Fixture::new();
    let mut command = f.plain("ssh.exe", r#"cat; pwd >&2; echo "$MARK" >&2; exit 37"#);
    command.current_dir(&f.root).env("MARK", "kept").stdin(Stdio::piped()).stdout(Stdio::piped()).stderr(Stdio::piped());
    let mut child = command.spawn().unwrap();
    child.stdin.take().unwrap().write_all(b"in\0put\xff").unwrap();
    let out = child.wait_with_output().unwrap();
    assert_eq!(out.stdout, b"in\0put\xff");
    assert_eq!(String::from_utf8_lossy(&out.stderr), format!("{}\nkept\n", f.root.display()));
    assert_eq!(out.status.code(), Some(37));
}

#[test]
fn signals_reach_the_program_in_the_same_process() {
    let f = Fixture::new();
    let mut command = f.plain("ssh.exe", r#"trap 'echo got TERM; exit 5' TERM; echo $$; while :; do sleep 0.05; done"#);
    let mut child = command.stdout(Stdio::piped()).spawn().unwrap();
    let mut out = BufReader::new(child.stdout.take().unwrap());
    let mut line = String::new();
    out.read_line(&mut line).unwrap();
    assert_eq!(line.trim(), child.id().to_string(), "the program must take over the wrapper's process");
    assert!(Command::new("kill").args(["-TERM", line.trim()]).status().unwrap().success());
    let mut rest = String::new();
    out.read_to_string(&mut rest).unwrap();
    assert_eq!(rest, "got TERM\n");
    assert_eq!(child.wait().unwrap().code(), Some(5));
}

/// The signals ignored and blocked, as the program sees them, must be the caller's.
#[test]
fn signal_settings_are_the_callers() {
    let f = Fixture::new();
    let look = "grep -E '^Sig(Blk|Ign)' /proc/self/status";
    for before in ["", "trap '' PIPE;", "trap '' TERM HUP;"] {
        let shell = |program: &str| {
            let mut command = Command::new("bash");
            command.args(["-c", &format!("{before} \"$0\""), program]).env("STUB", look).env("KEYGATE_SSH_DIR", &f.stubs);
            String::from_utf8(run(command.env_remove("XDG_RUNTIME_DIR")).stdout).unwrap()
        };
        let direct = shell(f.stubs.join("ssh.exe").to_str().unwrap());
        assert!(direct.contains("SigIgn"), "{direct}");
        assert_eq!(shell(f.bin.join("ssh.exe").to_str().unwrap()), direct, "with {before:?}");
    }
}

/// The wrapper stands in front of the real programs on PATH: it must never find itself there.
#[test]
fn a_program_folder_that_leads_back_here_is_refused() {
    let f = Fixture::new();
    // With a time limit: without the check it would become itself for ever.
    let mut command = Command::new("timeout");
    command.arg("10").arg(f.bin.join("ssh.exe")).env("KEYGATE_SSH_DIR", &f.bin).env_remove("XDG_RUNTIME_DIR");
    let out = run(&mut command);
    assert_eq!(out.status.code(), Some(127));
    assert!(String::from_utf8_lossy(&out.stderr).contains("keygate-ssh"));
}

#[test]
fn a_missing_program_is_reported() {
    let f = Fixture::new();
    let out = run(f.plain("ssh.exe", "").env("KEYGATE_SSH_DIR", f.root.join("none")));
    assert_eq!(out.status.code(), Some(127));
    assert!(String::from_utf8_lossy(&out.stderr).contains("cannot run"));
}
