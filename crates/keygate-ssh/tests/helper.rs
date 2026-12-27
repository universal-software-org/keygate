//! The helper: who it serves, how long it lives, what it leaves lying about.

#![cfg(target_os = "linux")]

mod common;

use std::collections::BTreeSet;
use std::fs;
use std::io::{ErrorKind, Read, Write};
use std::os::unix::fs::{DirBuilderExt, PermissionsExt, symlink};
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::Path;
use std::time::{Duration, Instant};

use common::{Fixture, Kind, Session, proof, signal, until};
use ed25519_dalek::SigningKey;

/// What a program that knows the socket path gets back by asking for itself.
fn ask(session: &mut Session, prefix: &str, socket: &Path) -> String {
    let script = session.dir().join("ask.py");
    fs::write(
        &script,
        "import socket, sys\ns = socket.socket(socket.AF_UNIX)\ns.settimeout(5)\ns.connect(sys.argv[1])\n\
         print(s.makefile().read(), end='')\n",
    )
    .unwrap();
    let ran = session.run(&format!("{prefix} python3 -I {} {}", script.display(), socket.display()));
    assert_eq!((ran.status, ran.stderr.as_str()), (0, ""), "{}", ran.stdout);
    ran.stdout
}

fn running(pid: i32) -> bool {
    // A zombie has ended.
    fs::read_to_string(format!("/proc/{pid}/stat")).is_ok_and(|s| !s.rsplit_once(')').unwrap().1.starts_with(" Z"))
}

#[test]
fn only_processes_of_the_session_are_served() {
    let f = Fixture::new();
    let mut inside = f.session(Kind::Agent("claude"), &[]);
    proof(&mut inside);
    let socket = f.socket();
    // Inside: served, also from a child of a child and from a new session below the agent.
    assert!(ask(&mut inside, "", &socket).starts_with("kg1."));
    assert!(ask(&mut inside, "setsid -w", &socket).starts_with("kg1."));

    // This test is not of that session, and it knows the path.
    let mut reply = String::new();
    UnixStream::connect(&socket).unwrap().read_to_string(&mut reply).unwrap();
    assert_eq!(reply, "!not of this session");
    // Nor is another agent.
    let mut other = f.session(Kind::Agent("claude"), &[]);
    assert_eq!(ask(&mut other, "", &socket), "!not of this session");
    // Nor a process of the session that was reparented away from it.
    let late = inside.dir().join("late");
    let line = format!(
        "(python3 -I -c 'import socket,time; time.sleep(0.2); s=socket.socket(socket.AF_UNIX); s.connect(\"{}\"); \
         print(s.makefile().read())' > {} &)",
        socket.display(),
        late.display()
    );
    inside.run(&line);
    until("the orphan's reply", || fs::read_to_string(&late).is_ok_and(|t| t.ends_with('\n')));
    assert_eq!(fs::read_to_string(&late).unwrap(), "!not of this session\n");
}

#[test]
fn an_agent_in_a_terminal_cannot_use_the_terminals_session() {
    let f = Fixture::new();
    let mut terminal = f.session(Kind::Terminal, &[]);
    proof(&mut terminal);
    let socket = f.socket();
    assert!(ask(&mut terminal, "", &socket).starts_with("kg1."));
    let claude = terminal.dir().join("claude");
    symlink("/usr/bin/bash", &claude).unwrap();
    let reply = ask(&mut terminal, &format!("{} -c '\"$@\"; :' claude", claude.display()), &socket);
    assert_eq!(reply, "!not of this session");
}

#[test]
fn the_helper_itself_refuses_a_non_private_folder() {
    let f = Fixture::new();
    let mut s = f.session(Kind::Agent("claude"), &[]);
    let agent: i32 = s.run("echo $$").stdout.trim().parse().unwrap();
    let stat = fs::read_to_string(format!("/proc/{agent}/stat")).unwrap();
    let start = stat.rsplit_once(')').unwrap().1.split_ascii_whitespace().nth(19).unwrap().to_owned();
    let open = s.dir().join("open");
    fs::DirBuilder::new().mode(0o755).create(&open).unwrap();
    fs::set_permissions(&open, fs::Permissions::from_mode(0o755)).unwrap();
    let status = std::process::Command::new(env!("CARGO_BIN_EXE_keygate-ssh"))
        .args(["helper", open.to_str().unwrap(), &agent.to_string(), &start])
        .status()
        .unwrap();
    assert!(status.success()); // parent exits 0 after fork; detached child must refuse and exit without binding
    std::thread::sleep(Duration::from_millis(150));
    assert_eq!(fs::read_dir(&open).unwrap().count(), 0);
}

#[test]
fn a_thread_cannot_use_another_threads_helper() {
    let f = Fixture::new();
    let mut s = f.session(Kind::Agent("codex"), &[("T3CODE_THREAD_ID", "one")]);
    proof(&mut s);
    let socket = f.socket();
    assert!(ask(&mut s, "", &socket).starts_with("kg1."));
    assert_eq!(ask(&mut s, "T3CODE_THREAD_ID=two", &socket), "!not of this thread");
}

#[test]
fn calls_that_start_at_once_get_one_helper_and_one_key() {
    let f = Fixture::new();
    for _ in 0..5 {
        let mut s = f.session(Kind::Agent("claude"), &[]);
        let ran = s.run(r#"for i in 1 2 3 4 5 6 7 8 9 10 11 12; do ( t=$("$SSH" host); echo "$t" ) & done; wait"#);
        let keys: BTreeSet<[u8; 32]> = ran.stdout.lines().map(|tag| common::read(tag).0).collect();
        assert_eq!(ran.stdout.lines().count(), 12);
        assert_eq!(keys.len(), 1);
        assert_eq!(f.helpers().len(), 1);
        s.end();
        until("the helper to leave", || f.helpers().is_empty());
    }
}

#[test]
fn the_helper_leaves_with_its_leader_and_takes_its_files() {
    let f = Fixture::new();
    let mut s = f.session(Kind::Agent("claude"), &[]);
    proof(&mut s);
    let helper = f.helpers()[0];
    assert_eq!(f.files().len(), 2);
    s.end();
    until("the helper to leave", || !running(helper));
    assert_eq!(f.files(), Vec::<std::path::PathBuf>::new());
}

/// `x=$(ssh.exe …)` waits for every holder of the pipe: a helper that kept one would hang it.
#[test]
fn the_helper_keeps_nothing_of_the_callers_open() {
    let f = Fixture::new();
    let mut s = f.session(Kind::Agent("claude"), &[]);
    // 3, 9 and 200 are copies of the pipe that the wrapper inherits.
    let ran = s.run(r#"timeout 5 bash -c 'x=$("$SSH" host 3>&1 9>&1 200>&1 2>&1); echo "$x"'"#);
    assert_eq!(ran.status, 0, "the pipe stayed open");
    common::read(ran.stdout.trim());
    assert_eq!(f.helpers().len(), 1);
    let helper = f.helpers()[0];
    let stat = fs::read_to_string(format!("/proc/{helper}/stat")).unwrap();
    let fields: Vec<i64> =
        stat.rsplit_once(')').unwrap().1.split_whitespace().skip(1).take(4).map(|n| n.parse().unwrap()).collect();
    let [ppid, pgrp, session, tty] = fields[..] else { panic!() };
    let comm = fs::read_to_string(format!("/proc/{ppid}/comm")).unwrap_or_default();
    assert!(comm == "systemd\n" || ppid == 1 || comm.starts_with("init"), "the helper is nobody's child here: {comm}");
    assert_eq!((pgrp, session, tty), (i64::from(helper), i64::from(helper), 0));
}

#[test]
fn a_killed_helper_is_replaced_and_its_leftovers_swept() {
    let f = Fixture::new();
    let mut s = f.session(Kind::Agent("claude"), &[]);
    let (first, _) = proof(&mut s);
    let helper = f.helpers()[0];
    signal(helper, "KILL");
    until("it to die", || !running(helper));
    assert_eq!(f.files().len(), 2, "a killed helper cannot tidy up");
    let (second, _) = proof(&mut s);
    assert_ne!(second, first);
    assert_eq!(f.helpers().len(), 1);

    // Its session ends without a helper left to clean: the next helper of another session does it.
    let helper = f.helpers()[0];
    signal(helper, "KILL");
    s.end();
    let mut other = f.session(Kind::Agent("claude"), &[]);
    proof(&mut other);
    assert_eq!(f.files().len(), 2);
}

#[test]
fn a_frozen_helper_costs_a_second_and_the_proof() {
    let f = Fixture::new();
    let mut s = f.session(Kind::Agent("claude"), &[]);
    proof(&mut s);
    let helper = f.helpers()[0];
    signal(helper, "STOP");
    let began = Instant::now();
    let ran = s.run(r#"KEYGATE_DEBUG=1 "$SSH" host"#);
    let took = began.elapsed();
    signal(helper, "KILL");
    assert_eq!((ran.stdout.as_str(), ran.status), ("none", 0));
    assert!(ran.stderr.contains("no answer in time"), "{}", ran.stderr);
    assert!(took > Duration::from_millis(900) && took < Duration::from_secs(3), "{took:?}");
}

/// Whatever sits on the socket, only something shaped like a proof goes onto the command line.
#[test]
fn a_reply_that_is_no_proof_is_not_passed_on() {
    let f = Fixture::new();
    let mut s = f.session(Kind::Agent("claude"), &[]);
    proof(&mut s);
    let socket = f.socket();
    signal(f.helpers()[0], "KILL");
    until("it to die", || f.helpers().is_empty());
    fs::remove_file(&socket).unwrap();
    let fake = UnixListener::bind(&socket).unwrap();
    for reply in ["x ProxyCommand=evil", "kg1.a b", &format!("kg1.{}", "a".repeat(400)), ""] {
        let n = s.send(r#""$SSH" host"#);
        fake.accept().unwrap().0.write_all(reply.as_bytes()).unwrap();
        assert_eq!(s.wait(n).stdout, "none", "{reply:?}");
    }
}

#[test]
fn the_runtime_folder_must_be_private_and_not_a_link() {
    let open = |mode| fs::Permissions::from_mode(mode);
    for case in ["base open", "folder open", "folder is a link", "relative"] {
        let f = Fixture::new();
        let target = f.root.join("elsewhere");
        fs::create_dir(&target).unwrap();
        fs::set_permissions(&target, open(0o700)).unwrap();
        let mut env = vec![];
        match case {
            "base open" => fs::set_permissions(&f.runtime, open(0o750)).unwrap(),
            "folder open" => {
                fs::create_dir(f.runtime.join("keygate")).unwrap();
                fs::set_permissions(f.runtime.join("keygate"), open(0o770)).unwrap();
            }
            "folder is a link" => symlink(&target, f.runtime.join("keygate")).unwrap(),
            // From the session's folder this leads to the good one.
            _ => env.push(("XDG_RUNTIME_DIR", "../r")),
        }
        let mut s = f.session(Kind::Agent("claude"), &env);
        let ran = s.run(r#""$SSH" host"#);
        assert_eq!((ran.stdout.as_str(), ran.status, ran.stderr.as_str()), ("none", 0, ""), "{case}");
        assert_eq!(f.helpers(), Vec::<i32>::new(), "{case}");
        if case == "relative" {
            assert!(!f.runtime.join("keygate").exists(), "a relative folder must not even be used");
        }
        assert_eq!(fs::read_dir(&target).unwrap().count(), 0, "{case}");
    }
}

#[test]
fn the_helper_cannot_be_read_and_leaves_no_core() {
    let f = Fixture::new();
    let mut s = f.session(Kind::Agent("claude"), &[]);
    // So that it is the helper that forbids core dumps.
    assert_eq!(s.run("ulimit -c unlimited").status, 0);
    proof(&mut s);
    let helper = f.helpers()[0];
    // All of these are open to this user for an ordinary process, whatever `ptrace_scope` says.
    for file in ["maps", "environ", "mem"] {
        let denied = fs::File::open(format!("/proc/{helper}/{file}")).and_then(|mut f| f.read(&mut [0; 1]));
        assert_eq!(denied.map_err(|e| e.kind()), Err(ErrorKind::PermissionDenied), "{file}");
    }
    for link in ["exe", "cwd", "fd/0"] {
        let denied = fs::read_link(format!("/proc/{helper}/{link}")).map_err(|e| e.kind());
        assert_eq!(denied, Err(ErrorKind::PermissionDenied), "{link}");
    }
    let limits = fs::read_to_string(format!("/proc/{helper}/limits")).unwrap();
    let core = limits.lines().find(|l| l.starts_with("Max core file size")).unwrap();
    assert_eq!(core.split_whitespace().skip(4).take(2).collect::<Vec<_>>(), ["0", "0"]);
    let status = fs::read_to_string(format!("/proc/{helper}/status")).unwrap();
    let locked = status.lines().find(|l| l.starts_with("VmLck")).unwrap();
    assert!(locked.split_whitespace().nth(1).unwrap() != "0", "{locked}");
}

#[test]
fn the_key_is_in_no_file() {
    let f = Fixture::new();
    let mut s = f.session(Kind::Agent("claude"), &[]);
    let (public, _) = proof(&mut s);
    let mut checked = 0;
    let mut folders = vec![f.root.clone()];
    while let Some(folder) = folders.pop() {
        for entry in fs::read_dir(folder).unwrap().map(Result::unwrap) {
            let kind = entry.file_type().unwrap();
            if kind.is_dir() {
                folders.push(entry.path());
            } else if kind.is_file() {
                // Any 32 bytes in a row that make the session's public key would be the key.
                let content = fs::read(entry.path()).unwrap();
                for seed in content.windows(32) {
                    assert_ne!(SigningKey::from_bytes(seed.try_into().unwrap()).verifying_key().to_bytes(), public);
                }
                checked += 1;
            }
        }
    }
    assert!(checked > 3, "{checked}");
    // The helper's own files are empty, so there is nothing in them at all.
    let lock = f.files().into_iter().find(|p| p.extension() == Some("lock".as_ref())).unwrap();
    assert_eq!(fs::metadata(lock).unwrap().len(), 0);
}

/// Started by hand for a process that is not what it says: another start time, as when a pid was used again.
#[test]
fn a_helper_does_not_start_for_a_leader_that_is_not_there() {
    let f = Fixture::new();
    let mut s = f.session(Kind::Agent("claude"), &[]);
    let pid: i32 = s.run("echo $$").stdout.trim().parse().unwrap();
    let stat = fs::read_to_string(format!("/proc/{pid}/stat")).unwrap();
    let start: u64 = stat.rsplit_once(')').unwrap().1.split_whitespace().nth(19).unwrap().parse().unwrap();
    let folder = f.runtime.join("keygate");
    fs::DirBuilder::new().mode(0o700).create(&folder).unwrap();
    let helper = |start: u64| {
        let mut command = std::process::Command::new(common::BINARY);
        command.arg("helper").arg(&folder).args([pid.to_string(), start.to_string()]);
        assert!(command.status().unwrap().success());
    };
    helper(start + 1);
    std::thread::sleep(Duration::from_millis(200));
    assert_eq!((f.helpers(), f.files()), (vec![], vec![]));
    helper(start);
    until("the socket", || f.files().len() == 2);
}
