//! Integration tests for keygate-unix: private socket dir enforcement, SSH agent framing over Unix sockets,
//! peer disconnect detection, connection cap, and native session proof minting.

#![cfg(unix)]

use std::collections::BTreeMap;
use std::fs;
use std::io::{Read, Write};
use std::os::unix::fs::{DirBuilderExt, PermissionsExt};
use std::os::unix::net::UnixStream;
use std::path::PathBuf;
use std::sync::mpsc::channel;
use std::sync::{Arc, Mutex};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use keygate_core::agent::{KeyId, frame, frame_len, identities};
use keygate_core::proof;
use keygate_host::broker::Msg;
use keygate_unix::session::{ProcessInfo, SessionStore, Stat};
use keygate_unix::socket::{MAX_CONNECTIONS, Server, ensure_private_dir};
use keygate_unix::sys;

fn temp_dir(name: &str) -> PathBuf {
    let dir = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join(format!("../../.work/t/unix-{name}-{}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    dir
}

struct FakeProc {
    stats: BTreeMap<i32, Stat>,
    argvs: BTreeMap<i32, Vec<String>>,
    threads: BTreeMap<i32, String>,
}

impl ProcessInfo for FakeProc {
    fn stat(&self, pid: i32) -> Option<Stat> {
        self.stats.get(&pid).cloned()
    }
    fn argv(&self, pid: i32) -> Vec<String> {
        self.argvs.get(&pid).cloned().unwrap_or_default()
    }
    fn thread_of(&self, pid: i32) -> Option<String> {
        self.threads.get(&pid).cloned()
    }
    fn cwd_name(&self, _pid: i32) -> Option<String> {
        Some("repo".into())
    }
}

#[test]
fn non_private_socket_dir_is_refused() {
    let dir = temp_dir("open-dir");
    fs::DirBuilder::new().recursive(true).mode(0o755).create(&dir).unwrap();
    fs::set_permissions(&dir, fs::Permissions::from_mode(0o755)).unwrap();
    assert!(ensure_private_dir(&dir).is_err());
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn session_store_mints_distinct_single_use_proofs_per_session_and_rejects_other_uid() {
    let mut proc = FakeProc { stats: BTreeMap::new(), argvs: BTreeMap::new(), threads: BTreeMap::new() };
    proc.stats.insert(10, Stat { pid: 10, comm: "claude".into(), ppid: 1, session: 10, tty: 0, start: 100 });
    proc.stats.insert(20, Stat { pid: 20, comm: "ssh".into(), ppid: 10, session: 10, tty: 0, start: 200 });
    proc.argvs.insert(10, vec!["claude".into()]);
    proc.argvs.insert(20, vec!["ssh".into(), "git@github.com".into()]);
    proc.threads.insert(10, "mcp:11111111-2222-3333-4444-555555555555".into());

    let store = SessionStore::new(Box::new(proc));
    let wall = SystemTime::now().duration_since(UNIX_EPOCH).unwrap().as_secs();

    // Wrong UID is rejected.
    let (tag, _) = store.identify(20, sys::uid().wrapping_add(1), None);
    assert!(tag.is_none());

    // Valid UID mints verifiable single-use proofs with the same session public key.
    let (t1, cmd) = store.identify(20, sys::uid(), None);
    let (t2, _) = store.identify(20, sys::uid(), None);
    assert_eq!(cmd, "ssh git@github.com");
    let p1 = proof::verify(t1.as_deref().unwrap(), wall).unwrap();
    let p2 = proof::verify(t2.as_deref().unwrap(), wall).unwrap();
    assert_eq!(p1.session(), p2.session());
    assert_ne!(p1.nonce(), p2.nonce());
    assert_eq!(p1.name(), "claude T3 11111111");
}

#[test]
fn unix_socket_server_lists_identities_and_enforces_mode_and_connection_cap() {
    let dir = temp_dir("server");
    let key = KeyId::new(b"\0\0\0\x0bssh-ed25519\0\0\0\x2012345678901234567890123456789012".to_vec());
    let ids = Arc::new(Mutex::new(identities(&[(key, "test-key")])));
    let (tx, _rx) = channel::<Msg>();
    let sessions = Arc::new(SessionStore::default());
    let server = Server::start(&dir, "agent.sock", ids, tx, sessions).unwrap();

    // Check 0o700 dir and 0o600 socket permissions.
    assert_eq!(fs::metadata(&dir).unwrap().permissions().mode() & 0o777, 0o700);
    assert_eq!(fs::metadata(server.path()).unwrap().permissions().mode() & 0o777, 0o600);

    // Send SSH_AGENTC_REQUEST_IDENTITIES (11) and verify reply.
    let mut client = UnixStream::connect(server.path()).unwrap();
    client.set_read_timeout(Some(Duration::from_secs(2))).unwrap();
    client.write_all(&frame(&[11])).unwrap();
    let mut prefix = [0u8; 4];
    client.read_exact(&mut prefix).unwrap();
    let len = frame_len(prefix).unwrap();
    let mut reply = vec![0u8; len];
    client.read_exact(&mut reply).unwrap();
    assert_eq!(reply[0], 12); // SSH_AGENT_IDENTITIES_ANSWER
    assert!(reply.windows(8).any(|w| w == b"test-key"));

    // Hold MAX_CONNECTIONS sockets open; the next connection is dropped by the cap.
    let mut held = vec![client];
    for _ in 1..MAX_CONNECTIONS {
        held.push(UnixStream::connect(server.path()).unwrap());
    }
    // Give the accept loop a moment to accept all MAX_CONNECTIONS.
    std::thread::sleep(Duration::from_millis(80));
    let mut extra = UnixStream::connect(server.path()).unwrap();
    extra.set_read_timeout(Some(Duration::from_millis(500))).unwrap();
    let _ = extra.write_all(&frame(&[11]));
    let mut buf = [0u8; 4];
    assert!(extra.read_exact(&mut buf).is_err(), "connection past MAX_CONNECTIONS must not be served");

    drop(held);
    drop(server);
    assert!(!dir.join("agent.sock").exists());
    let _ = fs::remove_dir_all(&dir);
}
