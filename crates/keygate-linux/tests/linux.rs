use std::os::unix::fs::PermissionsExt;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::mpsc::channel;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use keygate_core::agent::{Connection, Incoming, KeyId};
use keygate_core::machine::{KeyPolicy, Machine, WindowTime};
use keygate_host::broker::{Choice, Desktop, Hello, HelloError, Msg, RowView, Server};
use keygate_linux::fido2::{Fido2Gate, Fido2Runner, parse_assert_hmac_output, parse_make_credential_output};
use keygate_linux::lock::{SessionLock, parse_logind_properties};
use keygate_linux::ui::{LinuxDesktop, parse_decision};
use sha2::{Digest, Sha256};
use zeroize::Zeroizing;

struct MockLock(bool);
impl SessionLock for MockLock {
    fn is_locked(&self) -> bool {
        self.0
    }
}

struct MockFido2 {
    make_calls: AtomicUsize,
    hang: AtomicBool,
    secret_key: [u8; 32],
}

impl Fido2Runner for MockFido2 {
    fn devices(&self) -> Result<Vec<String>, String> {
        Ok(vec!["/dev/hidraw99".into()])
    }

    fn make_credential(&self, _device: &str, _rp_id: &str, user_id: &[u8; 32]) -> Result<Vec<u8>, String> {
        self.make_calls.fetch_add(1, Ordering::SeqCst);
        Ok(Sha256::digest([b"cred".as_slice(), user_id].concat()).to_vec())
    }

    fn assert_hmac_secret(
        &self,
        _device: &str,
        _rp_id: &str,
        cred_id: &[u8],
        _client_data_hash: &[u8; 32],
        salt: &[u8; 32],
        cancelled: Arc<AtomicBool>,
    ) -> Result<Zeroizing<Vec<u8>>, HelloError> {
        if self.hang.load(Ordering::Acquire) {
            while !cancelled.load(Ordering::Acquire) {
                std::thread::sleep(Duration::from_millis(10));
            }
            return Err(HelloError::Cancelled);
        }
        let out = Sha256::digest([self.secret_key.as_slice(), cred_id, salt].concat()).to_vec();
        Ok(Zeroizing::new(out))
    }
}

fn temp_dir(tag: &str) -> std::path::PathBuf {
    let dir = std::env::temp_dir().join(format!("keygate-linux-test-{tag}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o700)).unwrap();
    dir
}

#[test]
fn logind_lock_parser_fails_closed() {
    assert!(!parse_logind_properties("LockedHint=no\nActive=yes\n"));
    assert!(parse_logind_properties("LockedHint=yes\nActive=yes\n"));
    assert!(parse_logind_properties("LockedHint=no\nActive=no\n"));
    assert!(parse_logind_properties("LockedHint=no\n"));
    assert!(parse_logind_properties("Active=yes\n"));
    assert!(parse_logind_properties(""));
    assert!(parse_logind_properties("unexpected output"));
}

#[test]
fn fido2_parsers_validate_output_shape() {
    let cred_out = "cdh\nrp\nfmt\nauth\nAQIDBA==\natt\n";
    assert_eq!(parse_make_credential_output(cred_out).unwrap(), vec![1, 2, 3, 4]);
    assert!(parse_make_credential_output("short\noutput\n").is_err());

    let secret_b64 = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=";
    let assert_out = format!("cdh\nrp\nauth\nsig\n{secret_b64}\n");
    assert_eq!(parse_assert_hmac_output(&assert_out).unwrap().as_slice(), &[0u8; 32]);
    assert!(parse_assert_hmac_output("cdh\nrp\nauth\nsig\nAQID\n").is_none());
}

#[test]
fn fido2_gate_creates_0600_cred_and_is_deterministic_and_cancellable() {
    let dir = temp_dir("fido2");
    let runner = Arc::new(MockFido2 { make_calls: AtomicUsize::new(0), hang: AtomicBool::new(false), secret_key: [7u8; 32] });
    let gate = Fido2Gate::with_runner(dir.clone(), runner.clone());

    gate.create_credential().unwrap();
    gate.create_credential().unwrap();
    assert_eq!(runner.make_calls.load(Ordering::SeqCst), 1, "must not recreate existing credential");

    let mode = std::fs::metadata(gate.cred_path()).unwrap().permissions().mode() & 0o777;
    assert_eq!(mode, 0o600);

    let sign_once = |msg: &[u8]| {
        let (tx, rx) = channel();
        let _req = gate.sign(
            msg.to_vec(),
            Box::new(move |r| {
                let _ = tx.send(r);
            }),
        );
        rx.recv_timeout(Duration::from_secs(2)).unwrap().unwrap()
    };
    let a1 = sign_once(b"challenge-A");
    let a2 = sign_once(b"challenge-A");
    let b1 = sign_once(b"challenge-B");
    assert_eq!(a1.as_slice(), a2.as_slice());
    assert_ne!(a1.as_slice(), b1.as_slice());

    runner.hang.store(true, Ordering::Release);
    let (tx, rx) = channel();
    let req = gate.sign(
        b"challenge-C".to_vec(),
        Box::new(move |r| {
            let _ = tx.send(r);
        }),
    );
    std::thread::sleep(Duration::from_millis(30));
    req.cancel();
    assert_eq!(rx.recv_timeout(Duration::from_secs(2)).unwrap(), Err(HelloError::Cancelled));

    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn desktop_enforces_500ms_guard_on_approvals_but_allows_immediate_deny() {
    let (tx, rx) = channel::<Msg>();
    let events = Arc::new(Mutex::new(Vec::<String>::new()));
    let events_clone = events.clone();
    let (desktop, controller) = LinuxDesktop::new(
        tx,
        Arc::new(MockLock(false)),
        false,
        Some(Arc::new(move |line: &str| {
            events_clone.lock().unwrap().push(line.to_owned());
        })),
    );

    // Obtain two real opaque RequestIds from the state machine
    let key = KeyId::new(vec![1, 2, 3]);
    let mut policies = std::collections::BTreeMap::new();
    policies.insert(key.clone(), KeyPolicy { pinned: vec![], time: WindowTime::Hour, end_on_lock: false, shared: false });
    let mut machine = Machine::new(policies, Duration::ZERO, false);
    let mut msg = vec![13u8]; // SSH_AGENTC_SIGN_REQUEST
    msg.extend_from_slice(&(key.blob().len() as u32).to_be_bytes());
    msg.extend_from_slice(key.blob());
    msg.extend_from_slice(&4u32.to_be_bytes());
    msg.extend_from_slice(b"data");
    msg.extend_from_slice(&0u32.to_be_bytes());
    let mut conn = Connection::new();
    let Incoming::Sign(req) = conn.handle(&msg) else { panic!("expected Sign") };
    let (id1, _) = machine.arrive(Duration::from_secs(1), 1, req.clone(), None, [1u8; 32]);
    let (id2, _) = machine.arrive(Duration::from_secs(2), 2, req, None, [2u8; 32]);

    let row = |id| RowView {
        id,
        key: "work".into(),
        server: Server::Pinned("prod".into()),
        session: Some("bash [01020304]".into()),
        command: "ssh prod".into(),
        window: Some(WindowTime::Hour),
        shared: false,
        until: Duration::from_secs(60),
    };

    desktop.show_row(row(id1));
    desktop.managed(1, keygate_host::broker::News::Failed("no security key found".into()));
    {
        let got = events.lock().unwrap();
        assert!(got.iter().any(|l| l.contains("show 1 work prod (pinned)")), "got: {got:?}");
        assert!(got.iter().any(|l| l.contains("failed no security key found")), "got: {got:?}");
    }
    assert!(!controller.decide(1, Choice::Once), "approval before 500 ms must be ignored");
    assert!(controller.decide(1, Choice::Deny), "deny must work immediately");
    assert!(matches!(rx.try_recv(), Ok(Msg::Click { choice: Choice::Deny, .. })));

    desktop.show_row(row(id2));
    std::thread::sleep(Duration::from_millis(520));
    assert!(controller.decide(2, Choice::Once), "approval after 500 ms must succeed");
    assert!(matches!(rx.try_recv(), Ok(Msg::Click { choice: Choice::Once, .. })));

    assert_eq!(parse_decision("once 7"), Some((7, Choice::Once)));
    assert_eq!(parse_decision("window 3 1h"), Some((3, Choice::Window(WindowTime::Hour))));
    assert_eq!(parse_decision("deny 9"), Some((9, Choice::Deny)));
    assert_eq!(parse_decision("bogus"), None);
}
