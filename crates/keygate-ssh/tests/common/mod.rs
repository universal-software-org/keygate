//! A throwaway folder with the wrapper's symlinks and a stub in place of the real programs.
#![allow(dead_code)]

pub mod session;

use std::fs;
use std::os::unix::fs::{DirBuilderExt, PermissionsExt, symlink};
use std::path::PathBuf;
use std::process::{Command, Output, Stdio};
use std::sync::atomic::{AtomicU32, Ordering};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

pub use session::{Kind, Session};

pub const BINARY: &str = env!("CARGO_BIN_EXE_keygate-ssh");
/// The stub prints the tag it was given, or `none`.
pub const PRINT_TAG: &str = r#"case "$2" in Tag=*) printf '%s' "${2#Tag=}";; *) printf none;; esac"#;

/// Only ever for processes a test started.
pub fn signal(pid: i32, name: &str) {
    let _ = Command::new("kill").args([format!("-{name}"), pid.to_string()]).stderr(Stdio::null()).status();
}

pub fn until(what: &str, mut ready: impl FnMut() -> bool) {
    let end = Instant::now() + Duration::from_secs(10);
    while !ready() {
        assert!(Instant::now() < end, "waited for {what}");
        std::thread::sleep(Duration::from_millis(5));
    }
}

/// The session's public key and the name it gives itself, from a tag as keygate checks it.
pub fn read(tag: &str) -> ([u8; 32], String) {
    let now = SystemTime::now().duration_since(UNIX_EPOCH).unwrap().as_secs();
    let proof = keygate_core::proof::verify(tag, now).unwrap_or_else(|e| panic!("{e:?}: {tag:?}"));
    (*proof.session().as_bytes(), proof.name().to_owned())
}

/// One call of the wrapper in a session.
pub fn proof(session: &mut Session) -> ([u8; 32], String) {
    let ran = session.run(r#""$SSH" git@host"#);
    assert_eq!((ran.status, ran.stderr.as_str()), (0, ""), "{}", ran.stdout);
    read(&ran.stdout)
}

/// Short, because a Unix socket path has about 100 bytes.
pub struct Fixture {
    pub root: PathBuf,
    pub bin: PathBuf,
    pub stubs: PathBuf,
    pub runtime: PathBuf,
}

impl Fixture {
    pub fn new() -> Fixture {
        static NEXT: AtomicU32 = AtomicU32::new(0);
        let work = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../.work/t").canonicalize_or_create();
        let root = work.join(format!("{}-{}", std::process::id(), NEXT.fetch_add(1, Ordering::Relaxed)));
        let _ = fs::remove_dir_all(&root);
        let (bin, stubs, runtime) = (root.join("b"), root.join("s"), root.join("r"));
        for dir in [&bin, &stubs, &runtime] {
            fs::DirBuilder::new().recursive(true).mode(0o700).create(dir).unwrap();
        }
        for name in ["ssh.exe", "scp.exe", "sftp.exe"] {
            symlink(BINARY, bin.join(name)).unwrap();
            // Says which program it is, then does what the test asks.
            let stub = stubs.join(name);
            fs::write(&stub, format!("#!/bin/sh\nSTUB_NAME={name}\neval \"$STUB\"\n")).unwrap();
            fs::set_permissions(&stub, fs::Permissions::from_mode(0o755)).unwrap();
        }
        Fixture { root, bin, stubs, runtime }
    }

    /// The wrapper with no runtime folder, so that there is no proof and no helper.
    pub fn plain(&self, name: &str, stub: &str) -> Command {
        let mut command = Command::new(self.bin.join(name));
        command.env("KEYGATE_SSH_DIR", &self.stubs).env("STUB", stub).env_remove("XDG_RUNTIME_DIR").env_remove("KEYGATE_DEBUG");
        command.stdin(Stdio::null());
        command
    }

    /// A session tree in which `"$SSH"` is the wrapper with this fixture's runtime folder, and the stub prints the proof.
    pub fn session(&self, kind: Kind, env: &[(&str, &str)]) -> Session {
        static NEXT: AtomicU32 = AtomicU32::new(0);
        let dir = self.root.join(format!("s{}", NEXT.fetch_add(1, Ordering::Relaxed)));
        let ssh = self.bin.join("ssh.exe");
        let mut all = vec![
            ("SSH", ssh.to_str().unwrap()),
            ("STUB", PRINT_TAG),
            ("KEYGATE_SSH_DIR", self.stubs.to_str().unwrap()),
            ("XDG_RUNTIME_DIR", self.runtime.to_str().unwrap()),
        ];
        all.extend_from_slice(env);
        Session::start(&dir, kind, &all)
    }

    /// The pids of the helpers that serve this fixture.
    pub fn helpers(&self) -> Vec<i32> {
        let folder = self.runtime.join("keygate");
        let wanted = [b"\0helper\0", folder.as_os_str().as_encoded_bytes()].concat();
        let found = fs::read_dir("/proc").unwrap().filter_map(|entry| entry.ok()?.file_name().to_str()?.parse().ok());
        found
            .filter(|pid: &i32| {
                let line = fs::read(format!("/proc/{pid}/cmdline")).unwrap_or_default();
                line.windows(wanted.len()).any(|w| w == wanted)
            })
            .collect()
    }

    /// Files in the runtime folder's `keygate` folder.
    pub fn files(&self) -> Vec<PathBuf> {
        let entries = fs::read_dir(self.runtime.join("keygate")).into_iter().flatten();
        let mut all: Vec<PathBuf> = entries.map(|e| e.unwrap().path()).collect();
        all.sort();
        all
    }

    pub fn socket(&self) -> PathBuf {
        let sockets: Vec<PathBuf> = self.files().into_iter().filter(|p| p.extension() == Some("sock".as_ref())).collect();
        assert_eq!(sockets.len(), 1, "{sockets:?}");
        sockets[0].clone()
    }
}

impl Drop for Fixture {
    fn drop(&mut self) {
        for pid in self.helpers() {
            signal(pid, "KILL");
        }
        if !std::thread::panicking() {
            let _ = fs::remove_dir_all(&self.root);
        }
    }
}

trait CanonicalOrCreate {
    fn canonicalize_or_create(self) -> PathBuf;
}

impl CanonicalOrCreate for PathBuf {
    fn canonicalize_or_create(self) -> PathBuf {
        fs::create_dir_all(&self).unwrap();
        self.canonicalize().unwrap()
    }
}

pub fn run(command: &mut Command) -> Output {
    command.output().unwrap()
}
