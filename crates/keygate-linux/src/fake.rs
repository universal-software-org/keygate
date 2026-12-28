//! Test stand-ins for FIDO2, screen lock, and UI approvals. Compiled only with `--features fake-hello`.

use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

use keygate_host::broker::{Hello, HelloDone, HelloError, HelloRequest};
use sha2::{Digest, Sha256};

use crate::lock::SessionLock;
use crate::ui::{Controller, parse_decision};

pub struct FakeHello {
    pub dir: PathBuf,
}

struct Request {
    cancelled: Arc<AtomicBool>,
    dir: PathBuf,
}

fn note(dir: &Path, file: &str, line: &str) {
    if let Ok(mut f) = std::fs::OpenOptions::new().append(true).create(true).open(dir.join(file)) {
        let _ = f.write_all(format!("{line}\n").as_bytes());
    }
}

impl HelloRequest for Request {
    fn cancel(&self) {
        note(&self.dir, "fake-hello.log", "cancelled");
        self.cancelled.store(true, Ordering::SeqCst);
    }
}

impl Hello for FakeHello {
    fn sign(&self, message: Vec<u8>, done: HelloDone) -> Box<dyn HelloRequest> {
        let plan = std::fs::read_to_string(self.dir.join("fake-hello.txt")).unwrap_or_default();
        let cancelled = Arc::new(AtomicBool::new(false));
        let request = Request { cancelled: cancelled.clone(), dir: self.dir.clone() };
        let dir = self.dir.clone();
        note(&dir, "fake-hello.log", "asked");
        std::thread::spawn(move || {
            let mut words = plan.split_whitespace();
            let approve = match words.next() {
                Some("deny") => false,
                Some("delay") => {
                    std::thread::sleep(Duration::from_millis(words.next().and_then(|w| w.parse().ok()).unwrap_or(500)));
                    true
                }
                Some("hang") => loop {
                    if cancelled.load(Ordering::SeqCst) {
                        break false;
                    }
                    std::thread::sleep(Duration::from_millis(25));
                },
                _ => true,
            };
            note(&dir, "fake-hello.log", if approve { "approved" } else { "refused" });
            let signature = Sha256::digest([b"keygate fake hello".as_slice(), &message].concat()).to_vec();
            done(if approve { Ok(signature.into()) } else { Err(HelloError::Cancelled) });
        });
        Box::new(request)
    }
}

pub struct FakeScreen {
    pub dir: PathBuf,
}

impl SessionLock for FakeScreen {
    fn is_locked(&self) -> bool {
        match std::fs::read_to_string(self.dir.join("fake-screen.txt")).ok().as_deref().map(str::trim) {
            Some("unlocked") => false,
            _ => true,
        }
    }
}

/// Polls `<dir>/fake-ui.in` and dispatches `once`/`window`/`deny` decisions through `Controller`.
pub fn start_fake_ui(dir: PathBuf, controller: Controller) {
    std::thread::spawn(move || {
        let path = dir.join("fake-ui.in");
        loop {
            std::thread::sleep(Duration::from_millis(25));
            let Ok(text) = std::fs::read_to_string(&path) else { continue };
            let _ = std::fs::remove_file(&path);
            for line in text.lines() {
                let words: Vec<&str> = line.split_whitespace().collect();
                match words.as_slice() {
                    ["unlock"] => {
                        let _ = controller.unlock(keygate_core::machine::VaultTime::Hour);
                    }
                    ["unlock", t] => {
                        let vt = match *t {
                            "4h" => keygate_core::machine::VaultTime::Hours4,
                            "8h" => keygate_core::machine::VaultTime::Hours8,
                            "20h" => keygate_core::machine::VaultTime::Hours20,
                            _ => keygate_core::machine::VaultTime::Hour,
                        };
                        let _ = controller.unlock(vt);
                    }
                    ["lock"] => {
                        let _ = controller.lock_vault();
                    }
                    _ => {
                        if let Some((number, choice)) = parse_decision(line) {
                            let ok = controller.decide(number, choice);
                            note(&dir, "fake-ui.log", &format!("decide {number} {}", if ok { "sent" } else { "ignored" }));
                        }
                    }
                }
            }
        }
    });
}

pub fn event_logger(dir: PathBuf) -> crate::ui::EventHook {
    Arc::new(move |line: &str| note(&dir, "fake-ui.log", line))
}
