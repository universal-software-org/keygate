//! A stand-in for Windows Hello. Compiled only with the `fake-hello` feature, for tests of the built program.
//!
//! `fake-hello.txt` in the test folder says what the next request does: `approve`, `deny`, `delay <ms>` (then approve)
//! or `hang`. What happened is added to `fake-hello.log`. (`fake-screen.txt` is the screen's stand-in, see `mod.rs`.)
//!
//! And a stand-in for the way to the phone: what would go to it is added to `fake-phone.log`, and a command put in
//! `fake-phone.in` is taken as coming from it. Binary fields are in hex:
//! `pair SECRET FINGERPRINT ADDRESS APPROVAL-KEY CONNECTION-KEY NAME`, `approve N SECONDS SIGNATURE` (0 is Once) and
//! `deny N`, where `N` is the number of an `ask` line. "Pair a phone" writes a `pairing SECRET FINGERPRINT ADDRESS` line,
//! which is what a phone would read from the QR code.

use std::io::Write;
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::Sender;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use keygate_core::machine::{RequestId, WindowTime};
use keygate_win::broker::{FromPhone, Hello, HelloDone, HelloError, HelloRequest, KeyView, Msg, PhoneAsk, PhoneLink};
use keygate_win::pairing::Attempt;
use keygate_win::vault::PairedPhone;
use keygate_wire::ipc::Reach;
use sha2::{Digest, Sha256};

pub struct FakeHello {
    pub dir: PathBuf,
}

struct Request {
    cancelled: Arc<AtomicBool>,
    dir: PathBuf,
}

fn note(dir: &std::path::Path, what: &str) {
    if let Ok(mut file) = std::fs::OpenOptions::new().append(true).create(true).open(dir.join("fake-hello.log")) {
        // One write, as two threads can be here at once.
        let _ = file.write_all(format!("{what}\n").as_bytes());
    }
}

impl HelloRequest for Request {
    fn cancel(&self) {
        note(&self.dir, "cancelled");
        self.cancelled.store(true, Ordering::SeqCst);
    }
}

impl Hello for FakeHello {
    fn sign(&self, message: Vec<u8>, done: HelloDone) -> Box<dyn HelloRequest> {
        let plan = std::fs::read_to_string(self.dir.join("fake-hello.txt")).unwrap_or_default();
        let cancelled = Arc::new(AtomicBool::new(false));
        let request = Request { cancelled: cancelled.clone(), dir: self.dir.clone() };
        let dir = self.dir.clone();
        note(&dir, "asked");
        std::thread::spawn(move || {
            let mut words = plan.split_whitespace();
            let approve = match words.next() {
                Some("deny") => false,
                Some("delay") => {
                    std::thread::sleep(Duration::from_millis(words.next().and_then(|w| w.parse().ok()).unwrap_or(1000)));
                    true
                }
                Some("hang") => loop {
                    if cancelled.load(Ordering::SeqCst) {
                        break false;
                    }
                    std::thread::sleep(Duration::from_millis(50));
                },
                _ => true,
            };
            note(&dir, if approve { "approved" } else { "refused" });
            let signature = Sha256::digest([b"keygate fake hello".as_slice(), &message].concat()).to_vec();
            done(if approve { Ok(signature.into()) } else { Err(HelloError::Cancelled) });
        });
        Box::new(request)
    }
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

fn unhex(text: &str) -> Option<Vec<u8>> {
    let byte = |i| u8::from_str_radix(text.get(i..i + 2)?, 16).ok();
    (0..text.len()).step_by(2).map(byte).collect()
}

/// The rows asked about, numbered in order.
type Asked = Arc<Mutex<Vec<RequestId>>>;

pub struct FakePhone {
    sender: Sender<Msg>,
    dir: PathBuf,
    asked: Asked,
}

impl FakePhone {
    pub fn start(dir: PathBuf, sender: Sender<Msg>) -> FakePhone {
        let asked = Asked::default();
        let (folder, rows, to_broker) = (dir.clone(), asked.clone(), sender.clone());
        std::thread::spawn(move || {
            let file = folder.join("fake-phone.in");
            loop {
                std::thread::sleep(Duration::from_millis(50));
                let Ok(line) = std::fs::read_to_string(&file) else { continue };
                let _ = std::fs::remove_file(&file);
                let from = understand(&line, &rows);
                if from.is_none_or(|from| to_broker.send(Msg::Phone(from)).is_err()) {
                    return;
                }
            }
        });
        FakePhone { sender, dir, asked }
    }

    fn write(&self, line: &str) {
        if let Ok(mut file) = std::fs::OpenOptions::new().append(true).create(true).open(self.dir.join("fake-phone.log")) {
            let _ = file.write_all(format!("{line}\n").as_bytes());
        }
    }

    fn numbered(&self, id: RequestId) -> String {
        let asked = self.asked.lock().unwrap_or_else(|e| e.into_inner());
        asked.iter().position(|&r| r == id).map_or_else(|| "?".into(), |n| n.to_string())
    }
}

fn understand(line: &str, rows: &Asked) -> Option<FromPhone> {
    let words: Vec<&str> = line.split_whitespace().collect();
    let row = |n: &str| rows.lock().unwrap_or_else(|e| e.into_inner()).get(n.parse::<usize>().ok()?).copied();
    Some(match words.as_slice() {
        ["pair", secret, fingerprint, address, approval, connection, name] => FromPhone::Pair(Attempt {
            secret: unhex(secret)?,
            fingerprint: unhex(fingerprint)?,
            address: (*address).into(),
            approval: unhex(approval)?,
            connection: unhex(connection)?,
            name: (*name).into(),
            unlock: None,
        }),
        ["approve", n, seconds, signature] => {
            let seconds: u64 = seconds.parse().ok()?;
            let choice = WindowTime::ALL.into_iter().find(|t| t.duration().as_secs() == seconds);
            FromPhone::Approve { row: row(n)?, choice, signature: unhex(signature)? }
        }
        ["deny", n] => FromPhone::Deny { row: row(n)? },
        _ => return None,
    })
}

impl PhoneLink for FakePhone {
    fn paired(&self, phone: Option<&PairedPhone>) {
        self.write(&format!("paired {}", phone.map_or("none", |p| &p.name)));
    }
    fn warm_offer(&self, _: Option<keygate_wire::ipc::WarmOffer>) {}
    fn ask(&self, ask: PhoneAsk) -> bool {
        let number = {
            let mut asked = self.asked.lock().unwrap_or_else(|e| e.into_inner());
            asked.push(ask.id);
            asked.len() - 1
        };
        let or = |text: String| if text.is_empty() { "-".into() } else { text };
        self.write(&format!(
            "ask {number} {} {} {} {} {} {}",
            hex(&ask.pairing),
            hex(&ask.nonce),
            or(ask.bind.as_deref().map(hex).unwrap_or_default()),
            hex(&ask.sign),
            or(ask.proof.unwrap_or_default()),
            if ask.shared { "shared" } else { "-" },
        ));
        true
    }
    fn closed(&self, id: RequestId, signed: bool) {
        let how = if signed { "signed" } else { "refused" };
        self.write(&format!("closed {} {how}", self.numbered(id)));
    }
    fn not_accepted(&self, id: RequestId) {
        self.write(&format!("not-accepted {}", self.numbered(id)));
    }
    fn ask_unlock(&self) {
        self.write("ask-unlock");
    }
    fn unlock_over(&self) {
        self.write("unlock-over");
    }
    fn keys(&self, _: &[KeyView]) {}
    fn vault(&self, _: Option<Duration>, _: usize) {}
    fn start_pairing(&self, secret: [u8; 32], _: Duration) {
        let (fingerprint, address) = ([2; 32], "100.64.0.1:4000");
        self.write(&format!("pairing {} {} {address}", hex(&secret), hex(&fingerprint)));
        let listening = FromPhone::Listening {
            fingerprint,
            address: address.into(),
            reach: Reach::Ready,
            transports: vec![keygate_wire::ipc::Transport::Lan],
            hints: Vec::new(),
        };
        let _ = self.sender.send(Msg::Phone(listening));
    }
    fn end_pairing(&self) {
        self.write("pairing-ended");
    }
    fn not_in_vault(&self, _: [u8; 32], locked: bool) {
        self.write(&format!("missing locked={locked}"));
    }
}
