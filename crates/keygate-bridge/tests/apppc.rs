//! A PC in miniature for trying the Android app on an emulator: the real broker with a fake Hello, the real bridge (on
//! threads, listening on 127.0.0.1) and `ssh` logins made up on demand. Commands come on stdin, one a line; what happens
//! is printed. A test only so that it may use the fakes of the tests; it is ignored and runs until `quit`:
//! `KEYGATE_APP_PC=FOLDER:PORT cargo test -p keygate-bridge --test apppc -- --ignored --nocapture`. It gives the
//! emulator's name for this host as its address.

#![allow(dead_code)]

#[path = "../../keygate-host/tests/common/mod.rs"]
mod broker;
mod common;

use std::io::{BufRead, PipeWriter, Read, Write};
use std::net::Ipv4Addr;
use std::sync::mpsc::{Receiver, channel};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use broker::wire::*;
use broker::{Fake, hello_signature, messages, tag, user_key};
use keygate_core::machine::{VaultTime, WindowTime};
use keygate_host::bridge::{Bridge, Child, Spawn, Timing};
use keygate_host::broker::*;
use keygate_host::store::*;
use keygate_host::vault::PairedPhone;
use keygate_wire::qr::Qr;

/// Real time: the phone judges a session proof by its own clock.
#[derive(Clone, Copy)]
struct Real(Instant);

impl Clock for Real {
    fn now(&self) -> Duration {
        self.0.elapsed() + Duration::from_secs(1)
    }
    fn wall(&self) -> u64 {
        SystemTime::now().duration_since(UNIX_EPOCH).unwrap().as_secs()
    }
}

/// The address under which an Android emulator reaches its host's 127.0.0.1, where the bridge listens. It goes into the
/// QR code and so into the pairing code: the app must be given the code as it is.
const EMULATORS_HOST: Ipv4Addr = Ipv4Addr::new(10, 0, 2, 2);

/// Runs the bridge's `run` on a thread for each start.
struct InProcess(u16);

struct Pipe(Arc<Mutex<Option<PipeWriter>>>);

impl Write for Pipe {
    fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
        match &mut *self.0.lock().unwrap() {
            Some(pipe) => pipe.write(bytes),
            None => Err(std::io::ErrorKind::BrokenPipe.into()),
        }
    }
    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

impl Spawn for InProcess {
    fn spawn(&mut self) -> std::io::Result<Child> {
        let (input, to_child) = std::io::pipe()?;
        let (mut from_child, child_writes) = std::io::pipe()?;
        let (from_relay, relay) = std::io::pipe()?;
        let (to_child, relay) = (Arc::new(Mutex::new(Some(to_child))), Arc::new(Mutex::new(Some(relay))));
        let mut config = common::config(self.0);
        config.limits = keygate_bridge::Limits::default();
        config.network =
            Box::new(common::Tailnet { address: Arc::new(Mutex::new(Some(EMULATORS_HOST))), ..common::Tailnet::default() });
        std::thread::spawn(move || keygate_bridge::run(config, input, child_writes));
        let mut into = Pipe(relay.clone());
        std::thread::spawn(move || {
            let mut bytes = [0; 4096];
            while let Ok(n @ 1..) = from_child.read(&mut bytes) {
                if into.write_all(&bytes[..n]).is_err() {
                    return;
                }
            }
        });
        let (running, out) = (to_child.clone(), relay);
        let kill = Box::new(move || {
            running.lock().unwrap().take();
            out.lock().unwrap().take();
        });
        Ok(Child { input: Box::new(Pipe(to_child)), output: Box::new(from_relay), kill })
    }
}

/// What a bridge that lies would change in a request.
#[derive(Clone, Copy, PartialEq)]
enum Tamper {
    Nothing,
    /// The data to sign is for another connection.
    Session,
    Forwarded,
    /// The phone signs for another request than keygate's.
    Nonce,
}

struct Liar(Box<dyn PhoneLink>, Arc<Mutex<Tamper>>);

impl PhoneLink for Liar {
    fn ask(&self, mut ask: PhoneAsk) -> bool {
        let kind = *self.1.lock().unwrap();
        let sid = ask.bind.as_ref().map(|_| [99; 32]).unwrap_or([0; 32]);
        match kind {
            Tamper::Nothing => {}
            Tamper::Session => {
                let key = blob(&user_key(0));
                ask.sign = sign_msg(&key, &userauth(&sid, &key, PUBLICKEY, None));
            }
            // The flag is the last byte of a session-bind message.
            Tamper::Forwarded => ask.bind.iter_mut().for_each(|b| *b.last_mut().unwrap() = 1),
            Tamper::Nonce => ask.nonce[0] ^= 1,
        }
        self.0.ask(ask)
    }
    fn paired(&self, phone: Option<&PairedPhone>) {
        self.0.paired(phone);
    }
    fn warm_offer(&self, offer: Option<keygate_wire::ipc::WarmOffer>) {
        self.0.warm_offer(offer);
    }
    fn closed(&self, id: keygate_core::machine::RequestId, signed: bool) {
        self.0.closed(id, signed);
    }
    fn not_accepted(&self, id: keygate_core::machine::RequestId) {
        self.0.not_accepted(id);
    }
    fn ask_unlock(&self) {
        self.0.ask_unlock();
    }
    fn unlock_over(&self) {
        self.0.unlock_over();
    }
    fn not_in_vault(&self, key: [u8; 32], locked: bool) {
        self.0.not_in_vault(key, locked);
    }
    fn keys(&self, keys: &[KeyView]) {
        self.0.keys(keys);
    }
    fn vault(&self, until: Option<Duration>, missing: usize) {
        self.0.vault(until, missing);
    }
    fn start_pairing(&self, secret: [u8; 32], until: Duration) {
        self.0.start_pairing(secret, until);
    }
    fn end_pairing(&self) {
        self.0.end_pairing();
    }
}

fn server(h: u8) -> Vec<u8> {
    blob(&signing_key(20 + h))
}

/// Key `k` as `github` or `tower`, pinned to the server of its number.
fn named_record(k: u8, name: &str, server_name: &str) -> Record {
    let challenge = [k; 32];
    let settings = Settings {
        comment: name.into(),
        time: WindowTime::Hour,
        end_on_lock: false,
        shared: false,
        pinned: vec![Pinned { name: server_name.into(), key: server(k) }],
    };
    Record::seal(&user_key(k).to_bytes(), settings, challenge, &hello_signature(&hello_message(&challenge))).unwrap()
}

struct Pc {
    broker: Broker<Fake, Fake, Real>,
    fake: Fake,
    clock: Real,
    tamper: Arc<Mutex<Tamper>>,
    waiting: Vec<(u8, Receiver<Vec<u8>>)>,
    logins: u8,
    scan: Option<String>,
    offer: Option<u64>,
    logged: usize,
}

impl Pc {
    /// Answers every Hello, and says what has happened.
    fn settle(&mut self) {
        loop {
            let next = {
                let mut world = self.fake.0.lock().unwrap();
                world.asked.iter_mut().find_map(|(m, d)| d.take().map(|d| (m.clone(), d)))
            };
            let Some((message, done)) = next else { break };
            done(Ok(hello_signature(&message).into()));
        }
        let (scan, offer, log) = {
            let world = self.fake.0.lock().unwrap();
            let scan = world.scans.last().cloned().flatten().and_then(|s| s.qr);
            (scan, world.offers.last().cloned().flatten(), world.log[self.logged..].to_vec())
        };
        if scan != self.scan {
            if let Some(qr) = &scan {
                assert!(Qr::parse(qr).is_some());
                println!("qr {qr}");
            }
            self.scan = scan;
        }
        if offer.as_ref().map(|o| o.offer) != self.offer {
            if let Some(o) = &offer {
                println!("code {} name {}", o.code, o.name);
            }
            self.offer = offer.map(|o| o.offer);
        }
        let news = std::mem::take(&mut self.fake.0.lock().unwrap().news);
        for (_, news) in news {
            if let News::Failed(why) = news {
                println!("failed {why}");
            }
        }
        for entry in log {
            println!("log {} | {} | {}", entry.result, entry.key, entry.server);
            self.logged += 1;
        }
        self.waiting.retain(|(n, answer)| match answer.try_recv() {
            Ok(reply) => {
                println!("login {n} {}", if reply.len() > 1 { "signed" } else { "failure" });
                false
            }
            Err(_) => true,
        });
    }

    fn login(&mut self, k: u8, h: u8, proof: bool, session: u8) {
        self.logins += 1;
        let n = self.logins;
        let (request, raw) = messages(k, h, n);
        let tag = proof.then(|| tag(session, n, self.clock.wall()));
        let (reply, answer) = channel();
        let command = format!("ssh.exe git@{} git-upload-pack 'example/repo.git'", if h == 0 { "github.com" } else { "tower" });
        self.broker.handle(Msg::Sign { conn: n.into(), request, raw, tag, command, reply });
        self.waiting.push((n, answer));
        println!("login {n} asked");
    }

    fn command(&mut self, line: &str) {
        let words: Vec<&str> = line.split_whitespace().collect();
        let number = |i: usize| words.get(i).and_then(|w| w.parse::<u8>().ok()).unwrap_or(0);
        let manage = |job| Msg::Manage { ticket: 0, job };
        let msg = match words.first().copied().unwrap_or("") {
            "pair" => Msg::StartPairing,
            "confirm" => manage(Job::Pair { offer: self.offer.unwrap_or(0) }),
            "refuse" => Msg::RefusePairing { offer: self.offer.unwrap_or(0) },
            "unlock" => manage(Job::Unlock { time: VaultTime::Hours20 }),
            "lockvault" => Msg::LockVault,
            "unpair" => manage(Job::Unpair),
            "rename" => {
                let form = Form {
                    name: words.get(1).copied().unwrap_or("renamed").into(),
                    time: WindowTime::Hour,
                    end_on_lock: false,
                    shared: false,
                    servers: vec![server(0)],
                };
                manage(Job::Edit { key: user_key(0).verifying_key().to_bytes(), form })
            }
            // share KEY yes|no
            "share" => {
                let k = number(1);
                let shared = match words.get(2).copied() {
                    Some("yes") => true,
                    Some("no") => false,
                    _ => return println!("usage: share KEY yes|no"),
                };
                let name = if k == 0 { "github" } else { "tower" };
                let form =
                    Form { name: name.into(), time: WindowTime::Hour, end_on_lock: false, shared, servers: vec![server(k)] };
                manage(Job::Edit { key: user_key(k).verifying_key().to_bytes(), form })
            }
            // login [key] [server] [noproof|session]
            "login" => {
                let (proof, session) = match words.get(3).copied() {
                    Some("noproof") => (false, 0),
                    Some(s) => (true, s.parse::<u8>().unwrap_or(0)),
                    None => (true, 0),
                };
                return self.login(number(1), number(2), proof, session);
            }
            "tamper" => {
                *self.tamper.lock().unwrap() = match words.get(1).copied() {
                    Some("session") => Tamper::Session,
                    Some("forwarded") => Tamper::Forwarded,
                    Some("nonce") => Tamper::Nonce,
                    _ => Tamper::Nothing,
                };
                return println!("ok");
            }
            _ => return println!("unknown command"),
        };
        self.broker.handle(msg);
        println!("ok {line}");
    }
}

#[test]
#[ignore = "serves the Android app until told to quit"]
fn serve_the_app() {
    let given = std::env::var("KEYGATE_APP_PC").expect("KEYGATE_APP_PC=FOLDER:PORT");
    let (folder, port) = given.rsplit_once(':').expect("FOLDER:PORT");
    let dir = std::path::PathBuf::from(folder);
    std::fs::create_dir_all(&dir).unwrap();
    let records = vec![named_record(0, "github", "github.com"), named_record(1, "tower", "tower")];
    records.iter().for_each(|r| keygate_host::files::save(&dir, r).unwrap());

    let (sender, receiver) = channel();
    let fake = Fake::default();
    let clock = Real(Instant::now());
    let known_hosts: KnownHosts = Box::new(|| None);
    let broker = Broker::new(dir.clone(), records, known_hosts, fake.clone(), fake.clone(), clock, sender.clone());
    let spawn = InProcess(port.parse().unwrap());
    let timing = Timing { retry: Duration::from_millis(200), ..Timing::default() };
    let bridge = Bridge::start(spawn, dir, clock, sender, timing);
    let tamper = Arc::new(Mutex::new(Tamper::Nothing));
    let broker = broker.with_phone(Box::new(Liar(Box::new(bridge), tamper.clone())));
    let (waiting, logins, scan, offer, logged) = (vec![], 0, None, None, 0);
    let mut pc = Pc { broker, fake, clock, tamper, waiting, logins, scan, offer, logged };

    let (lines, commands) = channel();
    std::thread::spawn(move || {
        for line in std::io::stdin().lock().lines().map_while(Result::ok) {
            if lines.send(line).is_err() {
                return;
            }
        }
    });
    println!("ready");
    loop {
        match commands.try_recv() {
            Ok(line) if line == "quit" => return,
            Ok(line) => pc.command(&line),
            Err(_) => {}
        }
        match receiver.recv_timeout(Duration::from_millis(100)) {
            Ok(msg) => pc.broker.handle(msg),
            Err(_) => pc.broker.handle(Msg::Tick),
        }
        pc.settle();
    }
}
