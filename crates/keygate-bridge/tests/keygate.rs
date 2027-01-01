//! From a request of ssh's to a phone's answer and back: the real broker with a fake Hello, keygate's adapter, the bridge
//! as it runs in its own process (here on threads, with pipes), and a test phone over TLS on 127.0.0.1.

mod common;

#[path = "../../keygate-host/tests/common/mod.rs"]
mod broker;

use std::io::{PipeWriter, Read, Write};
use std::sync::mpsc::Receiver;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use broker::{Fake, Rig, login, record, signed, tag, temp};
use common::phone::Phone;
use keygate_core::agent::failure;
use keygate_core::machine::VaultTime;
use keygate_core::pairing::{self, Attempt};
use keygate_host::bridge::{Bridge, Child, Spawn, Timing};
use keygate_host::broker::{Clock, Job, Msg};
use keygate_host::files;
use keygate_wire::phone::{ClientMessage, Outcome, PairState, Refused, Request, ServerMessage};
use keygate_wire::qr::Qr;

const SOON: Duration = Duration::from_secs(10);
const HOUR: u32 = 3600;

/// The pipes of the running bridge; dropping them is its death.
type Running = Arc<Mutex<Option<PipeWriter>>>;
type Relay = Arc<Mutex<Option<PipeWriter>>>;

/// Runs the bridge's `run` on a thread for each start.
struct InProcess {
    port: u16,
    input: Running,
    output: Relay,
}

struct Shared(Arc<Mutex<Option<PipeWriter>>>);

impl Write for Shared {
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
        *self.input.lock().unwrap() = Some(to_child);
        *self.output.lock().unwrap() = Some(relay);
        let config = common::config(self.port);
        std::thread::spawn(move || keygate_bridge::run(config, input, child_writes));
        let mut into = Shared(self.output.clone());
        std::thread::spawn(move || {
            let mut bytes = [0; 4096];
            while let Ok(n @ 1..) = from_child.read(&mut bytes) {
                if into.write_all(&bytes[..n]).is_err() {
                    return;
                }
            }
        });
        let (running, out) = (self.input.clone(), self.output.clone());
        let kill = Box::new(move || {
            running.lock().unwrap().take();
            out.lock().unwrap().take();
        });
        Ok(Child { input: Box::new(Shared(self.input.clone())), output: Box::new(from_relay), kill })
    }
}

struct World {
    rig: Rig,
    dir: std::path::PathBuf,
    input: Running,
    output: Relay,
    conns: u64,
}

impl World {
    fn new(name: &str) -> World {
        let dir = temp(name);
        let records = vec![record(0), record(1)];
        records.iter().for_each(|r| files::save(&dir, r).unwrap());
        let (input, output) = (Running::default(), Relay::default());
        let spawn = InProcess { port: common::free_port(), input: input.clone(), output: output.clone() };
        let fake = Fake::default();
        let rig = Rig::in_folder(fake.clone(), dir.clone(), records);
        let folder = dir.clone();
        let timing = Timing { retry: Duration::from_millis(100), ..Timing::default() };
        let rig = rig.linked(|sender| Box::new(Bridge::start(spawn, folder, fake.clone(), sender.clone(), timing)));
        World { rig, dir, input, output, conns: 0 }
    }

    fn until<T>(&mut self, mut found: impl FnMut(&mut broker::World) -> Option<T>) -> T {
        let start = Instant::now();
        loop {
            if let Some(found) = self.rig.world(&mut found) {
                return found;
            }
            assert!(start.elapsed() < SOON, "did not happen");
            self.rig.receive(Duration::from_millis(10));
        }
    }

    /// Runs the phone's side while keygate goes on.
    fn during<T: Send>(&mut self, phone: impl FnOnce() -> T + Send) -> T {
        std::thread::scope(|scope| {
            let phone = scope.spawn(phone);
            while !phone.is_finished() {
                self.rig.receive(Duration::from_millis(5));
            }
            phone.join().unwrap()
        })
    }

    fn wall(&self) -> u64 {
        self.rig.fake.wall()
    }

    /// Unlocks the vault, then "Pair a phone", the scan, the comparison of the codes, Confirm and Hello.
    fn pair(&mut self) -> Phone {
        // No vault yet: a touch for each key, then the vault's.
        self.rig.send(Msg::Manage { ticket: 0, job: Job::Unlock { time: VaultTime::Hours20 } });
        (0..3).for_each(|_| self.rig.answer(None));
        self.rig.send(Msg::StartPairing);
        let text = self.until(|w| w.scans.last().cloned().flatten().and_then(|s| s.qr));
        let qr = Qr::parse(&text).unwrap();
        let mut phone = Phone::new(&qr);
        assert_eq!(self.during(|| phone.pair(&qr.secret, "Pixel")), Some(PairState::Waiting));
        let offer = self.until(|w| w.offers.last().cloned().flatten());
        let attempt = Attempt {
            secret: qr.secret.to_vec(),
            fingerprint: qr.fingerprint.to_vec(),
            address: keygate_wire::qr::format_endpoints(&qr.endpoints),
            approval: common::phone::point(phone.approval),
            connection: common::phone::connection_point(phone.connection),
            name: "Pixel".into(),
            unlock: None,
        };
        assert_eq!(offer.code, pairing::code(&attempt), "the two codes");
        self.rig.send(Msg::Manage { ticket: 0, job: Job::Pair { offer: offer.offer } });
        self.rig.answer(None);
        assert_eq!(self.during(|| phone.pair_status()), Some(PairState::Confirmed));
        phone
    }

    /// Locks the screen, so that requests go to the phone only.
    fn lock_screen(&mut self) {
        self.rig.world(|w| w.locked = true);
        self.rig.send(Msg::Lock);
    }

    fn login(&mut self, sid: u8) -> Receiver<Vec<u8>> {
        self.conns += 1;
        let proof = tag(0, sid, self.wall());
        self.rig.sign_login(self.conns, 0, 0, sid, Some(proof))
    }

    /// The requests the phone is given, once there are `count`.
    fn requests(&mut self, phone: &Phone, count: usize) -> Vec<Request> {
        let start = Instant::now();
        loop {
            let requests = self.during(|| phone.requests());
            if requests.len() == count {
                return requests;
            }
            assert!(start.elapsed() < SOON, "{} requests", requests.len());
            std::thread::sleep(Duration::from_millis(20));
        }
    }

    fn approve(&mut self, phone: &Phone, request: &Request, choice: u32) -> Option<Outcome> {
        let wall = self.wall();
        self.during(|| phone.approve(request, choice, wall))
    }

    fn deny(&mut self, phone: &Phone, request: &Request) -> Option<Outcome> {
        self.during(|| phone.deny(&request.id))
    }

    /// The bridge dies.
    fn kill_bridge(&mut self) {
        self.input.lock().unwrap().take();
        self.output.lock().unwrap().take();
    }
}

#[test]
fn a_phone_pairs_and_answers_requests() {
    let mut world = World::new("whole-answers");
    let phone = world.pair();
    world.lock_screen();

    let once = world.login(1);
    let request = world.requests(&phone, 1).remove(0);
    assert_eq!((request.command.as_str(), request.window), ("ssh.exe host", Some(HOUR)));
    assert_eq!(world.approve(&phone, &request, 0), Some(Outcome::Signed));
    assert!(signed(&once.try_recv().unwrap(), &login(0, 0, 1)));
    assert_eq!(world.approve(&phone, &request, 0), Some(Outcome::Gone));

    let denied = world.login(2);
    let request = world.requests(&phone, 1).remove(0);
    assert_eq!(world.deny(&phone, &request), Some(Outcome::Refused));
    assert_eq!(denied.try_recv().unwrap(), failure());

    let window = world.login(3);
    let request = world.requests(&phone, 1).remove(0);
    assert_eq!(world.approve(&phone, &request, HOUR), Some(Outcome::Signed));
    assert!(signed(&window.try_recv().unwrap(), &login(0, 0, 3)));
    assert!(signed(&world.login(4).try_recv().unwrap(), &login(0, 0, 4)), "no window");
}

#[test]
fn an_approval_that_is_not_the_phones_is_not_accepted_and_the_request_waits_on() {
    let mut world = World::new("whole-altered");
    let phone = world.pair();
    world.lock_screen();
    let answer = world.login(1);
    let request = world.requests(&phone, 1).remove(0);
    // Signed by another key, and signed for another time than it says.
    let forger = Phone { approval: 7, ..phone.clone() };
    assert_eq!(world.approve(&forger, &request, 0), Some(Outcome::NotAccepted));
    let wall = world.wall();
    let Ok(ClientMessage::Approve { id, signature, .. }) = phone.approval(&request, 0, wall) else { panic!() };
    let stretched = ClientMessage::Approve { id, choice: HOUR, signature };
    let reply = world.during(|| phone.ask(stretched));
    assert_eq!(reply, Some(ServerMessage::Result { outcome: Outcome::NotAccepted }));
    assert!(answer.try_recv().is_err());
    assert_eq!(world.approve(&phone, &request, 0), Some(Outcome::Signed));
}

#[test]
fn an_approval_for_a_key_whose_file_has_changed_is_not_accepted() {
    let mut world = World::new("whole-changed");
    let phone = world.pair();
    world.lock_screen();
    let answer = world.login(1);
    let request = world.requests(&phone, 1).remove(0);
    let mut changed = record(0);
    changed.settings.comment = "changed".into();
    files::save(&world.dir, &changed).unwrap();
    // The changed key is withdrawn from the vault, so the locked-screen request is refused rather than hanging unapprovable.
    assert_eq!(world.approve(&phone, &request, 0), Some(Outcome::Refused));
    assert_eq!(answer.try_recv().unwrap(), failure());
}

#[test]
fn a_refusal_because_the_vault_is_closed_is_on_the_phones_list() {
    let mut world = World::new("whole-closed");
    let phone = world.pair();
    world.rig.send(Msg::LockVault);
    world.lock_screen();
    assert_eq!(world.login(1).try_recv().unwrap(), failure());
    let start = Instant::now();
    let refused = loop {
        let Some(ServerMessage::State { refused, vault, keys, .. }) = world.during(|| phone.list()) else { panic!() };
        assert_eq!((vault.unlocked_seconds, keys.len(), keys[0].servers[0].name.as_str()), (None, 2, "server0"));
        if let Some(refused) = refused {
            break refused;
        }
        assert!(start.elapsed() < SOON);
    };
    assert!(matches!(refused, Refused { locked: true, .. }));
}

#[test]
fn a_bridge_that_dies_is_replaced_and_the_request_still_waits() {
    let mut world = World::new("whole-killed");
    let phone = world.pair();
    world.lock_screen();
    let answer = world.login(1);
    let before = world.requests(&phone, 1).remove(0);
    world.kill_bridge();
    let start = Instant::now();
    let after = loop {
        if let Some(request) = world.during(|| phone.requests()).pop() {
            break request;
        }
        assert!(start.elapsed() < SOON, "not back");
        std::thread::sleep(Duration::from_millis(50));
    };
    assert_eq!((&after.id, &after.nonce), (&before.id, &before.nonce));
    assert_eq!(world.approve(&phone, &after, 0), Some(Outcome::Signed));
    assert!(signed(&answer.try_recv().unwrap(), &login(0, 0, 1)));
}

#[test]
fn a_removed_phone_is_served_no_longer() {
    let mut world = World::new("whole-removed");
    let phone = world.pair();
    assert!(phone.list().is_some());
    world.rig.send(Msg::Manage { ticket: 0, job: Job::Unpair });
    world.rig.answer(None);
    let start = Instant::now();
    while phone.connect().is_some() {
        assert!(start.elapsed() < SOON, "still listening");
        std::thread::sleep(Duration::from_millis(50));
    }
}

/// Until the phone is told of this many requests, and whether something waits for the unlock.
fn told(world: &mut World, phone: &Phone, count: usize, unlock: bool) -> Vec<Request> {
    let start = Instant::now();
    loop {
        let Some(ServerMessage::State { requests, unlock_seconds, .. }) = world.during(|| phone.list()) else { panic!() };
        if requests.len() == count && unlock_seconds.is_some() == unlock {
            return requests;
        }
        assert!(start.elapsed() < SOON, "{} requests, unlock {unlock_seconds:?}", requests.len());
        std::thread::sleep(Duration::from_millis(20));
    }
}

fn unlock(world: &mut World) {
    world.rig.send(Msg::Manage { ticket: 0, job: Job::Unlock { time: VaultTime::Hours20 } });
    world.rig.answer(None);
}

#[test]
fn a_request_that_waits_for_the_unlock_is_asked_with_its_details_afterwards() {
    let mut world = World::new("whole-unlock");
    let phone = world.pair();
    world.rig.send(Msg::LockVault);
    let answer = world.login(1);
    told(&mut world, &phone, 0, true);
    unlock(&mut world);
    let request = told(&mut world, &phone, 1, false).remove(0);
    assert_eq!(request.command, "ssh.exe host");
    assert!(answer.try_recv().is_err(), "the unlock approves nothing");
    assert_eq!(world.approve(&phone, &request, 0), Some(Outcome::Signed));
    assert!(signed(&answer.try_recv().unwrap(), &login(0, 0, 1)));
}

#[test]
fn a_request_that_is_asked_again_takes_no_answer_to_the_old_ask() {
    let mut world = World::new("whole-again");
    let phone = world.pair();
    let answer = world.login(1);
    let old = world.requests(&phone, 1).remove(0);
    // The vault locks: the request leaves the phone and waits at the PC.
    world.rig.send(Msg::LockVault);
    told(&mut world, &phone, 0, true);
    assert_eq!(world.approve(&phone, &old, 0), Some(Outcome::Gone));
    unlock(&mut world);
    let new = told(&mut world, &phone, 1, false).remove(0);
    assert_ne!(new.id, old.id);
    assert_eq!(world.approve(&phone, &old, 0), Some(Outcome::Gone));
    assert_eq!(world.deny(&phone, &old), Some(Outcome::Gone));
    assert!(answer.try_recv().is_err());
    assert_eq!(world.approve(&phone, &new, 0), Some(Outcome::Signed));
    assert!(signed(&answer.try_recv().unwrap(), &login(0, 0, 1)));
}
