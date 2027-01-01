//! keygate's end of the pipes to the bridge, with the real broker and a bridge that is the test itself.

mod common;

use std::io::{PipeReader, PipeWriter, Write};
use std::sync::mpsc::{Receiver, Sender, channel};
use std::thread::JoinHandle;
use std::time::{Duration, Instant};

use common::*;
use keygate_core::machine::WindowTime;
use keygate_host::bridge::{Bridge, Child, Spawn, Timing};
use keygate_host::files;
use keygate_host::vault::{self, Entry, Vault};
use keygate_wire::ipc::{Ask, CERT_FILE, FromBridge, Reach, TOKEN_FILE, ToBridge};
use keygate_wire::{WireError, read_frame};
use zeroize::Zeroizing;

const SOON: Duration = Duration::from_secs(5);
/// Long enough to see that something does not happen.
const A_WHILE: Duration = Duration::from_millis(200);

/// The bridge's ends of one started child.
struct End {
    messages: Receiver<Result<ToBridge, WireError>>,
    /// Not read until [`End::reading`].
    input: Option<PipeReader>,
    output: Option<PipeWriter>,
    killed: Receiver<()>,
    sender: Sender<Result<ToBridge, WireError>>,
    reader: Option<JoinHandle<()>>,
}

impl End {
    fn reading(&mut self) {
        let Some(mut input) = self.input.take() else { return };
        let sender = self.sender.clone();
        self.reader = Some(std::thread::spawn(move || {
            while let Ok(Some(payload)) = read_frame(&mut input, keygate_wire::ipc::MAX_FRAME) {
                if sender.send(ToBridge::decode(&payload)).is_err() {
                    break;
                }
            }
        }));
    }
    fn next(&mut self) -> ToBridge {
        self.reading();
        self.messages.recv_timeout(SOON).expect("nothing from keygate").unwrap()
    }
    /// The next message that is `wanted`.
    fn until<T>(&mut self, wanted: impl Fn(ToBridge) -> Option<T>) -> T {
        loop {
            if let Some(found) = wanted(self.next()) {
                return found;
            }
        }
    }
    fn ask(&mut self) -> Ask {
        self.until(|m| match m {
            ToBridge::Ask(ask) => Some(ask),
            _ => None,
        })
    }
    fn say(&mut self, message: FromBridge) {
        let frame = message.encode().unwrap();
        self.output.as_mut().unwrap().write_all(&frame).unwrap();
    }
    fn killed(&self) {
        self.killed.recv_timeout(SOON).expect("not ended");
    }
}

struct Spawner(Sender<End>);

impl Spawn for Spawner {
    fn spawn(&mut self) -> std::io::Result<Child> {
        let (input, to_child) = std::io::pipe()?;
        let (from_child, output) = std::io::pipe()?;
        let (kill, killed) = channel();
        let (sender, messages) = channel();
        let end = End { messages, input: Some(input), output: Some(output), killed, sender, reader: None };
        self.0.send(end).map_err(|_| std::io::Error::other("the test is over"))?;
        let kill = Box::new(move || {
            let _ = kill.send(());
        });
        Ok(Child { input: Box::new(to_child), output: Box::new(from_child), kill })
    }
}

fn timing() -> Timing {
    Timing { retry: Duration::from_millis(20), longest: Duration::from_millis(160), ..Timing::default() }
}

struct Test {
    rig: Rig,
    ends: Receiver<End>,
    dir: std::path::PathBuf,
}

impl Test {
    /// A broker with a paired phone, or without one.
    fn new(name: &str, phone: bool, timing: Timing) -> Test {
        let dir = temp(name);
        let records = vec![record(0), record(1)];
        records.iter().for_each(|r| files::save(&dir, r).unwrap());
        if phone {
            let entry = |k: u8| {
                let public = user_key(k).verifying_key().to_bytes();
                let file_hash = vault::file_hash(&std::fs::read(files::key_path(&dir, &public)).unwrap());
                (Entry { public, file_hash }, Zeroizing::new(user_key(k).to_bytes()))
            };
            let challenge = [9; 32];
            let signature = hello_signature(&vault::hello_message(&challenge));
            let vault = Vault::seal(Some(paired_phone()), challenge, &[entry(0), entry(1)], &signature).unwrap();
            files::save_vault(&dir, &vault).unwrap();
        }
        let (spawner, ends) = channel();
        let fake = Fake::default();
        let rig = Rig::in_folder(fake.clone(), dir.clone(), records);
        let folder = dir.clone();
        let rig = rig.linked(|sender| Box::new(Bridge::start(Spawner(spawner), folder, fake.clone(), sender.clone(), timing)));
        Test { rig, ends, dir }
    }
    fn started(&self) -> End {
        self.ends.recv_timeout(SOON).expect("no bridge started")
    }
    fn unlock(&mut self) {
        self.rig.unlock(keygate_core::machine::VaultTime::Hours20);
    }
    /// Gives the broker what the bridge sent, until `done`.
    fn until(&mut self, done: impl Fn(&World) -> bool) {
        let start = Instant::now();
        while !self.rig.world(|w| done(w)) {
            assert!(start.elapsed() < SOON, "did not happen");
            self.rig.receive(Duration::from_millis(10));
        }
    }
    /// A request that is waiting, and what the bridge was told of it.
    fn waiting(&mut self, end: &mut End, sid: u8) -> (Receiver<Vec<u8>>, Ask) {
        let proof = tag(0, sid, keygate_host::broker::Clock::wall(&self.rig.fake));
        let answer = self.rig.sign_login(1, 0, 0, sid, Some(proof));
        let ask = end.ask();
        (answer, ask)
    }
}

#[test]
fn nothing_runs_without_a_phone_or_a_pairing() {
    let mut test = Test::new("bridge-idle", false, timing());
    let _answer = test.rig.sign_login(1, 0, 0, 1, None);
    assert!(test.ends.recv_timeout(A_WHILE).is_err());
}

#[test]
fn a_paired_phone_starts_the_bridge_and_it_is_told_what_there_is() {
    let test = Test::new("bridge-start", true, timing());
    let mut end = test.started();
    assert_eq!(end.next(), ToBridge::Start { dir: test.dir.to_str().unwrap().into() });
    let ToBridge::Phone(Some(phone)) = end.next() else { panic!("no phone") };
    assert_eq!((phone.pairing, phone.connection), (paired_phone().pairing, paired_phone().connection));
    let ToBridge::Keys(keys) = end.next() else { panic!("no keys") };
    assert_eq!(keys.iter().map(|k| k.name.as_str()).collect::<Vec<_>>(), ["key 0", "key 1"]);
    assert_eq!(keys[0].servers[0].name, "server0");
    assert_eq!(end.next(), ToBridge::Vault { open_secs: None, missing: 0 });
}

#[test]
fn a_request_that_waits_for_the_vault_asks_the_phone_to_unlock() {
    let mut test = Test::new("bridge-ask-unlock", true, timing());
    let mut end = test.started();
    let _answer = test.rig.sign_login(1, 0, 0, 1, None);
    end.until(|m| (m == ToBridge::AskUnlock).then_some(()));
}

#[test]
fn a_bridge_that_is_started_again_hears_whether_something_waits_for_the_unlock() {
    let mut test = Test::new("bridge-ask-again", true, timing());
    let mut end = test.started();
    let _answer = test.rig.sign_login(1, 0, 0, 1, None);
    end.until(|m| (m == ToBridge::AskUnlock).then_some(()));
    drop(end);
    let mut end = test.started();
    end.until(|m| (m == ToBridge::AskUnlock).then_some(()));
    test.rig.click(keygate_host::broker::Choice::Deny);
    end.until(|m| (m == ToBridge::UnlockOver).then_some(()));
    drop(end);
    let mut end = test.started();
    end.until(|m| matches!(m, ToBridge::Vault { .. }).then_some(()));
    // With the screen locked as well a request is refused, which comes after whatever the start says.
    test.rig.world(|w| w.locked = true);
    let _answer = test.rig.sign_login(2, 0, 0, 2, None);
    let next = end.until(|m| matches!(m, ToBridge::AskUnlock | ToBridge::NotInVault { .. }).then_some(m));
    assert!(matches!(next, ToBridge::NotInVault { .. }), "{next:?}");
}

#[test]
fn a_bridge_started_after_the_unlock_is_not_asked_for_it() {
    let mut test = Test::new("bridge-unlocked", true, timing());
    let mut end = test.started();
    let _answer = test.rig.sign_login(1, 0, 0, 1, None);
    end.until(|m| (m == ToBridge::AskUnlock).then_some(()));
    test.unlock();
    end.until(|m| matches!(m, ToBridge::Vault { open_secs: Some(_), .. }).then_some(()));
    drop(end);
    let mut end = test.started();
    let next = end.until(|m| matches!(m, ToBridge::AskUnlock | ToBridge::Ask(_)).then_some(m));
    assert!(matches!(next, ToBridge::Ask(_)), "{next:?}");
}

#[test]
fn requests_go_by_random_names_and_answers_find_their_row() {
    let mut test = Test::new("bridge-ids", true, timing());
    let mut end = test.started();
    test.unlock();
    let (first, a) = test.waiting(&mut end, 1);
    let (second, b) = test.waiting(&mut end, 2);
    assert_ne!(a.id, b.id);
    assert_eq!((a.window, a.left_ms > 0), (3600, true));
    // A name that was never given is nobody's.
    end.say(FromBridge::Deny { id: [0; 16] });
    end.say(FromBridge::Deny { id: b.id });
    test.until(|w| !w.closed.is_empty());
    assert!(first.try_recv().is_err());
    assert_eq!(second.try_recv().unwrap(), keygate_core::agent::failure());
    end.until(|m| (m == ToBridge::Closed { id: b.id, signed: false }).then_some(()));
    // A name that is gone is nobody's either.
    end.say(FromBridge::Deny { id: b.id });
    end.say(FromBridge::Deny { id: a.id });
    test.until(|w| w.closed.len() == 2);
    assert_eq!(first.try_recv().unwrap(), keygate_core::agent::failure());
}

#[test]
fn a_time_that_is_none_is_not_taken_for_once() {
    let mut test = Test::new("bridge-choice", true, timing());
    let mut end = test.started();
    test.unlock();
    let (_answer, ask) = test.waiting(&mut end, 1);
    end.say(FromBridge::Approve { id: ask.id, choice: 17, signature: vec![1; 70] });
    end.until(|m| (m == ToBridge::NotAccepted { id: ask.id }).then_some(()));
    assert!(!test.rig.receive(A_WHILE), "it reached the broker");
}

#[test]
fn an_approval_that_fails_a_check_is_told_to_the_bridge() {
    let mut test = Test::new("bridge-rejected", true, timing());
    let mut end = test.started();
    test.unlock();
    let (answer, ask) = test.waiting(&mut end, 1);
    end.say(FromBridge::Approve { id: ask.id, choice: WindowTime::Hour.duration().as_secs() as u32, signature: vec![1; 70] });
    assert!(test.rig.receive(SOON));
    end.until(|m| (m == ToBridge::NotAccepted { id: ask.id }).then_some(()));
    assert!(answer.try_recv().is_err());
}

#[test]
fn a_dead_bridge_is_started_again_and_told_what_still_waits() {
    let mut test = Test::new("bridge-restart", true, timing());
    let mut end = test.started();
    test.unlock();
    let (_first, a) = test.waiting(&mut end, 1);
    let (_second, b) = test.waiting(&mut end, 2);
    end.say(FromBridge::Deny { id: a.id });
    test.until(|w| !w.closed.is_empty());
    test.rig.world(|w| w.now += Duration::from_secs(10));
    end.output = None;
    let mut next = test.started();
    assert!(matches!(next.next(), ToBridge::Start { .. }));
    assert!(matches!(next.next(), ToBridge::Phone(Some(_))));
    assert!(matches!(next.next(), ToBridge::Keys(_)));
    assert!(matches!(next.next(), ToBridge::Vault { open_secs: Some(_), .. }));
    let again = next.ask();
    assert_eq!((again.id, again.nonce, &again.sign), (b.id, b.nonce, &b.sign));
    assert_eq!(again.left_ms, b.left_ms - 10_000);
    next.say(FromBridge::Deny { id: b.id });
    test.until(|w| w.closed.len() == 2);
}

#[test]
fn the_wait_before_a_restart_grows() {
    let timing = Timing { retry: Duration::from_millis(50), longest: Duration::from_millis(400), ..timing() };
    let test = Test::new("bridge-backoff", true, timing);
    drop(test.started());
    let start = Instant::now();
    // 50 + 100 + 200
    (0..3).for_each(|_| drop(test.started()));
    assert!(start.elapsed() >= Duration::from_millis(350), "{:?}", start.elapsed());
}

#[test]
fn a_bridge_that_does_not_read_holds_nothing_up_and_is_replaced() {
    let mut test = Test::new("bridge-silent", true, timing());
    let end = test.started();
    test.unlock();
    let start = Instant::now();
    for _ in 0..2000 {
        let _answer = test.rig.sign_login(1, 0, 0, 1, None);
        test.rig.click(keygate_host::broker::Choice::Deny);
    }
    assert!(start.elapsed() < Duration::from_secs(20), "the broker waited");
    end.killed();
    drop(end);
    test.started().next();
}

#[test]
fn a_bridge_that_floods_is_slowed_down() {
    let timing = Timing { burst: 10, per_second: 20, ..timing() };
    let mut test = Test::new("bridge-flood", true, timing);
    let mut end = test.started();
    end.reading();
    let mut output = end.output.take().unwrap();
    let writer = std::thread::spawn(move || {
        let frame = FromBridge::Push { ready: false }.encode().unwrap();
        (0..2000).try_for_each(|_| output.write_all(&frame))
    });
    let start = Instant::now();
    let mut heard = 0;
    while start.elapsed() < Duration::from_secs(1) {
        heard += usize::from(test.rig.receive(Duration::from_millis(10)));
    }
    assert!((10..=40).contains(&heard), "{heard}");
    drop(test);
    drop(writer);
}

#[test]
fn a_bridge_that_breaks_the_protocol_is_ended() {
    for garbage in [&b"\0\0\0\x02\x01\xee"[..], b"\xff\xff\xff\xff"] {
        let test = Test::new("bridge-garbage", true, timing());
        let mut end = test.started();
        end.output.as_mut().unwrap().write_all(garbage).unwrap();
        end.killed();
        test.started();
    }
}

#[test]
fn a_pairing_runs_the_bridge_and_its_end_stops_it() {
    let mut test = Test::new("bridge-pairing", false, timing());
    test.unlock();
    std::fs::write(test.dir.join(CERT_FILE), "old").unwrap();
    test.rig.send(keygate_host::broker::Msg::StartPairing);
    let mut end = test.started();
    let secret = end.until(|m| match m {
        ToBridge::StartPairing { secret, left_ms } => Some((secret, left_ms)),
        _ => None,
    });
    assert_eq!(secret.1, 120_000);
    end.say(FromBridge::Listening {
        fingerprint: [1; 32],
        address: "100.64.0.1:7390".into(),
        reach: Reach::Ready,
        transports: vec![keygate_wire::ipc::Transport::Tailscale],
        hints: Vec::new(),
    });
    test.until(|w| w.scans.last().is_some_and(|s| s.as_ref().is_some_and(|s| s.qr.is_some())));
    test.rig.send(keygate_host::broker::Msg::CancelPairing);
    end.until(|m| (m == ToBridge::EndPairing).then_some(()));
    end.killed();
    assert!(!test.dir.join(CERT_FILE).exists());
    assert!(test.ends.recv_timeout(A_WHILE).is_err(), "started again");
}

#[test]
fn a_phone_that_had_scanned_has_time_to_hear_that_it_was_refused() {
    let timing = Timing { linger: Duration::from_millis(500), ..timing() };
    let mut test = Test::new("bridge-linger", false, timing);
    test.unlock();
    test.rig.send(keygate_host::broker::Msg::StartPairing);
    let mut end = test.started();
    let attempt = keygate_host::pairing::Attempt {
        secret: vec![0; 32],
        fingerprint: vec![1; 32],
        address: "100.64.0.1:7390".into(),
        approval: point(5).to_vec(),
        connection: point(6).to_vec(),
        name: "Pixel".into(),
        unlock: None,
    };
    end.say(FromBridge::Pair(attempt));
    assert!(test.rig.receive(SOON));
    test.rig.send(keygate_host::broker::Msg::CancelPairing);
    end.until(|m| (m == ToBridge::EndPairing).then_some(()));
    assert!(end.killed.recv_timeout(A_WHILE).is_err(), "ended at once");
    end.killed();
}

#[test]
fn removing_the_phone_stops_the_bridge_and_deletes_its_files() {
    let mut test = Test::new("bridge-removed", true, timing());
    let mut end = test.started();
    end.reading();
    [CERT_FILE, TOKEN_FILE].iter().for_each(|f| std::fs::write(test.dir.join(f), "x").unwrap());
    test.rig.send(keygate_host::broker::Msg::Manage { ticket: 0, job: keygate_host::broker::Job::Unpair });
    test.rig.answer(None);
    end.until(|m| (m == ToBridge::Phone(None)).then_some(()));
    end.killed();
    assert!(!test.dir.join(CERT_FILE).exists() && !test.dir.join(TOKEN_FILE).exists());
}

#[test]
fn the_bridge_ends_with_keygate() {
    let test = Test::new("bridge-quit", true, timing());
    let mut end = test.started();
    end.reading();
    drop(test.rig);
    end.killed();
}

#[test]
fn a_bridge_that_was_replaced_is_not_heard_any_more() {
    let mut test = Test::new("replaced", true, timing());
    let mut old = test.started();
    test.unlock();
    let answer = test.rig.sign_login(1, 0, 0, 1, None);
    let id = old.ask().id;
    // It stops listening, which keygate notices at the next message, but goes on talking.
    old.messages = channel().1;
    old.input = None;
    let mut new = loop {
        let _other = test.rig.sign_login(2, 1, 1, 2, None);
        if let Ok(end) = test.ends.recv_timeout(A_WHILE) {
            break end;
        }
    };
    assert_eq!(new.ask().id, id);
    old.say(FromBridge::Deny { id });
    let start = Instant::now();
    while start.elapsed() < A_WHILE {
        test.rig.receive(Duration::from_millis(10));
    }
    assert!(answer.try_recv().is_err(), "the old bridge still counts");
    new.say(FromBridge::Deny { id });
    test.until(|w| !w.phone_closed.is_empty() || !w.closed.is_empty());
    assert!(answer.try_recv().is_ok());
}
