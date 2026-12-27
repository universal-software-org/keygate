mod common;

use std::io::{Cursor, Read, Write};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::{Receiver, channel};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use common::wire::{PUBLICKEY, bind, blob, sign_msg, signing_key, userauth};
use common::*;
use keygate_core::agent::{KeyId, failure, frame, identities, success};
use keygate_host::broker::*;
use keygate_host::client::*;

#[derive(Clone, Default)]
struct Pipe {
    input: Arc<Mutex<Cursor<Vec<u8>>>>,
    output: Arc<Mutex<Vec<u8>>>,
    gone: Arc<AtomicBool>,
}

impl Pipe {
    fn sending(messages: &[Vec<u8>]) -> Pipe {
        let bytes = messages.iter().flat_map(|m| frame(m)).collect();
        Pipe { input: Arc::new(Mutex::new(Cursor::new(bytes))), ..Pipe::default() }
    }
    fn output(&self) -> Vec<u8> {
        self.output.lock().unwrap().clone()
    }
}

impl Read for Pipe {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        self.input.lock().unwrap().read(buf)
    }
}

impl Write for Pipe {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        self.output.lock().unwrap().write(buf)
    }
    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

impl Peer for Pipe {
    fn alive(&mut self) -> bool {
        !self.gone.load(Ordering::SeqCst)
    }
}

fn client(conn: u64) -> Client {
    Client { conn, tag: Some(tag(0, conn as u8, WALL)), command: "ssh.exe host".into() }
}

/// The messages of a login with key `k` to server `h`, as `ssh.exe` sends them.
fn login_messages(k: u8, h: u8) -> Vec<Vec<u8>> {
    let sid = [k + 1; 32];
    let key = blob(&user_key(k));
    vec![vec![11], bind(&signing_key(20 + h), &sid, false), sign_msg(&key, &userauth(&sid, &key, PUBLICKEY, None))]
}

fn serve_on_a_thread(pipe: Pipe, conn: u64, broker: std::sync::mpsc::Sender<Msg>) -> std::thread::JoinHandle<()> {
    std::thread::spawn(move || {
        let list = identities(&[(KeyId::new(blob(&user_key(0))), "key 0")]);
        serve(&mut { pipe }, &client(conn), &Mutex::new(list), &broker)
    })
}

fn next_sign(receiver: &Receiver<Msg>) -> (u64, std::sync::mpsc::Sender<Vec<u8>>) {
    match receiver.recv_timeout(Duration::from_secs(5)).expect("nothing sent") {
        Msg::Sign { conn, request, tag, command, reply, .. } => {
            assert!(request.is_login() && request.server().is_some());
            assert!(tag.is_some() && command == "ssh.exe host");
            (conn, reply)
        }
        _ => panic!("not a sign request"),
    }
}

#[test]
fn lists_binds_and_passes_the_sign_request_on() {
    let pipe = Pipe::sending(&login_messages(0, 0));
    let (sender, receiver) = channel();
    let thread = serve_on_a_thread(pipe.clone(), 7, sender);
    let (conn, reply) = next_sign(&receiver);
    assert_eq!(conn, 7);
    reply.send(vec![42]).unwrap();
    thread.join().unwrap();
    let list = identities(&[(KeyId::new(blob(&user_key(0))), "key 0")]);
    assert_eq!(pipe.output(), [frame(&list), frame(&success()), frame(&[42])].concat());
    assert!(receiver.try_recv().is_err(), "a client that had its answer is not reported gone");
}

#[test]
fn the_phone_gets_the_accepted_bind_and_the_request_as_they_came() {
    let raw = |messages: &[Vec<u8>]| {
        let (sender, receiver) = channel();
        let thread = serve_on_a_thread(Pipe::sending(messages), 7, sender);
        let Ok(Msg::Sign { raw, reply, .. }) = receiver.recv_timeout(Duration::from_secs(5)) else { panic!("no request") };
        reply.send(vec![42]).unwrap();
        thread.join().unwrap();
        raw
    };
    let [list, bind, sign] = login_messages(0, 0).try_into().unwrap();
    let whole = Raw { bind: Some(bind.clone()), sign: sign.clone() };
    assert_eq!(raw(&[list, bind.clone(), sign.clone()]), whole);
    // A message that was refused, here one of no known type, is not taken for a bind.
    assert_eq!(raw(&[bind, vec![200], sign.clone()]), whole);
    assert_eq!(raw(&[vec![200], sign.clone()]), Raw { bind: None, sign });
}

#[test]
fn a_client_that_leaves_while_waiting_is_reported() {
    let pipe = Pipe::sending(&login_messages(0, 0));
    let (sender, receiver) = channel();
    let thread = serve_on_a_thread(pipe.clone(), 7, sender);
    let (_, _reply) = next_sign(&receiver);
    pipe.gone.store(true, Ordering::SeqCst);
    assert!(matches!(receiver.recv_timeout(Duration::from_secs(5)), Ok(Msg::Gone { conn: 7 })));
    thread.join().unwrap();
}

#[test]
fn a_message_too_large_or_empty_ends_the_connection() {
    for prefix in [[0, 4, 0, 1], [255, 255, 255, 255], [0, 0, 0, 0]] {
        let mut bytes = prefix.to_vec();
        bytes.extend(frame(&[11]));
        let pipe = Pipe { input: Arc::new(Mutex::new(Cursor::new(bytes))), ..Pipe::default() };
        let (sender, _receiver) = channel();
        serve(&mut pipe.clone(), &client(1), &Mutex::new(failure()), &sender);
        assert!(pipe.output().is_empty());
    }
}

#[test]
fn two_clients_at_once_through_the_running_broker() {
    let fake = Fake::default();
    let (sender, receiver) = channel();
    let dir = temp("two-clients");
    let mut broker =
        Broker::new(dir, vec![record(0), record(1)], Box::new(|| None), fake.clone(), fake.clone(), fake.clone(), sender.clone());
    // Unlocked first: with no key files here, one touch.
    broker.handle(Msg::Manage { ticket: 0, job: Job::Unlock { time: keygate_core::machine::VaultTime::Hour } });
    let (message, done) = fake.0.lock().unwrap().asked.pop().map(|(m, d)| (m, d.unwrap())).unwrap();
    done(Ok(hello_signature(&message).into()));
    broker.handle(receiver.recv().unwrap());
    let running = std::thread::spawn(move || broker.run(receiver));
    let wait_for = |what: &dyn Fn(&World) -> bool| {
        for _ in 0..500 {
            if what(&fake.0.lock().unwrap()) {
                return;
            }
            std::thread::sleep(Duration::from_millis(10));
        }
        panic!("never happened");
    };
    let pipes = [Pipe::sending(&login_messages(0, 0)), Pipe::sending(&login_messages(1, 1))];
    let threads: Vec<_> = pipes.iter().enumerate().map(|(n, p)| serve_on_a_thread(p.clone(), n as u64, sender.clone())).collect();
    for round in 0..2 {
        wait_for(&|w| w.shown.len() > round);
        let id = fake.0.lock().unwrap().shown[round].id;
        sender.send(Msg::Click { rows: vec![id], choice: Choice::Once }).ok();
        wait_for(&|w| w.asked.len() > round);
        let (message, done) = {
            let mut w = fake.0.lock().unwrap();
            let asked = &mut w.asked[round];
            (asked.0.clone(), asked.1.take().unwrap())
        };
        done(Ok(hello_signature(&message).into()));
    }
    threads.into_iter().for_each(|t| t.join().unwrap());
    for (n, pipe) in pipes.iter().enumerate() {
        let output = pipe.output();
        let sid = [n as u8 + 1; 32];
        let key = blob(&user_key(n as u8));
        let data = userauth(&sid, &key, PUBLICKEY, None);
        let signature = ed25519_dalek::Signature::from_bytes(output.last_chunk::<64>().unwrap());
        ed25519_dalek::Verifier::verify(&user_key(n as u8).verifying_key(), &data, &signature).unwrap();
    }
    sender.send(Msg::Quit).unwrap();
    running.join().unwrap();
}
