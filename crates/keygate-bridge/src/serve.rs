//! The listener, and one connection of the phone.
//!
//! Everything arrives from 127.0.0.1, as `tailscale serve` forwards it, so no device can be told from another by its
//! address. Instead: only a few connections that have not proven anything are kept, the oldest giving way to a new one, so
//! that a crowd cannot keep the phone out; every connection has one deadline for all of it; and once failures pile up, each
//! is answered late. A success is never made to wait.

use std::collections::VecDeque;
use std::io::{self, Read, Write};
use std::net::{Ipv4Addr, Shutdown, TcpListener, TcpStream};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use keygate_wire::ipc::{Attempt, FromBridge, MAX_NAME};
use keygate_wire::phone::*;
use keygate_wire::read_frame;
use ring::signature::{ECDSA_P256_SHA256_ASN1, UnparsedPublicKey};
use rustls::{ServerConnection, StreamOwned};

use crate::state::{Candidate, Shared, State};

/// Connections that have not proven who they are.
const STRANGERS: usize = 8;
/// Connections of the phone.
const PHONES: usize = 4;
/// What one connection may ask after it has.
const REQUESTS: usize = 8;
/// Failures in a minute after which each is answered late, and how many may be waiting for that.
const FREE_FAILURES: usize = 5;
const LATE: usize = 8;
const MINUTE: Duration = Duration::from_secs(60);

struct Slot {
    id: u64,
    stream: Arc<TcpStream>,
    proven: bool,
}

#[derive(Default)]
struct Table {
    next: u64,
    /// Oldest first.
    slots: VecDeque<Slot>,
    failures: VecDeque<Instant>,
    late: usize,
}

impl Table {
    /// Closes the oldest of its kind until there is room for one more.
    fn make_room(&mut self, proven: bool) {
        let limit = if proven { PHONES } else { STRANGERS };
        while self.slots.iter().filter(|s| s.proven == proven).count() >= limit {
            let Some(at) = self.slots.iter().position(|s| s.proven == proven) else { return };
            if let Some(slot) = self.slots.remove(at) {
                let _ = slot.stream.shutdown(Shutdown::Both);
            }
        }
    }
}

#[derive(Default)]
pub struct Connections(Mutex<Table>);

impl Connections {
    fn table(&self) -> std::sync::MutexGuard<'_, Table> {
        self.0.lock().unwrap_or_else(|e| e.into_inner())
    }

    fn add(&self, stream: Arc<TcpStream>) -> u64 {
        let mut table = self.table();
        table.make_room(false);
        table.next += 1;
        let id = table.next;
        table.slots.push_back(Slot { id, stream, proven: false });
        id
    }

    fn proven(&self, id: u64) {
        let mut table = self.table();
        table.make_room(true);
        if let Some(slot) = table.slots.iter_mut().find(|s| s.id == id) {
            slot.proven = true;
        }
    }

    fn remove(&self, id: u64) {
        self.table().slots.retain(|s| s.id != id);
    }

    pub fn close_all(&self) {
        for slot in self.table().slots.drain(..) {
            let _ = slot.stream.shutdown(Shutdown::Both);
        }
    }

    /// Counts a failure, and keeps the one who made it waiting if there were many.
    fn failed(&self, penalty: Duration) {
        let now = Instant::now();
        let wait = {
            let mut table = self.table();
            while table.failures.front().is_some_and(|&at| now >= at + MINUTE) {
                table.failures.pop_front();
            }
            table.failures.push_back(now);
            let many = table.failures.len() > FREE_FAILURES;
            if table.failures.len() > FREE_FAILURES + 1 {
                table.failures.pop_front();
            }
            let wait = many && table.late < LATE;
            table.late += usize::from(wait);
            wait
        };
        if wait {
            std::thread::sleep(penalty);
            self.table().late -= 1;
        }
    }
}

/// A stream that every read and write must finish with before one deadline.
struct Timed {
    stream: Arc<TcpStream>,
    until: Instant,
}

impl Timed {
    fn left(&self) -> io::Result<Duration> {
        let left = self.until.saturating_duration_since(Instant::now());
        if left.is_zero() { Err(io::ErrorKind::TimedOut.into()) } else { Ok(left) }
    }
}

impl Read for Timed {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        self.stream.set_read_timeout(Some(self.left()?))?;
        (&*self.stream).read(buf)
    }
}

impl Write for Timed {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        self.stream.set_write_timeout(Some(self.left()?))?;
        (&*self.stream).write(buf)
    }
    fn flush(&mut self) -> io::Result<()> {
        (&*self.stream).flush()
    }
}

type Tls = StreamOwned<ServerConnection, Timed>;

/// Accepts until the bridge stops. `listener`: `None` while the port is taken, which is tried again.
pub fn listen(shared: &Arc<Shared>, mut listener: Option<TcpListener>, port: u16) {
    while !shared.stopping() {
        let Some(bound) = listener.take().or_else(|| TcpListener::bind((Ipv4Addr::LOCALHOST, port)).ok()) else {
            shared.sleep(shared.limits.tick);
            continue;
        };
        shared.state().port = bound.local_addr().ok().map(|a| a.port());
        shared.poke();
        for stream in bound.incoming() {
            if shared.stopping() {
                return;
            }
            let Ok(stream) = stream else { continue };
            let stream = Arc::new(stream);
            let id = shared.connections.add(stream.clone());
            let shared_by = shared.clone();
            let thread = std::thread::Builder::new().spawn(move || {
                connection(&shared_by, id, stream);
                shared_by.connections.remove(id);
            });
            if thread.is_err() {
                shared.connections.remove(id);
            }
        }
    }
}

fn connection(shared: &Shared, id: u64, stream: Arc<TcpStream>) {
    let until = Instant::now() + shared.limits.connection;
    let Some(identity) = shared.state().identity.clone() else { return };
    let Ok(server) = ServerConnection::new(identity.tls) else { return };
    let mut tls = StreamOwned::new(server, Timed { stream, until });
    converse(shared, id, &mut tls, &identity.fingerprint);
    tls.conn.send_close_notify();
    let _ = tls.flush();
    let _ = tls.sock.stream.shutdown(Shutdown::Both);
}

fn send(tls: &mut Tls, message: &ServerMessage) -> bool {
    let Ok(frame) = encode(message) else { return false };
    tls.write_all(&frame).and_then(|()| tls.flush()).is_ok()
}

/// The next message of the phone. A broken one is told so; after that, as after none at all, the connection ends.
fn receive(tls: &mut Tls) -> Option<ClientMessage> {
    let payload = read_frame(tls, MAX_CLIENT).ok()??;
    let message = decode(&payload).ok();
    if message.is_none() {
        send(tls, &ServerMessage::Error { error: ErrorCode::Bad });
    }
    message
}

fn verified(point: &[u8], signed: &[u8], signature: &[u8]) -> bool {
    UnparsedPublicKey::new(&ECDSA_P256_SHA256_ASN1, point).verify(signed, signature).is_ok()
}

/// Says no, and says no more.
fn deny(shared: &Shared, tls: &mut Tls) {
    shared.connections.failed(shared.limits.penalty);
    // The wait for this answer is not part of the connection's time.
    tls.sock.until = tls.sock.until.max(Instant::now() + Duration::from_secs(1));
    send(tls, &ServerMessage::Error { error: ErrorCode::Denied });
}

fn converse(shared: &Shared, id: u64, tls: &mut Tls, fingerprint: &[u8; 32]) {
    let mut challenge = [0; 32];
    if getrandom::fill(&mut challenge).is_err() || !send(tls, &ServerMessage::Hello { challenge: challenge.into() }) {
        return;
    }
    match receive(tls) {
        Some(ClientMessage::Auth { signature }) => {
            let phone = shared.state().phone.clone();
            let known = phone.filter(|p| {
                let signed = connect_bytes(&challenge, &p.pairing, fingerprint);
                verified(&p.connection, &signed, &signature)
            });
            match known {
                Some(phone) => {
                    shared.connections.proven(id);
                    if send(tls, &ServerMessage::Ok {}) {
                        serve_phone(shared, tls, &phone.pairing);
                    }
                }
                None => deny(shared, tls),
            }
        }
        Some(ClientMessage::Pair { secret, approval, connection, name }) => {
            pair(shared, tls, fingerprint, secret, approval, connection, name);
        }
        Some(ClientMessage::PairStatus { signature }) => {
            let status = shared.state().candidate.as_ref().and_then(|c| {
                let signed = pair_status_bytes(&challenge, fingerprint);
                let confirmed = (c.state == PairState::Confirmed).then(|| c.pairing.to_vec());
                verified(&c.connection, &signed, &signature).then_some((c.state, confirmed))
            });
            match status {
                Some((state, pairing)) => {
                    send(tls, &ServerMessage::Pairing { state, pairing });
                }
                None => deny(shared, tls),
            }
        }
        Some(_) => deny(shared, tls),
        None => {}
    }
}

/// Compares in a time that does not depend on where they differ.
fn same(a: &[u8], b: &[u8]) -> bool {
    a.len() == b.len() && std::hint::black_box(a.iter().zip(b).fold(0, |all, (x, y)| all | (x ^ y))) == 0
}

fn pair(
    shared: &Shared,
    tls: &mut Tls,
    fingerprint: &[u8; 32],
    secret: Vec<u8>,
    approval: Vec<u8>,
    connection: Vec<u8>,
    name: String,
) {
    let Ok(point) = <[u8; 65]>::try_from(connection.as_slice()) else {
        send(tls, &ServerMessage::Error { error: ErrorCode::Bad });
        return;
    };
    if approval.len() != 65 || name.len() > MAX_NAME {
        send(tls, &ServerMessage::Error { error: ErrorCode::Bad });
        return;
    }
    let attempt = {
        let mut state = shared.state();
        let State { pairing, address, candidate, .. } = &mut *state;
        let open = pairing.as_mut().filter(|p| !p.used && Instant::now() < p.until && same(&p.secret, &secret));
        open.map(|pairing| {
            pairing.used = true;
            *candidate = Some(Candidate { connection: point, state: PairState::Waiting, pairing: [0; 16] });
            let (fingerprint, address) = (fingerprint.to_vec(), address.clone());
            Attempt { secret, fingerprint, address, approval, connection, name }
        })
    };
    let Some(attempt) = attempt else { return deny(shared, tls) };
    shared.tell(&FromBridge::Pair(attempt));
    send(tls, &ServerMessage::Pairing { state: PairState::Waiting, pairing: None });
}

/// The requests of a connection that has proven to be the phone of this pairing, while that is still the paired one.
fn serve_phone(shared: &Shared, tls: &mut Tls, pairing: &[u8; 16]) {
    for _ in 0..REQUESTS {
        let Some(message) = receive(tls) else { return };
        if shared.state().phone.as_ref().is_none_or(|p| p.pairing != *pairing) {
            return deny(shared, tls);
        }
        let answer = match message {
            ClientMessage::List {} => list(&shared.state()),
            ClientMessage::Approve { id, choice, signature } => {
                let outcome = shared.answer(&id, |id| FromBridge::Approve { id, choice, signature });
                ServerMessage::Result { outcome }
            }
            ClientMessage::Deny { id } => ServerMessage::Result { outcome: shared.answer(&id, |id| FromBridge::Deny { id }) },
            ClientMessage::PushToken { token, kind, env } => match shared.register(&token, kind, env) {
                true => ServerMessage::Ok {},
                false => ServerMessage::Error { error: ErrorCode::Bad },
            },
            _ => ServerMessage::Error { error: ErrorCode::Bad },
        };
        // Waiting for keygate is not the phone's time.
        tls.sock.until = tls.sock.until.max(Instant::now() + Duration::from_secs(1));
        if !send(tls, &answer) {
            return;
        }
    }
}

fn list(state: &State) -> ServerMessage {
    let now = Instant::now();
    let seconds = |until: Instant| until.saturating_duration_since(now).as_millis().div_ceil(1000) as u32;
    let requests = state.requests.values().filter(|w| w.until > now).map(|w| Request {
        id: w.ask.id.to_vec(),
        nonce: w.ask.nonce.to_vec(),
        bind: w.ask.bind.clone(),
        sign: w.ask.sign.clone(),
        proof: w.ask.proof.clone(),
        command: w.ask.command.clone(),
        window: (w.ask.window > 0).then_some(w.ask.window),
        seconds_left: seconds(w.until),
    });
    let keys = state.keys.iter().map(|k| {
        let servers = k.servers.iter().map(|s| Server { name: s.name.clone(), key: s.key.clone() }).collect();
        Key { public: k.public.to_vec(), name: k.name.clone(), servers }
    });
    let unlocked_seconds = state.vault.filter(|&until| until > now).map(seconds);
    ServerMessage::State {
        unlock_seconds: state.unlock.filter(|&until| until > now).map(seconds),
        vault: Vault { unlocked_seconds, missing: state.missing },
        requests: requests.collect(),
        keys: keys.collect(),
        refused: state.refused.map(|(key, locked, at)| Refused {
            key: key.to_vec(),
            locked,
            seconds_ago: now.duration_since(at).as_secs() as u32,
        }),
    }
}
