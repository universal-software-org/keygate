//! keygate's end of the way to the phone: it runs the bridge as a child and talks to it over the child's stdin and
//! stdout. The bridge is trusted with delivery only, and nothing here lets it hold up the broker: every call of
//! [`PhoneLink`] just adds to a short queue that another thread writes out, and a bridge that does not take it is ended.

use std::collections::VecDeque;
use std::io::{Read, Write};
use std::path::PathBuf;
use std::sync::mpsc::Sender;
use std::sync::{Arc, Condvar, Mutex, MutexGuard};
use std::time::{Duration, Instant};

use keygate_core::machine::{RequestId, WindowTime};
use keygate_wire::ipc::{self, Ask, FromBridge, KeyInfo, MAX_COMMAND, MAX_KEYS, MAX_NAME, MAX_PROOF, ToBridge};
use keygate_wire::read_frame;

use crate::broker::{Clock, FromPhone, KeyView, Msg, PhoneAsk, PhoneLink};
use crate::vault::PairedPhone;

/// Messages the bridge has not taken yet. More, and it is stuck.
const QUEUE: usize = 256;

/// A started bridge.
pub struct Child {
    /// Its stdin.
    pub input: Box<dyn Write + Send>,
    /// Its stdout.
    pub output: Box<dyn Read + Send>,
    /// Ends the process. Returns at once.
    pub kill: Box<dyn FnOnce() + Send>,
}

pub trait Spawn: Send + 'static {
    fn spawn(&mut self) -> std::io::Result<Child>;
}

#[derive(Clone, Copy)]
pub struct Timing {
    /// The pause before a bridge that ended is started again. It doubles each time, up to `longest`.
    pub retry: Duration,
    pub longest: Duration,
    /// After running this long, its next end starts the pauses over.
    pub healthy: Duration,
    /// How long the bridge stays after a pairing that failed, so that the phone hears of it.
    pub linger: Duration,
    /// Messages taken from the bridge at once, and then each second.
    pub burst: u32,
    pub per_second: u32,
}

impl Default for Timing {
    fn default() -> Timing {
        Timing {
            retry: Duration::from_secs(1),
            longest: Duration::from_secs(60),
            healthy: Duration::from_secs(60),
            linger: Duration::from_secs(10),
            burst: 100,
            per_second: 50,
        }
    }
}

/// The handle the broker has.
pub struct Bridge(Arc<Shared>);

struct Shared {
    state: Mutex<State>,
    changed: Condvar,
    clock: Box<dyn Clock + Send + Sync>,
    /// keygate's folder.
    dir: PathBuf,
    timing: Timing,
}

/// A request the phone was asked about.
struct Open {
    row: RequestId,
    /// What the bridge was told, `left_ms` aside.
    ask: Ask,
    until: Duration,
}

#[derive(Default)]
struct State {
    phone: Option<ipc::Phone>,
    keys: Vec<KeyInfo>,
    /// When the open vault closes, and how many keys it does not offer.
    open_until: Option<Duration>,
    missing: u32,
    /// Armed warm phone-unlock offer and its absolute deadline.
    warm: Option<(ipc::WarmOffer, Duration)>,
    /// A request waits for the vault to be unlocked.
    unlock: bool,
    asks: Vec<Open>,
    /// The secret to listen for, and until when.
    pairing: Option<([u8; 32], Duration)>,
    /// A phone has sent its keys in this pairing.
    offered: bool,
    linger: Option<Instant>,
    queue: VecDeque<ToBridge>,
    /// There is a child that takes messages; `generation` tells it from the ones before.
    connected: bool,
    generation: u64,
    kill: Option<Box<dyn FnOnce() + Send>>,
    stop: bool,
}

impl State {
    fn wanted(&self) -> bool {
        self.phone.is_some() || self.pairing.is_some() || self.linger.is_some_and(|until| Instant::now() < until)
    }

    fn end_child(&mut self) {
        self.connected = false;
        self.queue.clear();
        if let Some(kill) = self.kill.take() {
            kill();
        }
    }

    fn push(&mut self, message: ToBridge) {
        if !self.connected {
            // The next child is told the state as it is then.
        } else if self.queue.len() >= QUEUE {
            self.end_child();
        } else {
            self.queue.push_back(message);
        }
    }

    /// Everything a new child has to know.
    fn resync(&self, dir: &str, now: Duration) -> VecDeque<ToBridge> {
        let mut all = VecDeque::from([
            ToBridge::Start { dir: dir.into() },
            ToBridge::Phone(self.phone.clone()),
            ToBridge::Keys(self.keys.clone()),
            self.vault(now),
        ]);
        let left = |until: Duration| millis(until.saturating_sub(now));
        if let Some((secret, until)) = self.pairing {
            all.push_back(ToBridge::StartPairing { secret, left_ms: left(until) });
        }
        if let Some((offer, until)) = &self.warm {
            let left_secs = until.saturating_sub(now).as_secs().min(u32::MAX.into()) as u32;
            if left_secs > 0 {
                all.push_back(ToBridge::WarmOffer(Some(ipc::WarmOffer { left_secs, ..offer.clone() })));
            }
        }
        if self.unlock {
            all.push_back(ToBridge::AskUnlock);
        }
        all.extend(self.asks.iter().map(|o| ToBridge::Ask(Ask { left_ms: left(o.until), ..o.ask.clone() })));
        all
    }

    fn vault(&self, now: Duration) -> ToBridge {
        let open_secs = self.open_until.map(|until| until.saturating_sub(now).as_secs().min(u32::MAX.into()) as u32);
        ToBridge::Vault { open_secs, missing: self.missing }
    }

    fn row(&self, id: [u8; 16]) -> Option<RequestId> {
        self.asks.iter().find(|o| o.ask.id == id).map(|o| o.row)
    }

    fn id(&self, row: RequestId) -> Option<[u8; 16]> {
        self.asks.iter().find(|o| o.row == row).map(|o| o.ask.id)
    }
}

fn millis(time: Duration) -> u32 {
    time.as_millis().min(u32::MAX.into()) as u32
}

/// At most `limit` bytes of `text`, in whole characters.
pub(crate) fn cut(text: &str, limit: usize) -> String {
    let mut end = text.len().min(limit);
    while !text.is_char_boundary(end) {
        end -= 1;
    }
    text[..end].into()
}

impl Bridge {
    /// `dir`: keygate's folder. Nothing is started before there is a phone or a pairing.
    pub fn start(
        spawn: impl Spawn,
        dir: PathBuf,
        clock: impl Clock + Send + Sync + 'static,
        sender: Sender<Msg>,
        timing: Timing,
    ) -> Bridge {
        let shared = Arc::new(Shared { state: Mutex::default(), changed: Condvar::new(), clock: Box::new(clock), dir, timing });
        let supervised = shared.clone();
        std::thread::spawn(move || supervised.supervise(spawn, sender));
        Bridge(shared)
    }

    fn change(&self, change: impl FnOnce(&mut State, Duration)) {
        let now = self.0.clock.now();
        change(&mut self.0.lock(), now);
        self.0.changed.notify_all();
    }

    fn delete(&self, file: &str) {
        let _ = std::fs::remove_file(self.0.dir.join(file));
    }
}

impl Drop for Bridge {
    fn drop(&mut self) {
        self.change(|state, _| {
            state.stop = true;
            state.end_child();
        });
    }
}

impl PhoneLink for Bridge {
    fn paired(&self, phone: Option<&PairedPhone>) {
        if phone.is_none() {
            self.delete(ipc::CERT_FILE);
            self.delete(ipc::TOKEN_FILE);
        }
        let phone = phone.map(|p| ipc::Phone { pairing: p.pairing, connection: p.connection });
        self.change(|state, _| {
            state.phone = phone.clone();
            state.push(ToBridge::Phone(phone));
        });
    }

    fn ask(&self, ask: PhoneAsk) -> bool {
        if ask.sign.len() > ipc::MAX_REQUEST || ask.bind.as_ref().is_some_and(|b| b.len() > ipc::MAX_REQUEST) {
            return false;
        }
        let mut id = [0; 16];
        if getrandom::fill(&mut id).is_err() {
            return false;
        }
        let told = Ask {
            id,
            nonce: ask.nonce,
            bind: ask.bind,
            sign: ask.sign,
            proof: ask.proof.filter(|p| p.len() <= MAX_PROOF),
            command: cut(&ask.command, MAX_COMMAND),
            window: ask.window.map_or(0, |t| t.duration().as_secs() as u32),
            shared: ask.shared,
            left_ms: 0,
        };
        self.change(|state, now| {
            state.asks.retain(|o| o.row != ask.id);
            state.push(ToBridge::Ask(Ask { left_ms: millis(ask.until.saturating_sub(now)), ..told.clone() }));
            state.asks.push(Open { row: ask.id, ask: told, until: ask.until });
        });
        true
    }

    fn closed(&self, row: RequestId, signed: bool) {
        self.change(|state, _| {
            if let Some(id) = state.id(row) {
                state.asks.retain(|o| o.row != row);
                state.push(ToBridge::Closed { id, signed });
            }
        });
    }

    fn not_accepted(&self, row: RequestId) {
        self.change(|state, _| {
            if let Some(id) = state.id(row) {
                state.push(ToBridge::NotAccepted { id });
            }
        });
    }

    fn ask_unlock(&self) {
        self.change(|state, _| {
            state.unlock = true;
            state.push(ToBridge::AskUnlock);
        });
    }

    fn unlock_over(&self) {
        self.change(|state, _| {
            state.unlock = false;
            state.push(ToBridge::UnlockOver);
        });
    }

    fn not_in_vault(&self, key: [u8; 32], locked: bool) {
        self.change(|state, _| state.push(ToBridge::NotInVault { key, locked }));
    }

    fn keys(&self, keys: &[KeyView]) {
        let server = |s: &crate::broker::ServerView| ipc::Server { name: cut(&s.name, MAX_NAME), key: s.key.clone() };
        let keys: Vec<KeyInfo> = keys
            .iter()
            .take(MAX_KEYS)
            .map(|k| KeyInfo {
                public: k.key,
                name: cut(&k.name, MAX_NAME),
                servers: k.servers.iter().take(ipc::MAX_SERVERS).map(server).collect(),
            })
            .collect();
        self.change(|state, _| {
            state.keys = keys.clone();
            state.push(ToBridge::Keys(keys));
        });
    }

    fn vault(&self, until: Option<Duration>, missing: usize) {
        self.change(|state, now| {
            (state.open_until, state.missing) = (until, missing.min(MAX_KEYS) as u32);
            state.unlock &= until.is_none();
            let message = state.vault(now);
            state.push(message);
        });
    }

    fn warm_offer(&self, offer: Option<ipc::WarmOffer>) {
        self.change(|state, now| {
            state.warm = offer.as_ref().map(|o| (o.clone(), now.saturating_add(Duration::from_secs(o.left_secs.into()))));
            state.push(ToBridge::WarmOffer(offer));
        });
    }

    fn start_pairing(&self, secret: [u8; 32], until: Duration) {
        self.change(|state, now| {
            (state.pairing, state.offered, state.linger) = (Some((secret, until)), false, None);
            state.push(ToBridge::StartPairing { secret, left_ms: millis(until.saturating_sub(now)) });
        });
    }

    fn end_pairing(&self) {
        let linger = self.0.timing.linger;
        let mut unpaired = false;
        self.change(|state, _| {
            unpaired = state.phone.is_none();
            state.linger = (unpaired && state.offered).then(|| Instant::now() + linger);
            state.pairing = None;
            state.push(ToBridge::EndPairing);
        });
        // The certificate was made for a phone that never came.
        if unpaired {
            self.delete(ipc::CERT_FILE);
        }
    }
}

impl Shared {
    fn lock(&self) -> MutexGuard<'_, State> {
        self.state.lock().unwrap_or_else(|e| e.into_inner())
    }

    /// Starts the bridge when it is wanted, and writes the queue to it for as long as it lasts.
    fn supervise(self: Arc<Self>, mut spawn: impl Spawn, sender: Sender<Msg>) {
        let Some(dir) = self.dir.to_str().map(String::from) else { return };
        let mut pause = Duration::ZERO;
        loop {
            {
                let mut state = self.lock();
                while !state.stop && !state.wanted() {
                    pause = Duration::ZERO;
                    state = self.changed.wait(state).unwrap_or_else(|e| e.into_inner());
                }
                let waiting = |s: &mut State| !s.stop && s.wanted();
                let (state, _) = self.changed.wait_timeout_while(state, pause, waiting).unwrap_or_else(|e| e.into_inner());
                if state.stop {
                    return;
                }
                if !state.wanted() {
                    continue;
                }
            }
            let longer = if pause.is_zero() { self.timing.retry } else { (pause * 2).min(self.timing.longest) };
            let Ok(child) = spawn.spawn() else {
                pause = longer;
                continue;
            };
            let started = Instant::now();
            let generation = {
                let mut state = self.lock();
                state.generation += 1;
                state.connected = true;
                state.kill = Some(child.kill);
                state.queue = state.resync(&dir, self.clock.now());
                state.generation
            };
            let (reading, sender, output) = (self.clone(), sender.clone(), child.output);
            std::thread::spawn(move || reading.read(generation, output, sender));
            self.write(child.input);
            let mut state = self.lock();
            let done = !state.wanted();
            state.end_child();
            pause = match () {
                _ if done => Duration::ZERO,
                _ if started.elapsed() >= self.timing.healthy => self.timing.retry,
                _ => longer,
            };
        }
    }

    /// Until the child is gone or no longer wanted.
    fn write(&self, mut input: Box<dyn Write + Send>) {
        loop {
            let message = {
                let mut state = self.lock();
                loop {
                    if state.stop || !state.connected {
                        return;
                    }
                    if let Some(message) = state.queue.pop_front() {
                        break message;
                    }
                    if !state.wanted() {
                        return;
                    }
                    let left = state.linger.map(|until| until.saturating_duration_since(Instant::now()));
                    state = match left.filter(|left| !left.is_zero()) {
                        Some(left) => self.changed.wait_timeout(state, left).unwrap_or_else(|e| e.into_inner()).0,
                        None => self.changed.wait(state).unwrap_or_else(|e| e.into_inner()),
                    };
                }
            };
            let Ok(frame) = message.encode() else { continue };
            if input.write_all(&frame).and_then(|()| input.flush()).is_err() {
                return;
            }
        }
    }

    /// Passes on what the child says, no faster than the limit, until it ends or says something that is not a message.
    fn read(&self, generation: u64, mut output: Box<dyn Read + Send>, sender: Sender<Msg>) {
        let Timing { burst, per_second, .. } = self.timing;
        let (mut budget, mut last) = (f64::from(burst), Instant::now());
        while let Ok(Some(payload)) = read_frame(&mut output, ipc::MAX_FROM_BRIDGE) {
            let Ok(message) = FromBridge::decode(&payload) else { break };
            budget = (budget + last.elapsed().as_secs_f64() * f64::from(per_second)).min(burst.into());
            last = Instant::now();
            if budget < 1.0 {
                // The pipe fills and the bridge waits.
                std::thread::sleep(Duration::from_secs_f64((1.0 - budget) / f64::from(per_second)));
            }
            budget -= 1.0;
            if !self.heard(generation, message, &sender) {
                return;
            }
        }
        let mut state = self.lock();
        if state.generation == generation {
            state.end_child();
        }
        drop(state);
        self.changed.notify_all();
    }

    /// False: this child is no longer the one.
    fn heard(&self, generation: u64, message: FromBridge, sender: &Sender<Msg>) -> bool {
        let mut state = self.lock();
        if state.generation != generation || !state.connected {
            return false;
        }
        let from = match message {
            FromBridge::Listening { fingerprint, address, reach, transports, hints } => {
                Some(FromPhone::Listening { fingerprint, address, reach, transports, hints })
            }
            FromBridge::Pair(attempt) => {
                state.offered = true;
                Some(FromPhone::Pair(attempt))
            }
            FromBridge::Approve { id, choice, signature } => state.row(id).and_then(|row| {
                let time = WindowTime::ALL.into_iter().find(|t| t.duration().as_secs() == u64::from(choice));
                // A time there is none of is not Once.
                if choice != 0 && time.is_none() {
                    state.push(ToBridge::NotAccepted { id });
                    self.changed.notify_all();
                    return None;
                }
                Some(FromPhone::Approve { row, choice: time, signature })
            }),
            FromBridge::Deny { id } => state.row(id).map(|row| FromPhone::Deny { row }),
            FromBridge::Push { ready } => Some(FromPhone::Push(ready)),
            FromBridge::WarmUnlock { epoch, ephemeral_pub, kem_ciphertext, ciphertext } => {
                Some(FromPhone::WarmUnlock { epoch, ephemeral_pub, kem_ciphertext, ciphertext })
            }
            FromBridge::LockVault => Some(FromPhone::LockVault),
        };
        drop(state);
        from.is_none_or(|from| sender.send(Msg::Phone(from)).is_ok())
    }
}
