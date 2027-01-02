//! The glue between `keygate_core` and the outside: it owns the approval machine, asks Hello for the signature that both
//! approves a request and opens its key, and signs only what the machine's `Sign` action says.
//!
//! It runs on one thread and is driven only by [`Msg`], so every order of events can be tried with fakes.

use std::collections::{BTreeMap, BTreeSet};
use std::path::PathBuf;
use std::sync::mpsc::{Receiver, RecvTimeoutError, Sender};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use ed25519_dalek::{Signer, SigningKey};
use keygate_core::agent::{self, HostKey, KeyId, SignRequest};
use keygate_core::machine::{Action, Approval, Event, KeyPolicy, MAX_ROWS, Machine, RequestId, Row, VaultTime, WindowTime};
use keygate_core::proof;
use zeroize::Zeroizing;

use crate::cmdline::clean;
use crate::files;
use crate::hosts::{self, fingerprint};
use crate::store::{Record, hello_message};
use crate::vault::PairedPhone;

mod keys;
mod phone;
pub use keys::*;
pub use phone::{FromPhone, Notice, PAIR_WAIT, PairView, PhoneAsk, PhoneLink, PhoneView, Raw, SCAN_WAIT, ScanView, VaultView};
use phone::{NoPhone, Offer, Scan, Touched, VaultKey};

/// The longest the loop sleeps while something has a time limit.
const MAX_SLEEP: Duration = Duration::from_secs(1);
/// Characters of server names shown.
const MAX_NAMES: usize = 100;
const TIMED_OUT: &str = "no answer in time";

/// The name a session gave itself, with the start of its public key, which is what identifies it.
fn session_label(name: &str, key: &[u8; 32]) -> String {
    let name = if name.is_empty() { "unnamed" } else { name };
    format!("{name} [{:02x}{:02x}{:02x}{:02x}]", key[0], key[1], key[2], key[3])
}

fn row_session(row: &Row) -> Option<String> {
    row.session.as_ref().map(|(s, name)| session_label(name, s.as_bytes()))
}

pub trait Clock {
    /// Monotonic time that includes sleep.
    fn now(&self) -> Duration;
    /// Unix time in seconds.
    fn wall(&self) -> u64;
    /// The same on this PC's clock and time zone.
    fn local(&self) -> u64 {
        self.wall()
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum HelloError {
    Cancelled,
    Failed,
}

pub type HelloResult = Result<Zeroizing<Vec<u8>>, HelloError>;
pub type HelloDone = Box<dyn FnOnce(HelloResult) + Send>;

/// An outstanding Hello request.
pub trait HelloRequest: Send {
    /// Closes its prompt, and returns once the request is over or a short time has passed.
    fn cancel(&self);
}

pub trait Hello {
    /// Asks the user for the signature of `message`. `done` is called once, on any thread.
    fn sign(&self, message: Vec<u8>, done: HelloDone) -> Box<dyn HelloRequest>;
    /// The same for a new key file, making Hello's credential first if there is none.
    fn sign_new(&self, message: Vec<u8>, done: HelloDone) -> Box<dyn HelloRequest> {
        self.sign(message, done)
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Server {
    Pinned(String),
    NotPinned(String),
    Unknown,
}

/// What a waiting row says. All text is already cleaned.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RowView {
    pub id: RequestId,
    pub key: String,
    pub server: Server,
    /// `None`: no session.
    pub session: Option<String>,
    /// As the client reported it.
    pub command: String,
    /// The time window to offer first, when one may be chosen.
    pub window: Option<WindowTime>,
    /// A time allowed covers every session on the PC.
    pub shared: bool,
    /// When it is refused if nobody answers, on the [`Clock::now`] scale.
    pub until: Duration,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct WindowRow {
    pub session: String,
    pub key: String,
    pub server: String,
    /// On the [`Clock::now`] scale.
    pub until: Duration,
    /// `None`: the window is the session's own.
    pub shared: Option<Uses>,
}

/// What a shared window signed since it opened.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Uses {
    pub times: u32,
    pub sessions: u32,
}

/// One line of the log. It can carry no signature, proof, key material or command line.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LogEntry {
    pub key: String,
    pub server: String,
    pub session: String,
    pub result: &'static str,
}

pub trait Desktop {
    /// Whether the session is locked right now. Unsure counts as locked.
    fn locked(&self) -> bool;
    /// A new row, below the others.
    fn show_row(&self, view: RowView);
    fn close_row(&self, id: RequestId);
    /// These rows were approved and wait for Hello, whose prompt needs to be in front; none: Hello is done. Until then no
    /// other approval counts, but rows can still be denied.
    fn approving(&self, rows: Vec<RequestId>);
    fn windows(&self, rows: Vec<WindowRow>);
    fn window_opened(&self, row: WindowRow);
    fn log(&self, entry: LogEntry);
    /// The keys, whenever something about them changed.
    fn keys(&self, view: KeysView);
    /// What became of [`Msg::Manage`] or [`Msg::DeleteFile`] number `ticket`. After [`News::Waiting`] exactly one more
    /// follows, unless keygate quits.
    fn managed(&self, ticket: u64, news: News);
    /// The vault and the paired phone, at start and whenever something about them changed.
    fn vault(&self, view: VaultView);
    /// A QR code for a phone to scan. `None`: it does not count any more.
    fn scan(&self, view: Option<ScanView>);
    /// A phone waits to be paired. `None`: it no longer does, without having been confirmed or refused.
    fn pairing(&self, view: Option<PairView>);
    fn notify(&self, notice: Notice);
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Choice {
    /// Each of the rows once.
    Once,
    /// A time window, for a single row.
    Window(WindowTime),
    Deny,
}

pub enum Msg {
    /// A sign request from connection `conn`, which now waits on `reply`.
    Sign {
        conn: u64,
        request: SignRequest,
        raw: Raw,
        tag: Option<String>,
        command: String,
        reply: Sender<Vec<u8>>,
    },
    /// The client of `conn` has gone.
    Gone {
        conn: u64,
    },
    /// Exactly the rows that the user saw and meant.
    Click {
        rows: Vec<RequestId>,
        choice: Choice,
    },
    Hello {
        attempt: u64,
        result: HelloResult,
    },
    /// The screen locked.
    Lock,
    /// The PC is about to sleep or the user is being switched away: as locked until [`Msg::Resume`] or [`Msg::Unlock`].
    Suspend,
    Unlock,
    /// The PC woke up.
    Resume,
    EndAll,
    Tick,
    /// Do something with the keys. `ticket` comes back with the news.
    Manage {
        ticket: u64,
        job: Job,
    },
    /// The user gave up on the job, whose Hello prompt is open.
    CancelJob {
        ticket: u64,
    },
    /// Delete this unprotected copy of a key that keygate has.
    DeleteFile {
        ticket: u64,
        key: [u8; 32],
        file: PathBuf,
    },
    /// Look again for servers in known_hosts and for removed keys whose time is over.
    Refresh,
    /// From the phone, by way of the bridge.
    Phone(FromPhone),
    /// "Pair a phone".
    StartPairing,
    /// The user closed the QR code.
    CancelPairing,
    /// User chose a connection mode on Step 1 of pairing; persists `bridge-mode.txt` (and `endpoints.txt` for Custom) and starts pairing.
    ApplyConnectMode {
        mode: keygate_wire::ipc::ConnectMode,
        custom: Option<String>,
    },
    /// User entered a manual IP/hostname[:port] in the pairing sheet; persists to `endpoints.txt` and restarts pairing.
    SetManualEndpoint(String),
    /// User clicked "Use automatic" in the pairing sheet; backs up `endpoints.txt` and restarts pairing.
    ClearManualEndpoint,
    /// "Lock now" (keeps warm phone unlock armed).
    LockVault,
    /// "Lock until Hello" (locks vault and wipes warm phone unlock).
    HardLockVault,
    /// The user did not confirm this pairing.
    RefusePairing {
        offer: u64,
    },
    Quit,
}

/// A client waiting for the answer to its request.
struct Waiting {
    conn: u64,
    reply: Sender<Vec<u8>>,
    command: String,
    /// For the phone, if it is asked.
    raw: Raw,
    tag: Option<String>,
    log: LogEntry,
    /// The window that would cover it: of its server, and of its session if it had a valid proof.
    host: Option<HostKey>,
    session: Option<proof::SessionId>,
}

/// The one Hello request that is out.
struct Approving {
    key: KeyId,
    attempt: u64,
    request: Box<dyn HelloRequest>,
}

/// A key that Hello just opened, for the rows that were chosen when it did.
struct Fresh {
    key: KeyId,
    rows: BTreeSet<RequestId>,
    signer: SigningKey,
}

pub struct Broker<H, D, C> {
    records: BTreeMap<KeyId, Record>,
    /// The key folder.
    dir: PathBuf,
    known_hosts: KnownHosts,
    /// The text of known_hosts when it was last read.
    hosts: String,
    /// What the desktop last heard about the keys.
    view: Option<KeysView>,
    identities: Arc<Mutex<Vec<u8>>>,
    hello: H,
    desktop: D,
    clock: C,
    sender: Sender<Msg>,
    machine: Machine,
    waiting: BTreeMap<RequestId, Waiting>,
    approving: Option<Approving>,
    /// Never together with `approving`: the machine takes no clicks meanwhile.
    managing: Option<Managing>,
    /// The rows the desktop was last told are waiting for Hello.
    told: BTreeSet<RequestId>,
    attempts: u64,
    /// The private keys of open windows. Each is zeroized when dropped.
    keys: BTreeMap<KeyId, SigningKey>,
    rows: Vec<WindowRow>,
    /// How often each shared window signed, and for which sessions, from the signature that opened it. Only in memory; it
    /// goes with the window.
    uses: BTreeMap<(KeyId, HostKey), (u32, BTreeSet<proof::SessionId>)>,
    /// Why the message being handled refuses requests, for the log.
    why: &'static str,
    suspended: bool,
    finished: bool,
    link: Box<dyn PhoneLink>,
    /// The paired phone, which is the one the machine has.
    phone: Option<PairedPhone>,
    /// The vault's challenge, as last read.
    challenge: [u8; 32],
    /// The private keys of the unlocked vault, which a paired phone approves with. Each is zeroized when dropped.
    vault_keys: BTreeMap<KeyId, VaultKey>,
    /// Cached 32-byte AES-256-GCM wrapping key from the last PC Hello unlock/refresh (zeroized on lock/quit/warm-refresh).
    vault_aes_key: Option<zeroize::Zeroizing<[u8; 32]>>,
    /// RAM-only warm split-secret blob (`None`: disarmed).
    warm_blob: Option<crate::vault::WarmBlob>,
    offer: Option<Offer>,
    offers: u64,
    /// The QR code that is out.
    scan: Option<Scan>,
    /// The bridge was told to listen for a phone, and not yet that it is over.
    pairing_open: bool,
    /// False once the bridge has said that no push can be sent.
    notifications: bool,
    /// The rows that the phone was asked about.
    on_phone: BTreeSet<RequestId>,
    /// The time picked for the last unlock.
    time: VaultTime,
    told_vault: Option<VaultView>,
    /// What the link last heard of the vault.
    told_link: (Option<Duration>, usize),
    problem: Option<String>,
    /// The last day whose first unlock of the screen was seen.
    morning_day: Option<u64>,
    /// The user asked for what is happening, or keygate is quitting: no notices.
    quiet: bool,
    /// Keygate is quitting, so that there will be nothing to unlock.
    quitting: bool,
    /// The phone was told that a request waits for the unlock.
    unlock_asked: bool,
}

/// The text of known_hosts, if it changed since the last call.
pub type KnownHosts = Box<dyn FnMut() -> Option<String> + Send>;

/// The wire form of an Ed25519 public key.
pub fn key_id(public: &[u8; 32]) -> KeyId {
    let mut blob = b"\0\0\0\x0bssh-ed25519\0\0\0\x20".to_vec();
    blob.extend(public);
    KeyId::new(blob)
}

impl<H: Hello, D: Desktop, C: Clock> Broker<H, D, C> {
    /// `records`: the keys in the folder `dir`.
    pub fn new(
        dir: PathBuf,
        records: Vec<Record>,
        known_hosts: KnownHosts,
        hello: H,
        desktop: D,
        clock: C,
        sender: Sender<Msg>,
    ) -> Self {
        let records: BTreeMap<KeyId, Record> = records.into_iter().map(|r| (key_id(&r.public), r)).collect();
        let policies = records.iter().map(|(id, r)| (id.clone(), policy(r))).collect();
        let mut machine = Machine::new(policies, clock.now(), desktop.locked());
        // Believed only once the vault opens. Until then nothing is signed.
        let vault = files::load_vault(&dir).unwrap_or_else(|why| {
            eprintln!("keygate: the vault: {why}");
            None
        });
        let challenge = vault.as_ref().map_or([0; 32], |v| v.challenge);
        let mut phone = None;
        if let Some(paired) = vault.and_then(|v| v.phone)
            && let Some(machine_phone) = paired.machine_phone()
        {
            machine = machine.paired(machine_phone);
            phone = Some(paired);
        }
        let time = files::load_time(&dir);
        let mut broker = Broker {
            records,
            dir,
            known_hosts,
            hosts: String::new(),
            view: None,
            identities: Arc::default(),
            hello,
            desktop,
            clock,
            sender,
            machine,
            waiting: BTreeMap::new(),
            approving: None,
            managing: None,
            told: BTreeSet::new(),
            attempts: 0,
            keys: BTreeMap::new(),
            rows: vec![],
            uses: BTreeMap::new(),
            why: TIMED_OUT,
            suspended: false,
            finished: false,
            link: Box::new(NoPhone),
            phone,
            challenge,
            vault_keys: BTreeMap::new(),
            vault_aes_key: None,
            warm_blob: None,
            offer: None,
            offers: 0,
            scan: None,
            pairing_open: false,
            notifications: true,
            on_phone: BTreeSet::new(),
            time,
            told_vault: None,
            told_link: (None, 0),
            problem: None,
            morning_day: None,
            quiet: false,
            quitting: false,
            unlock_asked: false,
        };
        broker.refresh();
        broker.publish_vault();
        broker
    }

    pub fn handle(&mut self, msg: Msg) {
        if self.finished {
            // Whatever still arrives gets no signature. A dropped reply channel ends its connection.
            return;
        }
        self.why = TIMED_OUT;
        match msg {
            Msg::Sign { conn, request, raw, tag, command, reply } => self.arrive(conn, request, raw, tag, command, reply),
            Msg::Gone { conn } => {
                let ids: Vec<RequestId> = self.waiting.iter().filter(|(_, w)| w.conn == conn).map(|(id, _)| *id).collect();
                self.why = "client gone";
                for id in ids {
                    self.event(Event::Cancel(id));
                }
            }
            Msg::Click { rows, choice } => self.click(rows, choice),
            Msg::Hello { attempt, result } => {
                if !self.manage_result(attempt, &result) {
                    self.hello_result(attempt, result);
                }
            }
            Msg::Manage { ticket, job } => self.manage(ticket, job),
            Msg::CancelJob { ticket } => self.cancel_job(ticket),
            Msg::DeleteFile { ticket, key, file } => self.delete_file(ticket, key, &file),
            Msg::Refresh => self.refresh(),
            Msg::Phone(from) => self.phone_says(from),
            Msg::StartPairing => self.start_pairing(),
            Msg::CancelPairing => self.drop_scan(),
            Msg::ApplyConnectMode { mode, custom } => self.apply_connect_mode(mode, custom.as_deref()),
            Msg::SetManualEndpoint(raw) => self.set_manual_endpoint(&raw),
            Msg::ClearManualEndpoint => self.clear_manual_endpoint(),
            Msg::LockVault => self.lock_now(),
            Msg::HardLockVault => self.hard_lock_now(),
            Msg::RefusePairing { offer } => self.refuse_pairing(offer),
            Msg::Lock | Msg::Suspend => {
                self.drop_scan();
                self.drop_offer();
                self.suspended |= matches!(msg, Msg::Suspend);
                self.why = "locked";
                self.event(Event::Lock);
            }
            Msg::Unlock => {
                self.suspended = false;
                self.event(Event::Unlock);
                self.morning();
            }
            Msg::Resume => {
                self.suspended = false;
                if !self.desktop.locked() {
                    self.event(Event::Unlock);
                }
            }
            Msg::EndAll => self.event(Event::EndAll),
            Msg::Tick => self.event(Event::Tick),
            Msg::Quit => {
                self.why = "Keygate quit";
                (self.quiet, self.quitting) = (true, true);
                self.event(Event::EndAll);
                self.event(Event::HardLockVault);
                self.event(Event::LockVault);
                // Locking refuses every row, and what is served after it.
                self.event(Event::Lock);
                self.serve();
                self.cancel_hello();
                self.stop_managing("Keygate quit");
                self.keys.clear();
                self.vault_keys.clear();
                self.warm_blob = None;
                (self.scan, self.offer) = (None, None);
                self.waiting.clear();
                self.finished = true;
            }
        }
        self.check_managing();
        self.check_offer();
        self.check_pairing();
        self.serve();
        self.ask_hello();
        self.publish();
    }

    fn arrive(
        &mut self,
        conn: u64,
        request: SignRequest,
        raw: Raw,
        tag: Option<String>,
        command: String,
        reply: Sender<Vec<u8>>,
    ) {
        // Whatever has run out of time goes first, under its own name.
        self.event(Event::Tick);
        self.look_at_lock();
        self.read_known_hosts();
        let wall = self.clock.wall();
        let proof = tag.as_ref().and_then(|t| proof::verify(t, wall).ok());
        let log = LogEntry {
            key: self.records.get(request.key()).map_or_else(|| "unknown key".into(), |r| clean(&r.settings.comment)),
            server: request.server().map_or_else(|| "unknown".into(), |h| self.server_name(request.key(), h.blob())),
            session: proof.as_ref().map_or_else(|| "none".into(), |p| session_label(p.name(), p.session().as_bytes())),
            result: "",
        };
        let mut nonce = [0; 32];
        if getrandom::fill(&mut nonce).is_err() {
            let _ = reply.send(agent::failure());
            return;
        }
        let (host, session) = (request.server().cloned(), proof.as_ref().map(|p| p.session()));
        let (id, actions) = self.machine.arrive(self.clock.now(), wall, request, proof, nonce);
        self.waiting.insert(id, Waiting { conn, reply, command, raw, tag, log, host, session });
        // Refused on arrival: not something the machine would take.
        self.why = "not allowed";
        self.apply(actions, None);
    }

    /// The screen itself decides, in case a notification is late or lost.
    fn look_at_lock(&mut self) {
        if self.suspended || self.desktop.locked() {
            self.why = "locked";
            self.event(Event::Lock);
        } else {
            self.event(Event::Unlock);
        }
    }

    fn click(&mut self, rows: Vec<RequestId>, choice: Choice) {
        // Rows that have timed out must be gone before Hello is asked.
        self.event(Event::Tick);
        match choice {
            Choice::Deny => {
                self.why = "denied";
                self.event(Event::Deny(rows));
            }
            // Hello has one prompt at a time, and it says nothing about what it is for.
            _ if self.managing.is_some() => {}
            Choice::Once => self.event(Event::Click { rows, window: None }),
            Choice::Window(time) => self.event(Event::Click { rows, window: Some(time) }),
        }
    }

    /// Opens Hello's prompt for the key the machine needs next. [`Action::CancelHello`] closes it.
    fn ask_hello(&mut self) {
        if self.approving.is_some() {
            return;
        }
        let Some(key) = self.machine.next_hello().cloned() else { return };
        if self.desktop.locked() {
            self.why = "locked";
            self.event(Event::Lock);
            return;
        }
        let Some(record) = self.records.get(&key) else { return };
        let message = hello_message(&record.challenge);
        // First, so that the window is out of the way when Hello's prompt opens.
        self.tell_approving();
        let (attempt, done) = self.next_attempt();
        let request = self.hello.sign(message, done);
        self.approving = Some(Approving { key, attempt, request });
    }

    /// A number for one Hello request, and the way its result comes back.
    fn next_attempt(&mut self) -> (u64, HelloDone) {
        self.attempts += 1;
        let (attempt, sender) = (self.attempts, self.sender.clone());
        let done = Box::new(move |result| {
            // Nobody is listening once the broker has gone; the signature is zeroized with the message.
            let _ = sender.send(Msg::Hello { attempt, result });
        });
        (attempt, done)
    }

    fn tell_approving(&mut self) {
        let rows = self.machine.picked();
        if *rows != self.told {
            self.told = rows.clone();
            self.desktop.approving(rows.iter().copied().collect());
        }
    }

    fn hello_result(&mut self, attempt: u64, result: HelloResult) {
        // A result for a request that was given up, or a second one, is dropped unused.
        if self.approving.as_ref().is_none_or(|a| a.attempt != attempt) {
            return;
        }
        let Some(Approving { key, .. }) = self.approving.take() else { return };
        let Ok(signature) = result else {
            self.why = "Windows Hello not completed";
            self.event(Event::HelloFailed(key));
            return;
        };
        if self.desktop.locked() {
            self.why = "locked";
            self.event(Event::Lock);
            return;
        }
        let Some(seed) = self.records.get(&key).and_then(|r| r.unlock(&signature).ok()) else {
            self.why = "key file did not open";
            self.event(Event::HelloFailed(key));
            return;
        };
        let fresh = Fresh { key: key.clone(), rows: self.machine.picked().clone(), signer: SigningKey::from_bytes(&seed) };
        self.why = TIMED_OUT;
        let actions = self.machine.handle(self.clock.now(), Event::HelloPassed(key));
        // `fresh` is zeroized at the end of this call, whether or not anything was signed.
        self.apply(actions, Some(fresh));
    }

    fn event(&mut self, event: Event) {
        self.event_at(self.clock.now(), event);
    }

    fn event_at(&mut self, now: Duration, event: Event) {
        let actions = self.machine.handle(now, event);
        self.apply(actions, None);
    }

    /// Lets the machine take waiting requests until it has nothing more to do.
    fn serve(&mut self) {
        // What is refused without a row was refused for the lock or for want of room.
        let locked = self.suspended || self.desktop.locked();
        loop {
            self.why = match locked {
                true => "locked",
                false if self.machine.rows().count() >= MAX_ROWS => "too many waiting",
                false => TIMED_OUT,
            };
            let actions = self.machine.handle(self.clock.now(), Event::ServeNext);
            if actions.is_empty() {
                return;
            }
            self.apply(actions, None);
        }
    }

    fn apply(&mut self, actions: Vec<Action>, fresh: Option<Fresh>) {
        for action in actions {
            match action {
                Action::Sign { id, key, data, flags: _, how } => {
                    // Ed25519 has one signature algorithm, so the flags choose nothing.
                    let signer = match how {
                        Approval::Window => self.keys.get(&key).cloned(),
                        Approval::Once | Approval::NewWindow => {
                            fresh.as_ref().filter(|f| f.key == key && f.rows.contains(&id)).map(|f| f.signer.clone())
                        }
                        Approval::PhoneOnce | Approval::PhoneNewWindow => self.vault_signer(&key),
                    };
                    let answer = signer.as_ref().map(|s| agent::signature(&s.sign(&data).to_bytes()));
                    let result = match (&answer, how) {
                        (None, _) => "no key to sign with",
                        (_, Approval::Once) => "signed once",
                        (_, Approval::NewWindow) => "signed, new window",
                        (_, Approval::PhoneOnce) => "signed once, from the phone",
                        (_, Approval::PhoneNewWindow) => "signed, new window, from the phone",
                        (_, Approval::Window) if self.shared(&key) => "signed, shared window",
                        (_, Approval::Window) => "signed, open window",
                    };
                    if answer.is_some() {
                        self.count_use(id, &key, how);
                    }
                    self.close_on_phone(id, answer.is_some());
                    self.finish(id, answer.unwrap_or_else(agent::failure), result);
                    if let (Approval::NewWindow | Approval::PhoneNewWindow, Some(signer)) = (how, signer) {
                        self.keys.insert(key, signer);
                    }
                }
                Action::Refuse(id) => {
                    self.close_on_phone(id, false);
                    self.finish(id, agent::failure(), self.why);
                }
                Action::ShowRow(row) => self.show(row),
                Action::CloseRow(id) => self.desktop.close_row(id),
                Action::DropKey(key) => {
                    self.keys.remove(&key);
                }
                Action::AskPhone(row) => self.ask_phone(row),
                Action::HideRow(id) => self.desktop.close_row(id),
                Action::WithdrawRow(id) => self.close_on_phone(id, false),
                Action::CancelHello(key) => {
                    if self.approving.as_ref().is_some_and(|a| a.key == key) {
                        self.cancel_hello();
                    }
                }
                Action::AskUnlock => self.ask_unlock(),
                Action::RefusedLocked(key) => self.refused_locked(&key),
                Action::NotInVault(key) => self.not_in_vault(&key),
                Action::WipeVault => self.vault_closed(),
                Action::WipeWarm => self.warm_wiped(),
                Action::WipeKey(key) => {
                    self.vault_keys.remove(&key);
                }
            }
        }
    }

    /// Tells the phone, if it was asked about this row.
    fn close_on_phone(&mut self, id: RequestId, signed: bool) {
        if self.on_phone.remove(&id) {
            self.link.closed(id, signed);
        }
    }

    fn shared(&self, key: &KeyId) -> bool {
        self.records.get(key).is_some_and(|r| r.settings.shared)
    }

    /// A signature by a shared key's window, or the one that opened it.
    fn count_use(&mut self, id: RequestId, key: &KeyId, how: Approval) {
        let Some(Waiting { host: Some(host), session: Some(session), .. }) = self.waiting.get(&id) else { return };
        if matches!(how, Approval::Once | Approval::PhoneOnce) || !self.shared(key) {
            return;
        }
        let (host, session) = (host.clone(), *session);
        let (times, sessions) = self.uses.entry((key.clone(), host)).or_default();
        *times = times.saturating_add(1);
        sessions.insert(session);
    }

    fn finish(&mut self, id: RequestId, answer: Vec<u8>, result: &'static str) {
        if let Some(waiting) = self.waiting.remove(&id) {
            // The client may have gone.
            let _ = waiting.reply.send(answer);
            self.desktop.log(LogEntry { result, ..waiting.log });
        }
    }

    fn cancel_hello(&mut self) {
        if let Some(approving) = self.approving.take() {
            approving.request.cancel();
        }
    }

    fn server_name(&self, key: &KeyId, host: &[u8]) -> String {
        let pinned = self.records.get(key).map(|r| r.settings.pinned.as_slice()).unwrap_or_default();
        let mut names: Vec<String> = pinned.iter().filter(|p| p.key == host).map(|p| p.name.clone()).collect();
        for name in hosts::names_for(&self.hosts, host) {
            if !names.contains(&name) {
                names.push(name);
            }
        }
        let names: String = clean(&names.join(", ")).chars().take(MAX_NAMES).collect();
        if names.is_empty() { fingerprint(host) } else { names }
    }

    fn show(&mut self, row: Row) {
        let server = match &row.server {
            None => Server::Unknown,
            Some(host) if row.pinned => Server::Pinned(self.server_name(&row.key, host.blob())),
            Some(host) => {
                let name = self.server_name(&row.key, host.blob());
                let print = fingerprint(host.blob());
                Server::NotPinned(if name == print { print } else { format!("{name} ({print})") })
            }
        };
        let view = RowView {
            id: row.id,
            key: self.records.get(&row.key).map_or_else(String::new, |r| clean(&r.settings.comment)),
            server,
            session: row_session(&row),
            command: self.waiting.get(&row.id).map_or_else(String::new, |w| w.command.clone()),
            window: row.offer_window,
            shared: self.shared(&row.key),
            until: row.until,
        };
        self.note_session(&row);
        self.desktop.show_row(view);
    }

    /// From here the log says what the machine accepted, not what the client claimed.
    fn note_session(&mut self, row: &Row) {
        if let Some(waiting) = self.waiting.get_mut(&row.id) {
            waiting.log.session = row_session(row).unwrap_or_else(|| "none".into());
        }
    }

    /// Tells the desktop about rows waiting for Hello, and windows that opened or ended.
    fn publish(&mut self) {
        self.tell_approving();
        self.publish_vault();
        self.check_unlock_asked();
        let windows = self.machine.windows();
        self.uses.retain(|(key, host), _| windows.iter().any(|w| (&w.key, &w.host) == (key, host)));
        let rows: Vec<WindowRow> = windows
            .iter()
            .map(|w| WindowRow {
                session: session_label(&w.name, w.session.as_bytes()),
                key: self.records.get(&w.key).map_or_else(String::new, |r| clean(&r.settings.comment)),
                server: self.server_name(&w.key, w.host.blob()),
                until: w.until,
                shared: self.shared(&w.key).then(|| {
                    let uses = self.uses.get(&(w.key.clone(), w.host.clone()));
                    uses.map_or_else(Uses::default, |(times, sessions)| Uses { times: *times, sessions: sessions.len() as u32 })
                }),
            })
            .collect();
        if rows != self.rows {
            // A use of a shared window is no new window.
            let same =
                |a: &WindowRow, b: &WindowRow| WindowRow { shared: None, ..a.clone() } == WindowRow { shared: None, ..b.clone() };
            for row in rows.iter().filter(|r| !self.rows.iter().any(|old| same(old, r))) {
                self.desktop.window_opened(row.clone());
            }
            self.rows = rows;
            self.desktop.windows(self.rows.clone());
        }
    }

    /// How many private keys are in memory.
    pub fn retained(&self) -> usize {
        self.keys.len()
    }

    pub fn finished(&self) -> bool {
        self.finished
    }

    /// How long to wait for a message before sending [`Msg::Tick`].
    pub fn wait(&self) -> Option<Duration> {
        let offer = self.offer.as_ref().map(|o| o.until);
        let scan = self.scan.as_ref().map(|s| s.until);
        let next = self.machine.next_deadline().into_iter().chain(self.managing_until()).chain(offer).chain(scan).min();
        next.map(|at| at.saturating_sub(self.clock.now()))
    }

    /// Handles messages until [`Msg::Quit`].
    pub fn run(&mut self, receiver: Receiver<Msg>) {
        while !self.finished() {
            let msg = match self.wait() {
                None => receiver.recv().ok(),
                Some(wait) => match receiver.recv_timeout(wait.min(MAX_SLEEP)) {
                    Ok(msg) => Some(msg),
                    Err(RecvTimeoutError::Timeout) => Some(Msg::Tick),
                    Err(RecvTimeoutError::Disconnected) => None,
                },
            };
            self.handle(msg.unwrap_or(Msg::Quit));
        }
    }
}
