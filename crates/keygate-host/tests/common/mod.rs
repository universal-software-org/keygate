//! Fakes for Hello, the desktop and the clock, and agent requests built as `ssh.exe` sends them.
#![allow(dead_code)]

#[path = "../../../keygate-core/tests/common/mod.rs"]
pub mod wire;

use std::sync::mpsc::{Receiver, Sender, channel};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use base64ct::{Base64, Encoding};
use ed25519_dalek::{Signature, SigningKey, Verifier};
use keygate_core::agent::*;
use keygate_core::machine::{RequestId, VaultTime, WindowTime};
use keygate_core::proof;
use keygate_host::broker::*;
use keygate_host::store::*;
use keygate_host::vault::PairedPhone;
use sha2::{Digest, Sha256};
use wire::*;

pub const HOUR_LONG: WindowTime = WindowTime::Hour;
pub const WALL: u64 = 1_800_000_000;

/// The signature the fake Hello gives: deterministic, like the real one.
pub fn hello_signature(message: &[u8]) -> Vec<u8> {
    Sha256::digest(message).to_vec()
}

#[derive(Default)]
pub struct World {
    pub now: Duration,
    pub locked: bool,
    /// Unanswered Hello requests: message and callback.
    pub asked: Vec<(Vec<u8>, Option<HelloDone>)>,
    pub cancelled: usize,
    /// How many of the requests could have made a new Hello credential.
    pub may_create: usize,
    pub shown: Vec<RowView>,
    /// What the window was told about rows waiting for Hello, each time it changed.
    pub approving: Vec<Vec<RequestId>>,
    pub closed: Vec<RequestId>,
    pub rows: Vec<WindowRow>,
    pub opened: Vec<WindowRow>,
    pub log: Vec<LogEntry>,
    pub keys: KeysView,
    pub news: Vec<(u64, News)>,
    /// The known_hosts text that the broker has not read yet.
    pub known_hosts: Option<String>,
    /// What the desktop was last told about the vault and the phone.
    pub vault: Option<VaultView>,
    /// How often the phone was asked to say "Unlock Keygate on the PC".
    pub unlock_asked: usize,
    pub unlock_over: usize,
    /// Writing a line of the log takes this long, once.
    pub log_takes: Duration,
    pub offers: Vec<Option<PairView>>,
    pub notices: Vec<Notice>,
    /// Seconds that this PC's clock is ahead of UTC.
    pub zone: u64,
    /// What went to the phone.
    pub paired: Vec<Option<PairedPhone>>,
    pub asks: Vec<PhoneAsk>,
    pub phone_closed: Vec<RequestId>,
    pub missing: Vec<([u8; 32], bool)>,
    pub phone_signed: Vec<(RequestId, bool)>,
    pub not_accepted: Vec<RequestId>,
    pub link_keys: Vec<KeyView>,
    pub link_vault: Option<(Option<Duration>, usize)>,
    /// The secrets the link was given to listen for, and until when.
    pub secrets: Vec<([u8; 32], Duration)>,
    /// How often it was told that a pairing ended.
    pub ended: usize,
    /// What the desktop was told to show for pairing.
    pub scans: Vec<Option<ScanView>>,
}

#[derive(Clone, Default)]
pub struct Fake(pub Arc<Mutex<World>>);

struct Request(Fake);

impl HelloRequest for Request {
    fn cancel(&self) {
        self.0.0.lock().unwrap().cancelled += 1;
    }
}

impl Hello for Fake {
    fn sign(&self, message: Vec<u8>, done: HelloDone) -> Box<dyn HelloRequest> {
        self.0.lock().unwrap().asked.push((message, Some(done)));
        Box::new(Request(self.clone()))
    }
    fn sign_new(&self, message: Vec<u8>, done: HelloDone) -> Box<dyn HelloRequest> {
        self.0.lock().unwrap().may_create += 1;
        self.sign(message, done)
    }
}

impl Desktop for Fake {
    fn locked(&self) -> bool {
        self.0.lock().unwrap().locked
    }
    fn show_row(&self, view: RowView) {
        self.0.lock().unwrap().shown.push(view);
    }
    fn approving(&self, rows: Vec<RequestId>) {
        self.0.lock().unwrap().approving.push(rows);
    }
    fn close_row(&self, id: RequestId) {
        self.0.lock().unwrap().closed.push(id);
    }
    fn windows(&self, rows: Vec<WindowRow>) {
        self.0.lock().unwrap().rows = rows;
    }
    fn window_opened(&self, row: WindowRow) {
        self.0.lock().unwrap().opened.push(row);
    }
    fn log(&self, entry: LogEntry) {
        let mut world = self.0.lock().unwrap();
        let takes = std::mem::take(&mut world.log_takes);
        world.now += takes;
        world.log.push(entry);
    }
    fn keys(&self, view: KeysView) {
        self.0.lock().unwrap().keys = view;
    }
    fn managed(&self, ticket: u64, news: News) {
        self.0.lock().unwrap().news.push((ticket, news));
    }
    fn vault(&self, view: VaultView) {
        self.0.lock().unwrap().vault = Some(view);
    }
    fn scan(&self, view: Option<ScanView>) {
        self.0.lock().unwrap().scans.push(view);
    }
    fn pairing(&self, view: Option<PairView>) {
        self.0.lock().unwrap().offers.push(view);
    }
    fn notify(&self, notice: Notice) {
        self.0.lock().unwrap().notices.push(notice);
    }
}

impl PhoneLink for Fake {
    fn paired(&self, phone: Option<&PairedPhone>) {
        self.0.lock().unwrap().paired.push(phone.cloned());
    }
    fn ask(&self, ask: PhoneAsk) -> bool {
        if ask.sign.len() > keygate_wire::ipc::MAX_REQUEST
            || ask.bind.as_ref().is_some_and(|b| b.len() > keygate_wire::ipc::MAX_REQUEST)
        {
            return false;
        }
        self.0.lock().unwrap().asks.push(ask);
        true
    }
    fn closed(&self, id: RequestId, signed: bool) {
        let mut world = self.0.lock().unwrap();
        world.phone_closed.push(id);
        world.phone_signed.push((id, signed));
    }
    fn not_accepted(&self, id: RequestId) {
        self.0.lock().unwrap().not_accepted.push(id);
    }
    fn ask_unlock(&self) {
        self.0.lock().unwrap().unlock_asked += 1;
    }
    fn unlock_over(&self) {
        self.0.lock().unwrap().unlock_over += 1;
    }
    fn keys(&self, keys: &[KeyView]) {
        self.0.lock().unwrap().link_keys = keys.to_vec();
    }
    fn vault(&self, until: Option<Duration>, missing: usize) {
        self.0.lock().unwrap().link_vault = Some((until, missing));
    }
    fn warm_offer(&self, _: Option<keygate_wire::ipc::WarmOffer>) {}
    fn start_pairing(&self, secret: [u8; 32], until: Duration) {
        self.0.lock().unwrap().secrets.push((secret, until));
    }
    fn end_pairing(&self) {
        self.0.lock().unwrap().ended += 1;
    }
    fn not_in_vault(&self, key: [u8; 32], locked: bool) {
        self.0.lock().unwrap().missing.push((key, locked));
    }
}

impl Clock for Fake {
    fn now(&self) -> Duration {
        self.0.lock().unwrap().now
    }
    fn wall(&self) -> u64 {
        WALL + self.now().as_secs()
    }
    fn local(&self) -> u64 {
        self.wall() + self.0.lock().unwrap().zone
    }
}

/// A line of known_hosts.
pub fn known_host(names: &str, n: u8) -> String {
    format!("{names} ssh-ed25519 {}\n", Base64::encode_string(&blob(&signing_key(n))))
}

pub fn user_key(k: u8) -> SigningKey {
    signing_key(10 + k)
}

/// Key `k`, sealed for the fake Hello and pinned to server `k`.
pub fn record(k: u8) -> Record {
    let challenge = [k; 32];
    let settings = Settings {
        comment: format!("key {k}"),
        time: WindowTime::Hour,
        end_on_lock: false,
        shared: false,
        pinned: vec![Pinned { name: format!("server{k}"), key: blob(&signing_key(20 + k)) }],
    };
    let seed = user_key(k).to_bytes();
    Record::seal(&seed, settings, challenge, &hello_signature(&hello_message(&challenge))).unwrap()
}

/// A login for key `k` on a connection bound to server `h`.
pub fn login(k: u8, h: u8, sid: u8) -> SignRequest {
    messages(k, h, sid).0
}

/// That login, and the two messages it came in.
pub fn messages(k: u8, h: u8, sid: u8) -> (SignRequest, Raw) {
    let sid = [sid; 32];
    let key = blob(&user_key(k));
    let mut conn = Connection::new();
    let bind = bind(&signing_key(20 + h), &sid, false);
    conn.handle(&bind);
    let sign = sign_msg(&key, &userauth(&sid, &key, PUBLICKEY, None));
    match conn.handle(&sign) {
        Incoming::Sign(r) => (r, Raw { bind: Some(bind), sign }),
        other => panic!("{other:?}"),
    }
}

pub fn tag(session: u8, nonce: u8, wall: u64) -> String {
    let sk = p384::ecdsa::SigningKey::from_slice(&[30 + session; 48]).unwrap();
    proof::encode(&sk, &format!("session {session}"), [nonce; 16], wall).unwrap()
}

/// Whether `reply` is the signature of the request's data by its key.
pub fn signed(reply: &[u8], request: &SignRequest) -> bool {
    let Some(bytes) = reply.last_chunk::<64>() else { return false };
    let k = (0..4).find(|&k| blob(&user_key(k)) == request.key().blob()).unwrap();
    reply == signature(bytes) && user_key(k).verifying_key().verify(request.data(), &Signature::from_bytes(bytes)).is_ok()
}

pub struct Rig {
    pub broker: Broker<Fake, Fake, Fake>,
    pub fake: Fake,
    pub sender: Sender<Msg>,
    receiver: Receiver<Msg>,
}

impl Rig {
    /// Keys 0 and 1, and the vault unlocked.
    pub fn new() -> Rig {
        Rig::with(Fake::default()).unlocked()
    }
    /// Keys 0 and 1 in a folder of their own, and the vault locked.
    pub fn with(fake: Fake) -> Rig {
        static NEXT: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);
        let next = NEXT.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        let dir = temp(&format!("rig-{next}"));
        let records = vec![record(0), record(1)];
        records.iter().for_each(|r| keygate_host::files::save(&dir, r).unwrap());
        Rig::in_folder(fake, dir, records)
    }
    /// Unlocks the vault for 20 hours, and forgets what it took.
    pub fn unlocked(mut self) -> Rig {
        self.unlock(VaultTime::Hours20);
        self.world(|w| {
            w.asked.clear();
            w.news.clear();
            w.log.clear();
            w.may_create = 0;
        });
        self
    }
    /// The Unlock or Refresh button, with every touch it takes.
    pub fn unlock(&mut self, time: VaultTime) {
        self.send(Msg::Manage { ticket: 0, job: Job::Unlock { time } });
        while self.world(|w| w.asked.iter().any(|a| a.1.is_some())) {
            self.answer(None);
        }
    }
    pub fn in_folder(fake: Fake, dir: std::path::PathBuf, records: Vec<Record>) -> Rig {
        let (sender, receiver) = channel();
        let world = fake.clone();
        world.0.lock().unwrap().known_hosts.get_or_insert_with(|| known_host("known-one", 21));
        let known_hosts: KnownHosts = Box::new(move || world.0.lock().unwrap().known_hosts.take());
        let broker = Broker::new(dir, records, known_hosts, fake.clone(), fake.clone(), fake.clone(), sender.clone());
        let broker = broker.with_phone(Box::new(fake.clone()));
        Rig { broker, fake, sender, receiver }
    }
    /// With another way to the phone than the fake's own.
    pub fn linked(self, link: impl FnOnce(&Sender<Msg>) -> Box<dyn PhoneLink>) -> Rig {
        let link = link(&self.sender);
        Rig { broker: self.broker.with_phone(link), ..self }
    }
    /// Delivers what arrives next from another thread.
    pub fn receive(&mut self, within: Duration) -> bool {
        let Ok(msg) = self.receiver.recv_timeout(within) else { return false };
        self.broker.handle(msg);
        true
    }
    pub fn world<T>(&self, f: impl FnOnce(&mut World) -> T) -> T {
        f(&mut self.fake.0.lock().unwrap())
    }
    pub fn send(&mut self, msg: Msg) {
        self.broker.handle(msg);
    }
    /// Delivers what Hello sent back.
    pub fn pump(&mut self) {
        while let Ok(msg) = self.receiver.try_recv() {
            self.broker.handle(msg);
        }
    }
    pub fn sign(&mut self, conn: u64, request: SignRequest, tag: Option<String>) -> Receiver<Vec<u8>> {
        let raw = Raw { bind: None, sign: sign_msg(request.key().blob(), request.data()) };
        self.send_sign(conn, request, raw, tag)
    }
    /// As [`Rig::sign`] with [`login`], with the messages that the phone is given to check.
    pub fn sign_login(&mut self, conn: u64, k: u8, h: u8, sid: u8, tag: Option<String>) -> Receiver<Vec<u8>> {
        let (request, raw) = messages(k, h, sid);
        self.send_sign(conn, request, raw, tag)
    }
    fn send_sign(&mut self, conn: u64, request: SignRequest, raw: Raw, tag: Option<String>) -> Receiver<Vec<u8>> {
        let (reply, answer) = channel();
        self.send(Msg::Sign { conn, request, raw, tag, command: "ssh.exe host".into(), reply });
        answer
    }
    /// The user answers the newest row.
    pub fn click(&mut self, choice: Choice) {
        let id = self.world(|w| w.shown.last().unwrap().id);
        self.answer_rows(vec![id], choice);
    }
    /// The row numbered `n` in order of appearance, from 0.
    pub fn id(&self, n: usize) -> RequestId {
        self.world(|w| w.shown[n].id)
    }
    pub fn answer_rows(&mut self, rows: Vec<RequestId>, choice: Choice) {
        self.send(Msg::Click { rows, choice });
    }
    /// The oldest Hello request still waiting gets `result`; `None`: the right signature.
    pub fn answer(&mut self, result: Option<HelloResult>) {
        let (message, done) =
            self.world(|w| w.asked.iter_mut().find_map(|(m, d)| d.take().map(|d| (m.clone(), d))).expect("Hello not asked"));
        done(result.unwrap_or_else(|| Ok(hello_signature(&message).into())));
        self.pump();
    }
    pub fn results(&self) -> Vec<&'static str> {
        self.world(|w| w.log.iter().map(|e| e.result).collect())
    }
}

/// The phone's approval key, a throwaway one.
pub fn phone_key(n: u8) -> p256::ecdsa::SigningKey {
    p256::ecdsa::SigningKey::from_slice(&[n; 32]).unwrap()
}

pub fn point(n: u8) -> [u8; 65] {
    phone_key(n).verifying_key().to_sec1_point(false).as_bytes().try_into().unwrap()
}

pub fn connection_point(n: u8) -> [u8; 97] {
    p384::ecdsa::SigningKey::from_slice(&[n; 48]).unwrap().verifying_key().to_sec1_point(false).as_bytes().try_into().unwrap()
}

pub fn paired_phone() -> PairedPhone {
    PairedPhone { pairing: [3; 16], approval: point(5), connection: connection_point(6), name: "Pixel".into(), unlock: None }
}

/// An empty folder of this test run.
pub fn temp(name: &str) -> std::path::PathBuf {
    let dir = std::path::Path::new(env!("CARGO_TARGET_TMPDIR")).join(format!("{name}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    dir
}
