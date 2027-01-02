//! The vault and the paired phone: unlocking, what goes to the phone and what comes back, pairing and removing it.
//!
//! The vault's jobs go through the same one Hello request at a time as the Keys tab's. Unlocking takes a touch for each key
//! whose copy is missing or out of date, and the vault's own last. The seeds wait in the job until then and are wiped with
//! it, however it ends. Nothing here has any network code; a [`PhoneLink`] carries requests to the phone.

use std::collections::VecDeque;
use std::io::Read;

use keygate_core::approval;
use keygate_core::machine::VaultTime;
use keygate_wire::ipc::{ConnectMode, NetHint, Reach, Transport};
use keygate_wire::qr::{Endpoint, Qr, format_endpoints, parse_endpoints};

use super::keys::Step;
use super::*;
use crate::files;
use crate::pairing::{self, Attempt};
use crate::store::{MAX_FILE, new_challenge};
use crate::vault::{self, Entry, PairedPhone, Vault};

/// How long the QR code's secret counts.
pub const SCAN_WAIT: Duration = Duration::from_secs(120);
/// How long the pairing code waits for Confirm.
pub const PAIR_WAIT: Duration = Duration::from_secs(120);
/// Characters of a phone's name.
const MAX_PHONE_NAME: usize = 40;
/// The hour of the PC's clock at which a new day starts for the morning notice, and at which the morning ends.
const MORNING: std::ops::Range<u64> = 4..12;

const NO_PHONE: &str = "No phone is paired.";
const VAULT_GONE: &str = "The vault file is gone. Remove the phone and pair it again.";
const PAIRING_ENDED: &str = "The pairing ended. Start it again on the phone.";
const BAD_VAULT: &str = "The vault file could not be read.";
const NOT_OPENED: &str = "The vault did not open: it was changed, or Windows Hello was reset.";
const OTHER_PHONE: &str = "The vault belongs to another phone. Remove the phone and pair it again.";
const OTHER_VAULT: &str = "The vault file is not the one Keygate started with. Quit Keygate and start it again.";
const NO_RANDOM: &str = "Windows gave no random numbers.";

/// The two messages a request came in, as the client sent them, for the phone to check itself.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Raw {
    /// `session-bind@openssh.com`, if one was accepted.
    pub bind: Option<Vec<u8>>,
    pub sign: Vec<u8>,
}

/// A request for the phone. It checks the login itself and signs what [`approval::Request`] makes of these.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PhoneAsk {
    pub id: RequestId,
    pub pairing: [u8; 16],
    pub nonce: [u8; 32],
    pub bind: Option<Vec<u8>>,
    pub sign: Vec<u8>,
    /// The session proof.
    pub proof: Option<String>,
    /// As the client reported it.
    pub command: String,
    /// The time to offer first. `None`: Once only.
    pub window: Option<WindowTime>,
    /// Whether the key is shared: the phone signs it, and shows that a window covers every session.
    pub shared: bool,
    /// When it is refused if nobody answers, on the [`Clock::now`] scale.
    pub until: Duration,
}

/// What the bridge to the phone is told. Every call returns at once.
pub trait PhoneLink: Send {
    /// Which phone to serve, at start and whenever it changes.
    fn paired(&self, phone: Option<&PairedPhone>);
    /// Returns `false` if the request could not be accepted for phone delivery (e.g. over size limit).
    fn ask(&self, ask: PhoneAsk) -> bool;
    /// The row of an earlier [`PhoneLink::ask`] is gone; `signed`: with a signature.
    fn closed(&self, id: RequestId, signed: bool);
    /// An approval of that row did not pass a check, so it still waits.
    fn not_accepted(&self, id: RequestId);
    /// A request waits at the PC for the vault to be unlocked. The phone says so, and nothing about the request.
    fn ask_unlock(&self);
    /// Nothing waits for that any more, though the vault is still locked.
    fn unlock_over(&self);
    /// A request was refused because the vault does not offer its key; `locked`: because it is locked.
    fn not_in_vault(&self, key: [u8; 32], locked: bool);
    /// The keys and their pinned servers, at start and whenever they change.
    fn keys(&self, keys: &[KeyView]);
    /// When the open vault closes, on the [`Clock::now`] scale (`None`: it is closed), and how many keys it does not offer.
    fn vault(&self, until: Option<Duration>, missing: usize);
    /// Armed warm phone-unlock offer (`None`: disarmed).
    fn warm_offer(&self, offer: Option<keygate_wire::ipc::WarmOffer>);
    /// Listen for a phone that sends this secret.
    fn start_pairing(&self, secret: [u8; 32], until: Duration);
    /// No phone is being paired any more.
    fn end_pairing(&self);
}

/// No way to any phone yet.
pub(super) struct NoPhone;

impl PhoneLink for NoPhone {
    fn paired(&self, _: Option<&PairedPhone>) {}
    fn ask(&self, _: PhoneAsk) -> bool {
        false
    }
    fn closed(&self, _: RequestId, _: bool) {}
    fn not_accepted(&self, _: RequestId) {}
    fn ask_unlock(&self) {}
    fn unlock_over(&self) {}
    fn not_in_vault(&self, _: [u8; 32], _: bool) {}
    fn keys(&self, _: &[KeyView]) {}
    fn vault(&self, _: Option<Duration>, _: usize) {}
    fn warm_offer(&self, _: Option<keygate_wire::ipc::WarmOffer>) {}
    fn start_pairing(&self, _: [u8; 32], _: Duration) {}
    fn end_pairing(&self) {}
}

/// What the bridge hands in, as [`Msg::Phone`]. None of it is believed without a check.
pub enum FromPhone {
    /// The phone signed this choice for this row, with its approval key: DER, as `docs/APPROVAL.md` has it.
    Approve {
        row: RequestId,
        choice: Option<WindowTime>,
        signature: Vec<u8>,
    },
    Deny {
        row: RequestId,
    },
    /// A phone that scanned the QR code.
    Pair(Attempt),
    /// While pairing: what goes into the QR code, with `address` as comma-separated endpoints.
    Listening {
        fingerprint: [u8; 32],
        address: String,
        reach: Reach,
        transports: Vec<Transport>,
        hints: Vec<NetHint>,
    },
    /// Whether pushes can be sent.
    Push(bool),
    /// Encrypted warm unlock/refresh reply from the paired phone.
    WarmUnlock {
        epoch: u64,
        ephemeral_pub: [u8; keygate_core::warm::P384_POINT_LEN],
        kem_ciphertext: Vec<u8>,
        ciphertext: Vec<u8>,
    },
    /// Paired phone requested soft "Lock now".
    LockVault,
}

/// What the window and the tray show about the vault.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct VaultView {
    /// When the vault locks, on the [`Clock::now`] scale. `None`: it is locked.
    pub unlocked_until: Option<Duration>,
    /// The time picked last, which the next unlock or refresh is offered with.
    pub time: VaultTime,
    /// Why the last unlock did not work.
    pub problem: Option<String>,
    pub phone: Option<PhoneView>,
}

/// About the paired phone.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PhoneView {
    pub name: String,
    /// Keys that the unlocked vault does not offer to it.
    pub missing: usize,
    /// False: the phone gets no pushes.
    pub notifications: bool,
    /// True if warm split-secret phone unlock is enabled for this pairing.
    pub warm_enabled: bool,
    /// When warm phone unlock expires on [`Clock::now`] (`None`: not armed).
    pub warm_until: Option<Duration>,
}

/// A pairing that waits for the phone to scan.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ScanView {
    /// The text of the QR code. `None`: there is none yet, or `reach` says why not.
    pub qr: Option<String>,
    /// `None`: the bridge has not said.
    pub reach: Option<Reach>,
    /// Active transports included in the QR code.
    pub transports: Vec<Transport>,
    /// Structured network diagnostics (e.g. Public Wi-Fi, Public VPN index, invalid `endpoints.txt`).
    pub hints: Vec<NetHint>,
    /// Validation or I/O error from the inline manual endpoint field.
    pub manual_error: Option<String>,
}

impl ScanView {
    pub fn starting() -> Self {
        ScanView { qr: None, reach: None, transports: Vec::new(), hints: Vec::new(), manual_error: None }
    }
}

/// A pairing to confirm.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PairView {
    pub offer: u64,
    pub name: String,
    /// To compare with the phone's.
    pub code: String,
}

/// Something to tell the user who is not looking. A click on it opens the window, never Hello's prompt.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Notice {
    /// The vault locked by itself.
    VaultClosed,
    /// The vault is locked at the first unlock of the screen of a morning.
    Morning,
    /// It is unlocked at that unlock, but locks during the day.
    ClosesToday,
    /// A request was refused because the vault did not offer this key to the phone.
    NotInVault(String),
    /// A request for this key was refused because the vault and the screen are locked.
    RefusedLocked(String),
}

/// A QR code that is out: what the phone that scanned it has to send back.
pub(super) struct Scan {
    secret: [u8; 32],
    pub(super) until: Duration,
    /// The certificate's fingerprint and the address, once they are in the code.
    shown: Option<([u8; 32], String)>,
    /// Last published view, preserved so a typo in the custom address box never blanks a working QR or reset button.
    last_view: ScanView,
}

impl Scan {
    fn matches(&self, attempt: &Attempt) -> bool {
        let Some((fingerprint, address)) = &self.shown else { return false };
        same(&attempt.secret, &self.secret) && attempt.fingerprint == *fingerprint && attempt.address == *address
    }
}

/// Compares in a time that does not depend on where they differ.
fn same(a: &[u8], b: &[u8]) -> bool {
    a.len() == b.len() && std::hint::black_box(a.iter().zip(b).fold(0, |all, (x, y)| all | (x ^ y))) == 0
}

/// A phone that waits for Confirm.
pub(super) struct Offer {
    id: u64,
    phone: PairedPhone,
    pub(super) until: Duration,
}

pub(super) struct VaultKey {
    signer: SigningKey,
    /// Of the key file it came from.
    file_hash: [u8; 32],
}

/// Unlocking or refreshing the vault, or writing the first one.
pub(super) struct VaultJob {
    /// For how long.
    time: VaultTime,
    /// The vault as it was read, not yet believed. `None`: there is none, and this makes it.
    old: Option<Vault>,
    challenge: [u8; 32],
    /// Keys that need their own touch first, each with the hash of its file.
    todo: VecDeque<(Record, [u8; 32])>,
    /// The seeds those touches opened.
    fresh: Vec<(Entry, Zeroizing<[u8; 32]>)>,
}

impl VaultJob {
    /// What Hello signs next, and whether its credential may have to be made.
    pub(super) fn message(&self) -> (Vec<u8>, bool) {
        match self.todo.front() {
            Some((record, _)) => (hello_message(&record.challenge), false),
            None => (vault::hello_message(&self.challenge), self.old.is_none()),
        }
    }
}

/// What a touch of a vault job led to.
pub(super) enum Touched {
    /// Another touch is needed.
    Next(Box<VaultJob>),
    Done(Result<(), String>),
}

impl<H: Hello, D: Desktop, C: Clock> Broker<H, D, C> {
    /// With the way to the phone. It is told at once which phone there is.
    pub fn with_phone(mut self, link: Box<dyn PhoneLink>) -> Self {
        self.link = link;
        self.link.paired(self.phone.as_ref());
        if let Some(view) = &self.view {
            self.link.keys(&view.keys);
        }
        let (until, missing) = self.link_vault();
        self.link.vault(until, missing);
        self
    }

    /// How many of the vault's private keys are in memory.
    pub fn vault_keys(&self) -> usize {
        self.vault_keys.len()
    }

    pub(super) fn phone_says(&mut self, from: FromPhone) {
        match from {
            FromPhone::Approve { row, choice, signature } => {
                self.phone_approval(row, choice, &signature);
                // Whatever was wrong with it, the phone is to hear that it did not count.
                if self.on_phone.contains(&row) {
                    self.link.not_accepted(row);
                }
            }
            FromPhone::Deny { row } => {
                if self.machine.rows().any(|r| r.id == row && r.phone) {
                    self.why = "denied from the phone";
                    self.event(Event::Deny(vec![row]));
                }
            }
            FromPhone::Pair(attempt) => self.offer_pairing(&attempt),
            FromPhone::Listening { fingerprint, address, reach, transports, hints } => {
                self.listening(fingerprint, &address, reach, transports, hints);
            }
            FromPhone::Push(ready) => self.notifications = ready,
            FromPhone::WarmUnlock { epoch, ephemeral_pub, kem_ciphertext, ciphertext } => {
                self.phone_warm_unlock(epoch, ephemeral_pub, kem_ciphertext, ciphertext);
            }
            FromPhone::LockVault => self.lock_now(),
        }
    }

    /// Whether pairing can go on: the vault is unlocked and someone is at the screen.
    fn pairable(&self) -> bool {
        self.machine.vault().is_some() && !self.suspended && !self.desktop.locked()
    }

    /// The user wants to pair a phone: a new secret, for which the bridge listens.
    pub(super) fn start_pairing(&mut self) {
        self.event(Event::Tick);
        let busy = self.phone.is_some() || self.scan.is_some() || self.offer.is_some() || self.managing.is_some();
        if busy || !self.pairable() {
            return;
        }
        self.begin_scan();
    }

    /// Starts (or restarts) a scan with a fresh secret.
    fn begin_scan(&mut self) {
        if !self.pairable() {
            return;
        }
        let mut secret = [0; 32];
        if getrandom::fill(&mut secret).is_err() {
            return;
        }
        let until = self.clock.now() + SCAN_WAIT;
        let initial = ScanView::starting();
        self.scan = Some(Scan { secret, until, shown: None, last_view: initial.clone() });
        self.pairing_open = true;
        self.link.start_pairing(secret, until);
        self.desktop.scan(Some(initial));
    }

    fn listening(&mut self, fingerprint: [u8; 32], address: &str, reach: Reach, transports: Vec<Transport>, hints: Vec<NetHint>) {
        let Some(scan) = &mut self.scan else { return };
        let parsed = (reach == Reach::Ready).then(|| parse_endpoints(address)).flatten();
        let formatted = parsed.as_ref().map(|eps| format_endpoints(eps));

        // Freeze endpoints per pairing: if the address changes after a QR was already shown, restart with a new secret
        // so the phone and PC can never hash different address strings for the pairing code.
        if let Some((old_fp, old_addr)) = &scan.shown {
            let unchanged = formatted.as_deref() == Some(old_addr.as_str()) && fingerprint == *old_fp;
            if !unchanged {
                self.begin_scan();
                return;
            }
        } else if let Some(addr) = formatted {
            scan.shown = Some((fingerprint, addr));
        }

        let qr = parsed.map(|endpoints| Qr { endpoints, fingerprint, secret: scan.secret }.text());
        let view = ScanView { qr, reach: Some(reach), transports, hints, manual_error: None };
        scan.last_view = view.clone();
        self.desktop.scan(Some(view));
    }

    pub(super) fn apply_connect_mode(&mut self, mode: ConnectMode, custom: Option<&str>) {
        self.event(Event::Tick);
        let busy = self.phone.is_some() || self.offer.is_some() || self.managing.is_some();
        if busy || !self.pairable() {
            return;
        }
        let base = self.scan.as_ref().map_or_else(ScanView::starting, |s| s.last_view.clone());
        if mode == ConnectMode::Custom {
            let Some(ep) = custom.and_then(normalize_manual_endpoint).and_then(|s| Endpoint::parse(&s)) else {
                self.desktop.scan(Some(ScanView {
                    manual_error: Some("Enter IP:port or hostname:port (e.g. 192.168.1.10 or pc.local:7390).".into()),
                    ..base
                }));
                return;
            };
            if let Err(e) = files::save_endpoints(&self.dir, &format!("{}\n", ep.format())) {
                self.desktop.scan(Some(ScanView { manual_error: Some(format!("Could not save endpoints.txt: {e}")), ..base }));
                return;
            }
        }
        if let Err(e) = files::save_connect_mode(&self.dir, mode) {
            self.desktop.scan(Some(ScanView { manual_error: Some(format!("Could not save bridge-mode.txt: {e}")), ..base }));
            return;
        }
        self.begin_scan();
    }

    pub(super) fn set_manual_endpoint(&mut self, raw: &str) {
        let Some(base) = self.scan.as_ref().map(|s| s.last_view.clone()) else {
            return;
        };
        let normalized = normalize_manual_endpoint(raw);
        let Some(ep) = normalized.and_then(|s| Endpoint::parse(&s)) else {
            self.desktop.scan(Some(ScanView {
                manual_error: Some("Enter IP:port or hostname:port (e.g. 192.168.1.10 or pc.local:7390).".into()),
                ..base
            }));
            return;
        };
        if let Err(e) = files::save_endpoints(&self.dir, &format!("{}\n", ep.format())) {
            self.desktop.scan(Some(ScanView { manual_error: Some(format!("Could not save endpoints.txt: {e}")), ..base }));
            return;
        }
        let _ = files::save_connect_mode(&self.dir, ConnectMode::Custom);
        self.begin_scan();
    }

    pub(super) fn clear_manual_endpoint(&mut self) {
        let Some(base) = self.scan.as_ref().map(|s| s.last_view.clone()) else {
            return;
        };
        if let Err(e) = files::backup_endpoints(&self.dir) {
            self.desktop.scan(Some(ScanView { manual_error: Some(format!("Could not reset endpoints.txt: {e}")), ..base }));
            return;
        }
        let _ = files::save_connect_mode(&self.dir, ConnectMode::Auto);
        self.begin_scan();
    }

    /// The QR code goes, and with it its secret.
    pub(super) fn drop_scan(&mut self) {
        if self.scan.take().is_some() {
            self.desktop.scan(None);
        }
    }

    /// Tells the bridge once that the pairing it listens for is over.
    pub(super) fn check_pairing(&mut self) {
        let pairing = self.scan.is_some() || self.offer.is_some() || self.managing_pairing();
        if self.pairing_open && !pairing {
            self.pairing_open = false;
            self.link.end_pairing();
        }
    }

    /// Checks the signature against the row as keygate has it. Anything else is dropped, and the row keeps waiting.
    fn phone_approval(&mut self, row: RequestId, choice: Option<WindowTime>, signature: &[u8]) {
        // Nothing is approved while a job waits for Hello.
        if self.managing.is_some() {
            return;
        }
        self.event(Event::Tick);
        // The screen itself decides what the phone may choose.
        self.look_at_lock();
        let (Some(phone), Some(request)) = (self.machine.phone(), self.machine.phone_request(row)) else { return };
        let key = request.key.clone();
        let Ok(approval) = approval::verify(&phone.key, &request, choice, signature) else { return };
        // A file changed outside keygate, which no job told the machine about.
        let unchanged = self.vault_keys.get(&key).map(|v| v.file_hash);
        if unchanged.is_none_or(|hash| self.records.get(&key).and_then(|r| self.present(r)) != Some(hash)) {
            let was_on_phone = self.on_phone.contains(&row);
            self.event(Event::DropVaultKey(key));
            if was_on_phone && self.waiting.contains_key(&row) {
                self.link.not_accepted(row);
            }
            return;
        }
        self.why = TIMED_OUT;
        self.event(Event::PhoneApproval { row, approval });
    }

    /// The hash of this key's file, if it is still the one keygate uses.
    fn present(&self, record: &Record) -> Option<[u8; 32]> {
        let mut bytes = vec![];
        let file = std::fs::File::open(files::key_path(&self.dir, &record.public)).ok()?;
        file.take(MAX_FILE as u64 + 1).read_to_end(&mut bytes).ok()?;
        (Record::decode(&bytes).ok()? == *record).then(|| vault::file_hash(&bytes))
    }

    fn offer_pairing(&mut self, attempt: &Attempt) {
        let busy = self.phone.is_some() || self.offer.is_some() || self.managing.is_some();
        let now = self.clock.now();
        if busy || !self.pairable() {
            return;
        }
        // Only what the code that is out said, and once.
        if self.scan.take_if(|s| now < s.until && s.matches(attempt)).is_none() {
            return;
        }
        // The offer first, so that the window has it before the code goes.
        self.offer_phone(attempt, now + PAIR_WAIT);
        self.desktop.scan(None);
    }

    fn offer_phone(&mut self, attempt: &Attempt, until: Duration) {
        let (Ok(approval), Ok(connection)) = (attempt.approval[..].try_into(), attempt.connection[..].try_into()) else {
            return;
        };
        let name: String = clean(&attempt.name).trim().chars().take(MAX_PHONE_NAME).collect();
        let name = if name.is_empty() { "phone".into() } else { name };
        let mut pairing = [0; 16];
        if getrandom::fill(&mut pairing).is_err() {
            return;
        }
        let unlock = match &attempt.unlock {
            None => None,
            Some(bytes) => {
                if keygate_core::warm::Rsa2048PublicKey::from_spki_der(bytes).is_err() {
                    return;
                }
                Some(bytes.clone())
            }
        };
        let phone = PairedPhone { pairing, approval, connection, name, unlock };
        let approval_ok = keygate_core::approval::PhoneKey::from_sec1(&phone.approval).is_ok();
        let conn_ok = phone.connection[0] == 4 && p384::PublicKey::from_sec1_bytes(&phone.connection).is_ok();
        if !approval_ok || !conn_ok {
            return;
        }
        self.offers += 1;
        let view = PairView { offer: self.offers, name: phone.name.clone(), code: pairing::code(attempt) };
        self.offer = Some(Offer { id: self.offers, phone, until });
        self.desktop.pairing(Some(view));
    }

    /// The offer that nobody confirmed goes, and with it the right to confirm it.
    pub(super) fn drop_offer(&mut self) {
        if self.offer.take().is_some() {
            self.desktop.pairing(None);
        }
    }

    pub(super) fn refuse_pairing(&mut self, offer: u64) {
        if self.offer.as_ref().is_some_and(|o| o.id == offer) {
            self.offer = None;
        }
    }

    pub(super) fn check_offer(&mut self) {
        let (now, locked) = (self.clock.now(), self.desktop.locked() || self.machine.vault().is_none());
        let over = |until: Duration| now >= until || locked;
        if self.scan.as_ref().is_some_and(|s| over(s.until)) {
            self.drop_scan();
        }
        if self.offer.as_ref().is_some_and(|o| over(o.until)) {
            self.drop_offer();
        }
    }

    /// What to do about a vault file that cannot be used.
    fn advice(&self, why: &str) -> String {
        match self.phone {
            Some(_) => format!("{why} Remove the phone and pair it again."),
            None => format!("{why} Delete {} and unlock again.", files::vault_path(&self.dir).display()),
        }
    }

    pub(super) fn prepare_unlock(&self, time: VaultTime) -> Result<Step, String> {
        let old = files::load_vault(&self.dir).map_err(|_| self.advice(BAD_VAULT))?;
        let (challenge, todo) = match &old {
            // What the file says it has is not believed yet: it only says which keys to ask for.
            Some(old) => (old.challenge, self.to_copy(|entry| !old.entries.contains(entry))),
            // The phone keygate knows came from the file that was there, and nothing has shown that the user paired it. A
            // new vault must not take it over.
            None if self.phone.is_some() => return Err(VAULT_GONE.into()),
            None => (new_challenge().map_err(|_| NO_RANDOM)?, self.to_copy(|_| true)),
        };
        Ok(Step::Vault(Box::new(VaultJob { time, old, challenge, todo, fresh: vec![] })))
    }

    /// The vault that the phone is added to.
    pub(super) fn prepare_pairing(&mut self, offer: u64) -> Result<Step, String> {
        let offer = self.offer.take_if(|o| o.id == offer).ok_or(PAIRING_ENDED)?;
        let found = files::load_vault(&self.dir).ok().flatten().filter(|v| v.phone.is_none());
        let challenge = found.ok_or_else(|| self.advice(BAD_VAULT))?.challenge;
        Ok(Step::Pair { phone: offer.phone, challenge })
    }

    /// The keys whose files are in order and whose copy `wanted` says to make.
    fn to_copy(&self, wanted: impl Fn(&Entry) -> bool) -> VecDeque<(Record, [u8; 32])> {
        let present = |r: &Record| Some((r.clone(), self.present(r)?));
        let copies = self.records.values().filter_map(present);
        copies.filter(|(r, file_hash)| wanted(&Entry { public: r.public, file_hash: *file_hash })).collect()
    }

    /// A touch of a vault job. A key whose touch was cancelled, or did not open it, is left out.
    pub(super) fn vault_touch(&mut self, mut job: Box<VaultJob>, result: &HelloResult) -> Touched {
        if let Some((record, file_hash)) = job.todo.pop_front() {
            if let Ok(seed) = result.as_ref().map_err(|_| ()).and_then(|s| record.unlock(s).map_err(|_| ())) {
                job.fresh.push((Entry { public: record.public, file_hash }, seed));
            }
            return Touched::Next(job);
        }
        Touched::Done(match result {
            Err(HelloError::Cancelled) => Err("Windows Hello was cancelled.".into()),
            Err(HelloError::Failed) => Err("Windows Hello did not work. Was it reset?".into()),
            Ok(signature) => self.open_vault(*job, signature),
        })
    }

    /// Writes the phone into the vault, and only once that is done, pairs it. `now` is when the vault was last found
    /// unlocked, so that it cannot lock in between.
    pub(super) fn pair(
        &mut self,
        phone: PairedPhone,
        challenge: [u8; 32],
        signature: &[u8],
        now: Duration,
    ) -> Result<(), String> {
        let old = files::load_vault(&self.dir).ok().flatten().filter(|v| v.phone.is_none());
        let old = old.ok_or_else(|| self.advice(BAD_VAULT))?;
        let seeds = old.open(signature).map_err(|_| self.advice(NOT_OPENED))?;
        let keys: Vec<_> = old.entries.iter().copied().zip(seeds).collect();
        let machine_phone = phone.machine_phone().ok_or(PAIRING_ENDED)?;
        self.write_vault(Some(&phone), challenge, &keys, signature)?;
        self.event_at(now, Event::Pair(machine_phone));
        self.log_phone("phone paired", &phone.name);
        self.phone = Some(phone);
        self.problem = None;
        self.link.paired(self.phone.as_ref());
        self.arm_warm_from_vault_keys();
        Ok(())
    }

    fn write_vault(
        &self,
        phone: Option<&PairedPhone>,
        challenge: [u8; 32],
        keys: &[(Entry, Zeroizing<[u8; 32]>)],
        signature: &[u8],
    ) -> Result<(), String> {
        let why = |e: &dyn std::fmt::Debug| format!("Could not write the vault: {e:?}");
        let vault = Vault::seal(phone.cloned(), challenge, keys, signature).map_err(|e| why(&e))?;
        files::save_vault(&self.dir, &vault).map_err(|e| why(&e))
    }

    /// Opens the old copy, writes a new one if something changed, and only then tells the machine, so that the time counts
    /// from this touch.
    fn open_vault(&mut self, job: VaultJob, signature: &[u8]) -> Result<(), String> {
        let (entries, seeds) = match &job.old {
            None => (&[][..], vec![]),
            Some(old) => {
                let seeds = old.open(signature).map_err(|_| self.advice(NOT_OPENED))?;
                // Now it is believed. The phone it names has to be the one that the machine has.
                if old.phone != self.phone {
                    return Err(if self.phone.is_some() { OTHER_PHONE } else { OTHER_VAULT }.into());
                }
                (&old.entries[..], seeds)
            }
        };
        let mut keys = vec![];
        for record in self.records.values() {
            let Some(file_hash) = self.present(record) else { continue };
            let entry = Entry { public: record.public, file_hash };
            let fresh = job.fresh.iter().find(|(e, _)| *e == entry).map(|(_, seed)| seed);
            let kept = || entries.iter().position(|e| *e == entry).and_then(|at| seeds.get(at));
            if let Some(seed) = fresh.or_else(kept) {
                keys.push((entry, seed.clone()));
            }
        }
        let same = job.old.as_ref().is_some_and(|old| !old.outdated()) && keys.iter().map(|k| &k.0).eq(entries);
        if !same {
            self.write_vault(self.phone.as_ref(), job.challenge, &keys, signature)?;
        }
        let offered = keys.iter().map(|(e, _)| key_id(&e.public)).collect();
        self.event(Event::VaultUnlocked { keys: offered, time: job.time });
        let offered = self.machine.vault().map(|v| v.keys.clone()).unwrap_or_default();
        let kept = keys
            .into_iter()
            .map(|(e, seed)| (key_id(&e.public), VaultKey { signer: SigningKey::from_bytes(&seed), file_hash: e.file_hash }));
        self.vault_keys = kept.filter(|(id, _)| offered.contains(id)).collect();
        self.vault_aes_key = vault::derive_key(&job.challenge, signature).ok();
        self.arm_warm_from_vault_keys();
        self.challenge = job.challenge;
        self.problem = None;
        self.time = job.time;
        if let Err(e) = files::save_time(&self.dir, job.time) {
            eprintln!("keygate: could not remember the time: {e}");
        }
        self.log_vault("vault unlocked");
        Ok(())
    }

    pub(super) fn vault_signer(&self, key: &KeyId) -> Option<SigningKey> {
        self.vault_keys.get(key).map(|v| v.signer.clone())
    }

    /// The vault's challenge, for the touch that removes the phone.
    pub(super) fn prepare_unpair(&self) -> Result<Step, String> {
        self.phone.as_ref().ok_or(NO_PHONE)?;
        let read = files::load_vault(&self.dir).ok().flatten().map(|v| v.challenge);
        Ok(Step::Unpair { challenge: read.unwrap_or(self.challenge) })
    }

    pub(super) fn prepare_disable_phone_unlock(&self) -> Result<Step, String> {
        let phone = self.phone.as_ref().ok_or(NO_PHONE)?;
        if phone.unlock.is_none() {
            return Err("Phone unlock is already off.".into());
        }
        let read = files::load_vault(&self.dir).ok().flatten().map(|v| v.challenge);
        Ok(Step::DisablePhoneUnlock { challenge: read.unwrap_or(self.challenge) })
    }

    pub(super) fn disable_phone_unlock(&mut self, signature: &[u8]) -> Result<(), String> {
        let mut phone = self.phone.clone().ok_or(NO_PHONE)?;
        phone.unlock = None;
        let old = files::load_vault(&self.dir).ok().flatten().ok_or_else(|| self.advice(BAD_VAULT))?;
        let seeds = old.open(signature).map_err(|_| self.advice(NOT_OPENED))?;
        let keys: Vec<_> = old.entries.iter().copied().zip(seeds).collect();
        self.write_vault(Some(&phone), old.challenge, &keys, signature)?;
        self.phone = Some(phone);
        self.quietly(Event::DisablePhoneUnlock);
        self.log_vault("phone unlock disabled");
        Ok(())
    }

    /// Tells the machine and takes the phone out of the vault file. `Ok(Some)`: removed, but the user has to hear this.
    pub(super) fn unpair(&mut self, signature: &[u8]) -> Result<Option<String>, String> {
        let phone = self.phone.clone().ok_or(NO_PHONE)?;
        self.vault_aes_key = None;
        self.why = "phone removed";
        self.quietly(Event::Unpair);
        if self.machine.phone().is_some() {
            return Err("The phone could not be removed now.".into());
        }
        (self.phone, self.problem, self.notifications) = (None, None, true);
        self.log_phone("phone removed", &phone.name);
        self.link.paired(None);
        Ok(self.forget_phone(&phone, signature).err().map(|why| format!("The phone was removed, but {why}")))
    }

    /// Writes the vault anew without the phone. What cannot be done so is deleted: the next unlock makes a new vault.
    fn forget_phone(&self, phone: &PairedPhone, signature: &[u8]) -> Result<(), String> {
        let found = files::load_vault(&self.dir).ok().flatten().filter(|v| v.phone.as_ref() == Some(phone));
        if let Some(old) = found
            && let Ok(seeds) = old.open(signature)
        {
            let keys: Vec<_> = old.entries.iter().copied().zip(seeds).collect();
            if self.write_vault(None, old.challenge, &keys, signature).is_ok() {
                return Ok(());
            }
        }
        files::remove_vault(&self.dir, &phone.pairing)
    }

    /// An event the user asked for, so that the vault locking needs no notice.
    pub(super) fn quietly(&mut self, event: Event) {
        let was = std::mem::replace(&mut self.quiet, true);
        self.event(event);
        self.quiet = was;
    }

    pub(super) fn lock_now(&mut self) {
        if self.managing_vault() {
            self.stop_managing("Locked.");
        }
        self.problem = None;
        self.why = "vault locked";
        self.quietly(Event::LockVault);
    }

    pub(super) fn hard_lock_now(&mut self) {
        if self.managing_vault() {
            self.stop_managing("Locked.");
        }
        self.problem = None;
        self.why = "vault locked until Hello";
        self.quietly(Event::HardLockVault);
    }

    pub(super) fn warm_wiped(&mut self) {
        self.warm_blob = None;
        self.link.warm_offer(None);
    }

    fn arm_warm_from_vault_keys(&mut self) {
        let (Some(phone), Some(warm)) = (&self.phone, self.machine.warm()) else {
            return;
        };
        let Some(unlock_spki) = &phone.unlock else {
            return;
        };
        let keys: Vec<(Entry, Zeroizing<[u8; 32]>)> = self
            .vault_keys
            .iter()
            .filter(|(id, _)| warm.keys.contains(id))
            .map(|(_, vk)| {
                let public = vk.signer.verifying_key().to_bytes();
                (Entry { public, file_hash: vk.file_hash }, Zeroizing::new(vk.signer.to_bytes()))
            })
            .collect();
        match vault::WarmBlob::arm(unlock_spki, phone.pairing, warm.epoch, warm.until, &keys) {
            Ok(blob) => {
                let offer = blob.offer(self.clock.now());
                self.warm_blob = Some(blob);
                self.link.warm_offer(Some(offer));
            }
            Err(_) => {
                self.warm_blob = None;
                self.link.warm_offer(None);
            }
        }
    }

    fn phone_warm_unlock(
        &mut self,
        epoch: u64,
        ephemeral_pub: [u8; keygate_core::warm::P384_POINT_LEN],
        kem_ciphertext: Vec<u8>,
        ciphertext: Vec<u8>,
    ) {
        self.event(Event::Tick);
        if self.managing.is_some() {
            return;
        }
        let (Some(blob), Some(warm)) = (&self.warm_blob, self.machine.warm()) else {
            return;
        };
        if blob.epoch() != epoch || warm.epoch != epoch {
            return;
        }
        let warm_keys = warm.keys.clone();
        let reply = keygate_core::warm::ReplyCipher { ephemeral_pub, kem_ciphertext, ciphertext };
        let Ok((time, keys)) = blob.open(&reply) else {
            return;
        };
        // Recheck key-file hashes on disk so changed/removed keys are never offered after phone unlock.
        let mut verified = BTreeMap::new();
        for (entry, seed) in keys {
            let id = key_id(&entry.public);
            let unchanged = self.records.get(&id).and_then(|r| self.present(r)) == Some(entry.file_hash);
            if unchanged && warm_keys.contains(&id) {
                verified.insert(id, VaultKey { signer: SigningKey::from_bytes(&seed), file_hash: entry.file_hash });
            } else {
                self.event(Event::DropVaultKey(id));
            }
        }
        self.event(Event::PhoneVaultUnlocked { epoch, time });
        let offered = self.machine.vault().map(|v| v.keys.clone()).unwrap_or_default();
        self.vault_keys = verified.into_iter().filter(|(id, _)| offered.contains(id)).collect();
        // Drop any cached PC vault key so a phone warm refresh never extends its lifetime.
        self.vault_aes_key = None;
        self.arm_warm_from_vault_keys();
        self.problem = None;
        self.log_vault("vault unlocked from phone");
    }

    pub(super) fn vault_closed(&mut self) {
        // Re-arm warm blob for the rotated epoch BEFORE wiping plaintext vault_keys.
        if self.machine.warm().is_some() {
            self.arm_warm_from_vault_keys();
        }
        self.vault_keys.clear();
        self.vault_aes_key = None;
        if self.why == TIMED_OUT {
            self.why = "refused: vault locked";
        }
        self.log_vault("vault locked");
        if !self.quiet {
            self.desktop.notify(Notice::VaultClosed);
        }
    }

    /// Updates in-memory `vault_keys`, re-arms `warm_blob` (if armed), and persists `vault.bin` using the cached
    /// vault AES key after a PC Hello Add/Import/Edit/Restore/Remove while the vault is unlocked.
    pub(super) fn sync_managed_vault(&mut self, id: &KeyId, record: &Record, seed: Option<Zeroizing<[u8; 32]>>) {
        match seed {
            Some(seed) => {
                if self.machine.vault().is_some_and(|v| v.keys.contains(id))
                    && let Some(file_hash) = self.present(record)
                {
                    self.vault_keys.insert(id.clone(), VaultKey { signer: SigningKey::from_bytes(&seed), file_hash });
                }
            }
            None => {
                self.vault_keys.remove(id);
            }
        }
        if self.machine.warm().is_some() {
            self.arm_warm_from_vault_keys();
        }
        let Some(aes_key) = self.vault_aes_key.clone() else {
            return;
        };
        let Ok(Some(old)) = files::load_vault(&self.dir) else {
            return;
        };
        if old.phone != self.phone || old.challenge != self.challenge || old.open_with_key(&aes_key).is_err() {
            return;
        }
        let keys: Vec<(Entry, Zeroizing<[u8; 32]>)> = self
            .vault_keys
            .values()
            .map(|vk| {
                (
                    Entry { public: vk.signer.verifying_key().to_bytes(), file_hash: vk.file_hash },
                    Zeroizing::new(vk.signer.to_bytes()),
                )
            })
            .collect();
        if let Ok(vault) = Vault::seal_with_key(self.phone.clone(), self.challenge, &keys, &aes_key)
            && let Err(e) = files::save_vault(&self.dir, &vault)
        {
            eprintln!("keygate: could not update vault after key change: {e}");
        }
    }

    pub(super) fn not_in_vault(&mut self, key: &KeyId) {
        self.tell_refused(key, false);
    }

    pub(super) fn refused_locked(&mut self, key: &KeyId) {
        self.tell_refused(key, true);
    }

    fn tell_refused(&mut self, key: &KeyId, locked: bool) {
        // Quitting: nobody is to be told.
        if self.quiet {
            return;
        }
        self.why = if locked { "refused: vault locked" } else { "refused: key not in the vault" };
        if let Some(record) = self.records.get(key) {
            self.link.not_in_vault(record.public, locked);
            let name = clean(&record.settings.comment);
            self.desktop.notify(if locked { Notice::RefusedLocked(name) } else { Notice::NotInVault(name) });
        }
    }

    pub(super) fn ask_phone(&mut self, row: Row) {
        let (id, until) = (row.id, row.until);
        self.on_phone.insert(id);
        self.note_session(&row);
        let (Some(request), Some(waiting)) = (self.machine.phone_request(id), self.waiting.get(&id)) else { return };
        let Raw { bind, sign } = waiting.raw.clone();
        let ask = PhoneAsk {
            id,
            pairing: request.pairing,
            nonce: request.nonce,
            bind,
            sign,
            // One that did not count, such as a used one, would make the phone sign for a session that the row has not.
            proof: waiting.tag.clone().filter(|_| request.session.is_some()),
            command: waiting.command.clone(),
            window: self.machine.phone_window(id),
            shared: request.shared,
            until,
        };
        if !self.link.ask(ask) {
            self.on_phone.remove(&id);
            self.why = "request too large for phone";
            self.event(Event::WithdrawPhone(id));
        }
    }

    pub(super) fn ask_unlock(&mut self) {
        // Quitting locks the vault first; there will be nothing to unlock. "Lock now" is quiet on the PC, but the
        // phone is still to hear that a request waits.
        if !self.quitting {
            self.unlock_asked = true;
            self.link.ask_unlock();
        }
    }

    /// Takes the phone's word of a request back once none waits for the unlock. The unlock itself is told as such.
    pub(super) fn check_unlock_asked(&mut self) {
        let locked = self.machine.vault().is_none();
        if self.unlock_asked && (!locked || self.machine.rows().next().is_none()) {
            self.unlock_asked = false;
            if locked {
                self.link.unlock_over();
            }
        }
    }

    /// A notice to unlock, at the first unlock of the screen of a day, if that is in the morning and the vault is locked or
    /// locks before the day is over.
    pub(super) fn morning(&mut self) {
        let here = self.clock.local();
        let since = here.saturating_sub(MORNING.start * 3600);
        let day = since / 86_400;
        if self.morning_day.replace(day) == Some(day) {
            return;
        }
        if !MORNING.contains(&(here % 86_400 / 3600)) {
            return;
        }
        let day_ends = self.clock.now() + Duration::from_secs(86_400 - since % 86_400);
        match self.machine.vault().map(|v| v.until) {
            None => self.desktop.notify(Notice::Morning),
            Some(until) if until < day_ends => self.desktop.notify(Notice::ClosesToday),
            Some(_) => {}
        }
    }

    fn log_phone(&self, result: &'static str, name: &str) {
        self.desktop.log(LogEntry { key: clean(name), server: "-".into(), session: "-".into(), result });
    }

    fn log_vault(&self, result: &'static str) {
        self.log_phone(result, "-");
    }

    /// Keys that the unlocked vault does not hold.
    fn missing(&self) -> usize {
        match self.machine.vault() {
            Some(_) => self.records.keys().filter(|k| !self.vault_keys.contains_key(k)).count(),
            None => 0,
        }
    }

    /// What the link is told: when the vault locks, and for a paired phone how many keys it lacks.
    fn link_vault(&self) -> (Option<Duration>, usize) {
        let missing = if self.phone.is_some() { self.missing() } else { 0 };
        (self.machine.vault().map(|v| v.until), missing)
    }

    /// Tells the desktop and the link about the vault and the phone, when something about them changed.
    pub(super) fn publish_vault(&mut self) {
        let (until, missing) = self.link_vault();
        let warm_until = self.machine.warm().map(|w| w.until);
        let phone = self.phone.as_ref().map(|phone| PhoneView {
            name: clean(&phone.name),
            missing,
            notifications: self.notifications,
            warm_enabled: phone.unlock.is_some(),
            warm_until,
        });
        let view = VaultView { unlocked_until: until, time: self.time, problem: self.problem.clone(), phone };
        if Some(&view) != self.told_vault.as_ref() {
            if (until, missing) != self.told_link {
                self.told_link = (until, missing);
                self.link.vault(until, missing);
            }
            self.told_vault = Some(view.clone());
            self.desktop.vault(view);
        }
    }
}

/// Normalizes user input from the manual address box: defaults port to `keygate_wire::PORT` (7390)
/// and brackets bare IPv6 addresses.
fn normalize_manual_endpoint(raw: &str) -> Option<String> {
    let s = raw.trim();
    if s.is_empty() {
        return None;
    }
    let port = keygate_wire::PORT;
    if s.starts_with('[') {
        return if s.contains("]:") { Some(s.to_owned()) } else { Some(format!("{s}:{port}")) };
    }
    if s.parse::<std::net::Ipv6Addr>().is_ok() {
        return Some(format!("[{s}]:{port}"));
    }
    if s.contains(':') { Some(s.to_owned()) } else { Some(format!("{s}:{port}")) }
}
