//! The approval machine: which requests get a signature, when an approval window opens, is used and ends, when the vault
//! is unlocked, and what a paired phone may approve. It follows `formal/keygate.qnt`. It holds no private keys; it tells
//! the caller what to do with them.
//!
//! `now` is a monotonic clock that includes sleep (time since any fixed point). `wall` is Unix time in seconds and is used
//! only to age proofs. After every call, the caller should send [`Event::ServeNext`] until it returns nothing.

use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::time::Duration;

use crate::agent::{HostKey, KeyId, SignRequest};
use crate::approval::{self, PhoneApproval, PhoneKey};
use crate::proof::{Proof, SessionId};

/// How long a row waits for an answer.
pub const ROW_TIMEOUT: Duration = Duration::from_secs(100);
/// Fixed warm phone-unlock deadline counted from the last PC Hello touch (72 hours; never extended by the phone).
pub const WARM_TIMEOUT: Duration = Duration::from_secs(72 * 60 * 60);
/// Rows on screen at once. A request that needs one more is refused.
pub const MAX_ROWS: usize = 16;
/// Requests waiting to be served.
pub const MAX_QUEUE: usize = 16;
/// Proofs remembered at once.
pub const MAX_USED_PROOFS: usize = 4096;

/// The paired phone.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Phone {
    /// Random, made at pairing; every approval signs it.
    pub pairing: [u8; 16],
    pub key: PhoneKey,
    /// Whether warm split-secret phone unlock was opted in during pairing and not disabled.
    pub allow_warm: bool,
}

/// Armed warm phone-unlock state (RAM-only). Armed only by PC Hello Unlock/Refresh; never extended by the phone.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Warm {
    pub until: Duration,
    pub keys: BTreeSet<KeyId>,
    pub epoch: u64,
}

/// How long one Hello touch keeps the vault unlocked. There are no other times, so never longer than 20 hours.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum VaultTime {
    Hour,
    Hours4,
    Hours8,
    Hours20,
}

impl VaultTime {
    /// Shortest first.
    pub const ALL: [VaultTime; 4] = [VaultTime::Hour, VaultTime::Hours4, VaultTime::Hours8, VaultTime::Hours20];

    pub fn hours(self) -> u64 {
        match self {
            VaultTime::Hour => 1,
            VaultTime::Hours4 => 4,
            VaultTime::Hours8 => 8,
            VaultTime::Hours20 => 20,
        }
    }

    pub fn duration(self) -> Duration {
        Duration::from_secs(self.hours() * 60 * 60)
    }
}

/// The unlocked vault. While there is none, nothing is signed. `keys` are those it offers to a paired phone; the caller
/// holds them.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Vault {
    pub until: Duration,
    pub keys: BTreeSet<KeyId>,
}

/// How long a window may last. There are no others, so none is longer than 20 hours.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum WindowTime {
    Minutes15,
    Hour,
    Hours4,
    Hours8,
    Hours20,
}

impl WindowTime {
    /// Shortest first.
    pub const ALL: [WindowTime; 5] =
        [WindowTime::Minutes15, WindowTime::Hour, WindowTime::Hours4, WindowTime::Hours8, WindowTime::Hours20];

    pub fn duration(self) -> Duration {
        let minutes = match self {
            WindowTime::Minutes15 => 15,
            WindowTime::Hour => 60,
            WindowTime::Hours4 => 4 * 60,
            WindowTime::Hours8 => 8 * 60,
            WindowTime::Hours20 => 20 * 60,
        };
        Duration::from_secs(minutes * 60)
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct KeyPolicy {
    /// The host keys of the server this key is meant for.
    pub pinned: Vec<HostKey>,
    /// The time a row offers first. The user can pick any other.
    pub time: WindowTime,
    /// Whether locking the screen ends this key's windows.
    pub end_on_lock: bool,
    /// Whether a window for this key covers every session with a valid proof, not only the one it was opened for.
    pub shared: bool,
}

/// Names a request from its arrival to its `Sign` or `Refuse`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct RequestId(u64);

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Event {
    /// Sign one row that an open window covers, or else take the oldest waiting request.
    ServeNext,
    /// The user chose these rows: Once for each, or with `window` a time window for the only one. Nothing is signed until
    /// Hello is passed for the keys in [`Machine::next_hello`]. Ignored while an earlier click still waits for Hello.
    Click {
        rows: Vec<RequestId>,
        window: Option<WindowTime>,
    },
    /// The user passed Hello for this key: the chosen rows of that key are signed.
    HelloPassed(KeyId),
    /// The phone approved this row. Ignored unless the paired phone signed exactly this row's request, the vault offers its
    /// key and the choice is allowed (see [`Machine::phone_window`]); the row then keeps waiting.
    PhoneApproval {
        row: RequestId,
        approval: PhoneApproval,
    },
    /// Hello was cancelled or failed for this key: its chosen rows are refused, and the rest of the click no longer counts.
    HelloFailed(KeyId),
    Deny(Vec<RequestId>),
    /// The user passed Hello to add, change or (`None`) remove this key. Signs nothing, refuses what waits for the key and
    /// ends its windows. Ignored unless [`Machine::can_manage`]: a caller that changes a file first passes the same `now`
    /// as when it asked that, so that the vault cannot lock in between.
    SetKey {
        key: KeyId,
        policy: Option<KeyPolicy>,
    },
    /// The client that sent the request has gone.
    Cancel(RequestId),
    /// Time passed. Every other call also counts the time.
    Tick,
    /// The screen locked or the PC is going to sleep.
    Lock,
    /// The screen was unlocked: what waits on the phone is now on the PC's screen as well.
    Unlock,
    EndAll,
    /// The user passed Hello to pair this phone. Ignored while another one is paired, and unless [`Machine::can_manage`].
    Pair(Phone),
    /// The user passed Hello to remove the phone: takes every row off it and ends every window. The vault stays as it is,
    /// so this also counts while it is locked. Ignored unless [`Machine::can_unlock`].
    Unpair,
    /// The user picked a time and passed Hello for the vault, and the caller opened these keys. It keeps only those that
    /// [`Machine::vault`] offers afterwards. While the vault is unlocked this is Refresh: the time starts anew and the
    /// windows stay. Signs nothing. Ignored unless [`Machine::can_unlock`].
    VaultUnlocked {
        keys: BTreeSet<KeyId>,
        time: VaultTime,
    },
    /// "Lock now" (on PC or phone): locks the vault and ends every window, keeping warm phone unlock armed (rotating its epoch).
    LockVault,
    /// "Lock until Hello" (on PC), or keygate quits: locks the vault and wipes warm phone unlock.
    HardLockVault,
    /// Disable warm phone unlock on the PC (Hello-gated): wipes warm state without locking an open vault.
    DisablePhoneUnlock,
    /// Phone biometric unlock or refresh for the current warm `epoch`. Caps vault deadline at `warm.until`, offers only
    /// non-stale `warm.keys`, rotates `warm.epoch` without extending `warm.until`, and signs nothing.
    PhoneVaultUnlocked {
        epoch: u64,
        time: VaultTime,
    },
    /// A row could not be delivered to the phone: take it off the phone, and refuse it if it is not on the PC either.
    WithdrawPhone(RequestId),
    /// A key in the unlocked vault can no longer be offered to the phone (e.g. its file changed outside keygate): remove
    /// it from the vault, withdraw its rows from the phone, and refuse any that are not on the PC.
    DropVaultKey(KeyId),
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Approval {
    /// Use the key Hello opened for this signature only.
    Once,
    /// A window opened: keep the key Hello opened until [`Action::DropKey`].
    NewWindow,
    /// As [`Approval::Once`], approved on the phone: the key is the vault's.
    PhoneOnce,
    /// As [`Approval::NewWindow`], approved on the phone: keep a copy of the vault's key for the window.
    PhoneNewWindow,
    /// No click: an open window covers the request.
    Window,
}

/// A request that waits for the user: on the PC's screen (`pc`), on the phone (`phone`), or on both. This changes while it
/// waits, and it is always at least one of them.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Row {
    pub id: RequestId,
    pub pc: bool,
    pub phone: bool,
    /// Waiting on the phone to warm-unlock the vault while the PC screen is locked.
    pub unlock_wait: bool,
    pub key: KeyId,
    /// `None`: unknown server.
    pub server: Option<HostKey>,
    /// Whether the key is meant for that server.
    pub pinned: bool,
    /// The session and the name it gave itself. `None`: no valid proof.
    pub session: Option<(SessionId, String)>,
    /// The key's own window time, when a window may be chosen at all. On the phone, see [`Machine::phone_window`].
    pub offer_window: Option<WindowTime>,
    /// When it is refused if nobody answers.
    pub until: Duration,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Action {
    /// Sign `data`. Keep the private key for windows only if `how` is [`Approval::NewWindow`] or
    /// [`Approval::PhoneNewWindow`]; a Hello approval that gets no `Sign` back (the row was already gone) must not leave the
    /// key in memory.
    Sign {
        id: RequestId,
        key: KeyId,
        data: Vec<u8>,
        flags: u32,
        how: Approval,
    },
    Refuse(RequestId),
    /// Put the row on the PC's screen.
    ShowRow(Row),
    /// Put the row on the phone. See [`Machine::phone_request`].
    AskPhone(Row),
    /// Take the row off the PC's screen. It goes on waiting on the phone.
    HideRow(RequestId),
    /// Take the row off the phone. It goes on waiting on the PC.
    WithdrawRow(RequestId),
    /// The row is gone, wherever it was.
    CloseRow(RequestId),
    /// No chosen row needs this key any more: a Hello prompt for it that is out is not wanted.
    CancelHello(KeyId),
    /// A row waits for the vault and a phone is paired: the phone is to say "Unlock Keygate on the PC".
    AskUnlock,
    /// Refused because the vault is locked and the screen is locked. Tell the phone. Only with a phone.
    RefusedLocked(KeyId),
    /// Refused because the screen is locked and the unlocked vault does not offer this key to the phone. Tell the user.
    NotInVault(KeyId),
    /// The vault locked: forget all its keys. Keys held for open windows are not part of it.
    WipeVault,
    /// Warm phone unlock was wiped (hard lock, disable, unpair, warm expiry, or clock failure): forget the RAM warm blob.
    WipeWarm,
    /// The vault offers this key no more: forget the vault's copy.
    WipeKey(KeyId),
    /// The last window for this key ended: forget the private key.
    DropKey(KeyId),
}

/// An open window.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Window {
    pub session: SessionId,
    pub name: String,
    pub key: KeyId,
    pub host: HostKey,
    pub until: Duration,
}

#[derive(Debug)]
struct Pending {
    id: RequestId,
    request: SignRequest,
    session: Option<(SessionId, String)>,
    /// Random: what a phone approval for this request signs.
    nonce: [u8; 32],
}

/// Proofs already seen. A proof is forgotten only once the wall clock is past it, and from then on nothing that expires
/// that early is accepted, so setting the wall clock back revives nothing.
#[derive(Debug, Default)]
struct UsedProofs {
    seen: BTreeMap<(SessionId, [u8; 16]), u64>,
    floor: u64,
}

impl UsedProofs {
    /// True the one time a proof counts.
    fn claim(&mut self, proof: &Proof, wall: u64) -> bool {
        let floor = &mut self.floor;
        self.seen.retain(|_, &mut last_valid| {
            let keep = last_valid >= wall;
            if !keep {
                *floor = (*floor).max(last_valid);
            }
            keep
        });
        let id = (proof.session(), proof.nonce());
        let good = proof.last_valid() >= wall && proof.last_valid() > self.floor;
        if !good || self.seen.contains_key(&id) || self.seen.len() >= MAX_USED_PROOFS {
            return false;
        }
        self.seen.insert(id, proof.last_valid());
        true
    }
}

#[derive(Debug)]
pub struct Machine {
    keys: BTreeMap<KeyId, KeyPolicy>,
    now: Duration,
    failed: bool,
    locked: bool,
    next_id: u64,
    used: UsedProofs,
    queue: VecDeque<Pending>,
    phone: Option<Phone>,
    /// `None`: locked.
    vault: Option<Vault>,
    /// Armed warm phone-unlock state (`None`: disarmed).
    warm: Option<Warm>,
    /// Monotonic epoch counter for warm phone unlock.
    warm_epoch: u64,
    /// The requests that wait, oldest first, and what their rows say.
    rows: Vec<(Pending, Row)>,
    /// The rows of the last click that still wait for Hello. Always on the PC's screen.
    picked: BTreeSet<RequestId>,
    /// That click was for a window this long. Then only one row is picked.
    picked_window: Option<WindowTime>,
    windows: Vec<Window>,
}

impl Machine {
    pub fn new(keys: BTreeMap<KeyId, KeyPolicy>, now: Duration, locked: bool) -> Self {
        Machine {
            keys,
            now,
            failed: false,
            locked,
            next_id: 0,
            used: UsedProofs::default(),
            queue: VecDeque::new(),
            phone: None,
            vault: None,
            warm: None,
            warm_epoch: 0,
            rows: vec![],
            picked: BTreeSet::new(),
            picked_window: None,
            windows: vec![],
        }
    }

    /// With a phone that was paired before keygate started.
    pub fn paired(mut self, phone: Phone) -> Self {
        self.phone = Some(phone);
        self
    }

    /// A sign request came in. It is refused at once or queued. `nonce` must be random, new for each request.
    pub fn arrive(
        &mut self,
        now: Duration,
        wall: u64,
        request: SignRequest,
        proof: Option<Proof>,
        nonce: [u8; 32],
    ) -> (RequestId, Vec<Action>) {
        self.next_id += 1;
        let id = RequestId(self.next_id);
        let actions = self.run(now, |m, actions| {
            // The proof is used up whatever happens to the request.
            let session = proof.filter(|p| m.used.claim(p, wall)).map(|p| (p.session(), p.name().to_owned()));
            if m.failed || !request.is_login() || !m.keys.contains_key(request.key()) || m.queue.len() >= MAX_QUEUE {
                actions.push(Action::Refuse(id));
            } else {
                m.queue.push_back(Pending { id, request, session, nonce });
            }
            None
        });
        (id, actions)
    }

    pub fn handle(&mut self, now: Duration, event: Event) -> Vec<Action> {
        self.run(now, |m, actions| {
            // The Hello prompt that this answers is over, so it is not called unwanted.
            let answered = match &event {
                Event::HelloPassed(key) | Event::HelloFailed(key) => Some(key.clone()),
                _ => None,
            };
            if !m.failed {
                m.apply(event, actions);
            }
            answered
        })
    }

    /// The open windows, for the tray.
    pub fn windows(&self) -> &[Window] {
        &self.windows
    }

    pub fn phone(&self) -> Option<&Phone> {
        self.phone.as_ref()
    }

    /// The unlocked vault. `None`: locked.
    pub fn vault(&self) -> Option<&Vault> {
        self.vault.as_ref()
    }

    /// Armed warm phone-unlock state. `None`: disarmed.
    pub fn warm(&self) -> Option<&Warm> {
        self.warm.as_ref()
    }

    /// The rows that wait, oldest first.
    pub fn rows(&self) -> impl Iterator<Item = &Row> {
        self.rows.iter().map(|(_, row)| row)
    }

    /// The rows of the last click that still wait for Hello.
    pub fn picked(&self) -> &BTreeSet<RequestId> {
        &self.picked
    }

    /// The key the user has to pass Hello for next.
    pub fn next_hello(&self) -> Option<&KeyId> {
        self.rows().find(|r| self.picked.contains(&r.id)).map(|r| &r.key)
    }

    /// What the phone signs for this row, with its choice. `None`: no such row on the phone.
    pub fn phone_request(&self, id: RequestId) -> Option<approval::Request<'_>> {
        let (pending, _) = self.rows.iter().find(|(_, row)| row.id == id && row.phone)?;
        Some(approval::Request {
            pairing: self.phone.as_ref()?.pairing,
            nonce: pending.nonce,
            data: pending.request.data(),
            key: pending.request.key(),
            server: pending.request.server(),
            session: pending.session.as_ref().map(|(id, _)| *id.as_bytes()),
            shared: self.keys.get(pending.request.key()).is_some_and(|k| k.shared),
        })
    }

    /// The time the phone may offer first for this row now. `None`: Once only.
    pub fn phone_window(&self, id: RequestId) -> Option<WindowTime> {
        let row = self.rows().find(|r| r.id == id && r.phone)?;
        let ended = self.locked && self.keys.get(&row.key).is_none_or(|k| k.end_on_lock);
        row.offer_window.filter(|_| !ended)
    }

    pub fn queued(&self) -> usize {
        self.queue.len()
    }

    /// Whether a chosen row still waits for Hello for this key.
    pub fn needs_hello(&self, key: &KeyId) -> bool {
        self.rows().any(|r| r.key == *key && self.picked.contains(&r.id))
    }

    /// Whether [`Event::VaultUnlocked`] and [`Event::Unpair`] count now: not while the screen is locked, or while a click
    /// waits for Hello.
    pub fn can_unlock(&self) -> bool {
        !self.failed && !self.locked && self.picked.is_empty()
    }

    /// Whether [`Event::SetKey`] and [`Event::Pair`] count now: as [`Machine::can_unlock`], and the vault is unlocked.
    pub fn can_manage(&self) -> bool {
        self.can_unlock() && self.vault.is_some()
    }

    /// When to send [`Event::Tick`] if nothing else happens first.
    pub fn next_deadline(&self) -> Option<Duration> {
        let vault = self.vault.as_ref().map(|v| v.until);
        let warm = self.warm.as_ref().map(|w| w.until);
        self.windows.iter().map(|w| w.until).chain(self.rows().map(|r| r.until)).chain(vault).chain(warm).min()
    }

    /// The clock went backwards. Nothing is signed again until keygate restarts.
    pub fn failed(&self) -> bool {
        self.failed
    }

    fn keys_in_use(&self) -> BTreeSet<KeyId> {
        self.windows.iter().map(|w| w.key.clone()).collect()
    }

    /// The keys that chosen rows wait for Hello with.
    fn keys_to_touch(&self) -> BTreeSet<KeyId> {
        self.rows().filter(|r| self.picked.contains(&r.id)).map(|r| r.key.clone()).collect()
    }

    /// Lets time pass, does `step`, and reports the Hello prompts and the keys that nothing needs any more. `step` returns
    /// the key whose Hello prompt it answered.
    fn run(&mut self, now: Duration, step: impl FnOnce(&mut Self, &mut Vec<Action>) -> Option<KeyId>) -> Vec<Action> {
        let mut actions = vec![];
        let (before, asked) = (self.keys_in_use(), self.keys_to_touch());
        self.advance(now, &mut actions);
        let answered = step(self, &mut actions);
        let still = self.keys_to_touch();
        let unwanted = asked.difference(&still).filter(|&k| Some(k) != answered.as_ref());
        actions.extend(unwanted.cloned().map(Action::CancelHello));
        let after = self.keys_in_use();
        actions.extend(before.difference(&after).cloned().map(Action::DropKey));
        actions
    }

    fn advance(&mut self, now: Duration, actions: &mut Vec<Action>) {
        if self.failed {
            return;
        }
        if now < self.now {
            self.failed = true;
            if self.vault.take().is_some() {
                actions.push(Action::WipeVault);
            }
            if self.warm.take().is_some() {
                actions.push(Action::WipeWarm);
            }
            self.refuse_rows(actions, |_| true);
            actions.extend(self.queue.drain(..).map(|p| Action::Refuse(p.id)));
            self.windows.clear();
            return;
        }
        self.now = now;
        self.windows.retain(|w| now < w.until);
        // First, so that a row whose time is up is not said to wait for the vault.
        self.refuse_rows(actions, |r| now >= r.until);
        if self.warm.as_ref().is_some_and(|w| now >= w.until) {
            self.wipe_warm(actions);
        }
        if self.vault.as_ref().is_some_and(|v| now >= v.until) {
            self.lock_vault(actions);
        }
    }

    /// Takes the rows that `which` says out of those that wait, and out of the click.
    fn take_rows(&mut self, which: impl Fn(&Row) -> bool) -> Vec<Pending> {
        let taken: Vec<Pending> = self.rows.extract_if(.., |(_, r)| which(r)).map(|(pending, _)| pending).collect();
        for pending in &taken {
            self.picked.remove(&pending.id);
        }
        taken
    }

    fn refuse_rows(&mut self, actions: &mut Vec<Action>, which: impl Fn(&Row) -> bool) {
        for pending in self.take_rows(which) {
            actions.extend([Action::Refuse(pending.id), Action::CloseRow(pending.id)]);
        }
    }

    /// Refuses rows that can be answered nowhere any more. A phone is told if that is because the vault is locked.
    fn refuse_unreachable(&mut self, actions: &mut Vec<Action>, which: impl Fn(&Row) -> bool) {
        for pending in self.take_rows(which) {
            if self.vault.is_none() && self.phone.is_some() {
                actions.push(Action::RefusedLocked(pending.request.key().clone()));
            }
            actions.extend([Action::Refuse(pending.id), Action::CloseRow(pending.id)]);
        }
    }

    /// Takes the rows that `which` says off the phone; they are on the PC's screen.
    fn withdraw_rows(&mut self, actions: &mut Vec<Action>, which: impl Fn(&Row) -> bool) {
        for (_, row) in self.rows.iter_mut().filter(|(_, r)| r.phone && which(r)) {
            row.phone = false;
            actions.push(Action::WithdrawRow(row.id));
        }
    }

    fn warm_usable(&self, key: &KeyId) -> bool {
        self.phone.as_ref().is_some_and(|p| p.allow_warm)
            && self.warm.as_ref().is_some_and(|w| self.now < w.until && w.keys.contains(key))
    }

    fn wipe_warm(&mut self, actions: &mut Vec<Action>) {
        if self.warm.take().is_some() {
            actions.push(Action::WipeWarm);
        }
        for (_, row) in &mut self.rows {
            row.unlock_wait = false;
        }
        self.refuse_unreachable(actions, |r| !r.pc && !r.phone);
    }

    /// Soft "Lock now" (on PC or phone): every window ends, a click that waits for Hello is off, and nothing is approvable on
    /// the phone any more. Warm phone unlock stays armed (with a rotated epoch) if it was armed.
    fn lock_vault(&mut self, actions: &mut Vec<Action>) {
        if self.vault.take().is_none() {
            return;
        }
        actions.push(Action::WipeVault);
        if let Some(warm) = &mut self.warm {
            self.warm_epoch = self.warm_epoch.saturating_add(1);
            warm.epoch = self.warm_epoch;
        }
        self.windows.clear();
        self.picked.clear();
        let can_wait: BTreeSet<RequestId> =
            self.rows.iter().filter(|(_, r)| !r.pc && self.warm_usable(&r.key)).map(|(_, r)| r.id).collect();
        self.refuse_unreachable(actions, |r| !r.pc && !can_wait.contains(&r.id));
        self.withdraw_rows(actions, |_| true);
        for (_, row) in &mut self.rows {
            if can_wait.contains(&row.id) {
                row.unlock_wait = true;
            }
        }
        if self.phone.is_some() && !self.rows.is_empty() {
            actions.push(Action::AskUnlock);
        }
    }

    /// "Lock until Hello" (on PC): locks the vault and wipes warm phone unlock.
    fn hard_lock_vault(&mut self, actions: &mut Vec<Action>) {
        if !self.can_unlock() {
            return;
        }
        if self.vault.take().is_some() {
            actions.push(Action::WipeVault);
        }
        if self.warm.take().is_some() {
            actions.push(Action::WipeWarm);
        }
        self.windows.clear();
        self.picked.clear();
        for (_, row) in &mut self.rows {
            row.unlock_wait = false;
        }
        self.refuse_unreachable(actions, |r| !r.pc);
        self.withdraw_rows(actions, |_| true);
        if self.phone.is_some() && !self.rows.is_empty() {
            actions.push(Action::AskUnlock);
        }
    }

    fn offer_vault_rows(&mut self, keys: &BTreeSet<KeyId>, actions: &mut Vec<Action>) {
        if self.phone.is_some() {
            for (_, row) in self.rows.iter_mut().filter(|(_, r)| !r.phone && keys.contains(&r.key)) {
                row.phone = true;
                row.unlock_wait = false;
                actions.push(Action::AskPhone(row.clone()));
            }
        }
        self.withdraw_rows(actions, |r| !keys.contains(&r.key));
    }

    /// Unlocks the vault, or refreshes it, via PC Hello; arms warm phone unlock if enabled; puts on the phone what it can now answer.
    fn unlock_vault(&mut self, mut keys: BTreeSet<KeyId>, time: VaultTime, actions: &mut Vec<Action>) {
        if !self.can_unlock() {
            return;
        }
        keys.retain(|k| self.keys.contains_key(k));
        if self.phone.as_ref().is_some_and(|p| p.allow_warm) {
            self.warm_epoch = self.warm_epoch.saturating_add(1);
            self.warm = Some(Warm { until: self.now.saturating_add(WARM_TIMEOUT), keys: keys.clone(), epoch: self.warm_epoch });
        }
        self.offer_vault_rows(&keys, actions);
        self.vault = Some(Vault { until: self.now.saturating_add(time.duration()), keys });
    }

    /// Unlocks or refreshes the vault from the paired phone using the armed warm split secret.
    fn phone_unlock_vault(&mut self, epoch: u64, time: VaultTime, actions: &mut Vec<Action>) {
        if self.failed || !self.picked.is_empty() || !self.phone.as_ref().is_some_and(|p| p.allow_warm) {
            return;
        }
        let Some(warm) = self.warm.as_mut().filter(|w| self.now < w.until && w.epoch == epoch) else {
            return;
        };
        let new_until = self.now.saturating_add(time.duration()).min(warm.until);
        let keys = warm.keys.clone();
        self.warm_epoch = self.warm_epoch.saturating_add(1);
        warm.epoch = self.warm_epoch;
        self.offer_vault_rows(&keys, actions);
        self.vault = Some(Vault { until: new_until, keys });
    }

    /// Whether the unlocked vault offers this key to a phone.
    fn offers(&self, key: &KeyId) -> bool {
        self.vault.as_ref().is_some_and(|v| v.keys.contains(key))
    }

    fn apply(&mut self, event: Event, actions: &mut Vec<Action>) {
        match event {
            Event::ServeNext => self.serve_next(actions),
            Event::Click { rows, window } => self.click(&rows, window),
            Event::HelloPassed(key) => self.approve(&key, actions),
            Event::PhoneApproval { row, approval } => self.phone_approve(row, &approval, actions),
            Event::HelloFailed(key) => {
                if self.needs_hello(&key) {
                    let picked = self.picked.clone();
                    self.refuse_rows(actions, |r| r.key == key && picked.contains(&r.id));
                    self.picked.clear();
                }
            }
            Event::Deny(ids) => self.refuse_rows(actions, |r| ids.contains(&r.id)),
            Event::SetKey { key, policy } => self.set_key(key, policy, actions),
            Event::Cancel(id) => {
                if let Some(at) = self.queue.iter().position(|p| p.id == id) {
                    self.queue.remove(at);
                    actions.push(Action::Refuse(id));
                } else {
                    self.refuse_rows(actions, |r| r.id == id);
                }
            }
            Event::Tick => {}
            Event::Lock => {
                if !self.locked {
                    self.locked = true;
                    self.picked.clear();
                    let can_wait: BTreeSet<RequestId> = self
                        .rows
                        .iter()
                        .filter(|(_, r)| !r.phone && self.vault.is_none() && self.warm_usable(&r.key))
                        .map(|(_, r)| r.id)
                        .collect();
                    self.refuse_unreachable(actions, |r| !r.phone && !can_wait.contains(&r.id));
                    for (_, row) in &mut self.rows {
                        row.pc = false;
                        if can_wait.contains(&row.id) {
                            row.unlock_wait = true;
                        }
                        actions.push(Action::HideRow(row.id));
                    }
                    let keys = &self.keys;
                    self.windows.retain(|w| keys.get(&w.key).is_some_and(|k| !k.end_on_lock));
                }
            }
            Event::Unlock => {
                if self.locked {
                    self.locked = false;
                    for (_, row) in &mut self.rows {
                        row.pc = true;
                        row.unlock_wait = false;
                        actions.push(Action::ShowRow(row.clone()));
                    }
                }
            }
            Event::EndAll => self.windows.clear(),
            Event::Pair(phone) => {
                if self.can_manage() && self.phone.is_none() {
                    let allow = phone.allow_warm;
                    self.phone = Some(phone);
                    if allow && let Some(vault) = &self.vault {
                        self.warm_epoch = self.warm_epoch.saturating_add(1);
                        self.warm = Some(Warm {
                            until: self.now.saturating_add(WARM_TIMEOUT),
                            keys: vault.keys.clone(),
                            epoch: self.warm_epoch,
                        });
                    }
                }
            }
            Event::Unpair => {
                if self.can_unlock() && self.phone.is_some() {
                    self.phone = None;
                    self.wipe_warm(actions);
                    self.withdraw_rows(actions, |_| true);
                    self.windows.clear();
                }
            }
            Event::VaultUnlocked { keys, time } => self.unlock_vault(keys, time, actions),
            Event::LockVault => self.lock_vault(actions),
            Event::HardLockVault => self.hard_lock_vault(actions),
            Event::DisablePhoneUnlock => {
                if self.can_unlock() && self.phone.as_ref().is_some_and(|p| p.allow_warm) {
                    if let Some(p) = &mut self.phone {
                        p.allow_warm = false;
                    }
                    self.wipe_warm(actions);
                }
            }
            Event::PhoneVaultUnlocked { epoch, time } => self.phone_unlock_vault(epoch, time, actions),
            Event::WithdrawPhone(id) => {
                self.refuse_rows(actions, |r| r.id == id && r.phone && !r.pc);
                self.withdraw_rows(actions, |r| r.id == id);
            }
            Event::DropVaultKey(key) => {
                let removed_vault = self.vault.as_mut().is_some_and(|v| v.keys.remove(&key));
                let removed_warm = self.warm.as_mut().is_some_and(|w| w.keys.remove(&key));
                if removed_vault || removed_warm {
                    if removed_vault {
                        actions.push(Action::WipeKey(key.clone()));
                    }
                    for pending in self.take_rows(|r| r.key == key && (r.phone || r.unlock_wait) && !r.pc) {
                        actions.extend([
                            Action::NotInVault(key.clone()),
                            Action::Refuse(pending.id),
                            Action::CloseRow(pending.id),
                        ]);
                    }
                    self.withdraw_rows(actions, |r| r.key == key);
                }
            }
        }
    }

    /// Whether an open window allows this request.
    fn covered(&self, pending: &Pending) -> bool {
        if self.vault.is_none() {
            return false;
        }
        let r = &pending.request;
        // A window needs both a session and a pinned server. A shared key's window covers every session.
        let Some(policy) = self.keys.get(r.key()) else { return false };
        let pinned = r.server().is_some_and(|h| policy.pinned.contains(h));
        pinned
            && pending.session.as_ref().is_some_and(|(session, _)| {
                self.windows.iter().any(|w| {
                    (policy.shared || *session == w.session)
                        && w.key == *r.key()
                        && Some(&w.host) == r.server()
                        && self.now < w.until
                })
            })
    }

    fn serve_next(&mut self, actions: &mut Vec<Action>) {
        // A window opened from one row lets the same session, key and server through in the others.
        if let Some(id) = self.rows.iter().find(|(p, _)| self.covered(p)).map(|(p, _)| p.id) {
            for pending in self.take_rows(|r| r.id == id) {
                actions.extend([sign(pending, Approval::Window), Action::CloseRow(id)]);
            }
            return;
        }
        let Some(pending) = self.queue.pop_front() else { return };
        if self.covered(&pending) {
            actions.push(sign(pending, Approval::Window));
            return;
        }
        // On the PC unless the screen is locked, and at the same time on the phone if there is one that the vault offers
        // the key. While the vault is locked a row waits on the PC (if unlocked) or waits for warm phone unlock (if locked
        // and warm unlock is armed for this key).
        let pc = !self.locked;
        let phone = self.phone.is_some() && self.offers(pending.request.key());
        let unlock_wait = self.vault.is_none() && self.locked && self.warm_usable(pending.request.key());
        let seen = pc || phone || unlock_wait;
        if !seen && self.phone.is_some() {
            let key = pending.request.key().clone();
            actions.push(match self.vault {
                None => Action::RefusedLocked(key),
                Some(_) => Action::NotInVault(key),
            });
        }
        let policy = self.keys.get(pending.request.key()).filter(|_| seen && self.rows.len() < MAX_ROWS);
        let Some(policy) = policy else {
            actions.push(Action::Refuse(pending.id));
            return;
        };
        let server = pending.request.server();
        let pinned = server.is_some_and(|h| policy.pinned.contains(h));
        let trusted = pinned && pending.session.is_some();
        let row = Row {
            id: pending.id,
            pc,
            phone,
            unlock_wait,
            key: pending.request.key().clone(),
            server: server.cloned(),
            pinned,
            session: pending.session.clone(),
            offer_window: trusted.then_some(policy.time),
            until: self.now.saturating_add(ROW_TIMEOUT),
        };
        if pc {
            actions.push(Action::ShowRow(row.clone()));
        }
        if phone {
            actions.push(Action::AskPhone(row.clone()));
        }
        if self.vault.is_none() && self.phone.is_some() {
            actions.push(Action::AskUnlock);
        }
        self.rows.push((pending, row));
    }

    fn set_key(&mut self, key: KeyId, policy: Option<KeyPolicy>, actions: &mut Vec<Action>) {
        if !self.can_manage() {
            return;
        }
        self.refuse_rows(actions, |r| r.key == key);
        let mine = |p: &Pending| *p.request.key() == key;
        actions.extend(self.queue.iter().filter(|p| mine(p)).map(|p| Action::Refuse(p.id)));
        self.queue.retain(|p| !mine(p));
        self.windows.retain(|w| w.key != key);
        match policy {
            Some(policy) => {
                if let Some(vault) = &mut self.vault {
                    vault.keys.insert(key.clone());
                }
                if let Some(warm) = &mut self.warm {
                    warm.keys.insert(key.clone());
                    warm.epoch = warm.epoch.wrapping_add(1);
                }
                self.keys.insert(key, policy);
            }
            None => {
                if self.vault.as_mut().is_some_and(|v| v.keys.remove(&key)) {
                    actions.push(Action::WipeKey(key.clone()));
                }
                if let Some(warm) = &mut self.warm {
                    warm.keys.remove(&key);
                    warm.epoch = warm.epoch.wrapping_add(1);
                }
                self.keys.remove(&key);
            }
        }
    }

    fn click(&mut self, ids: &[RequestId], window: Option<WindowTime>) {
        // A row that has gone meanwhile is simply not chosen.
        let picked: BTreeSet<RequestId> = self.rows().map(|r| r.id).filter(|id| ids.contains(id)).collect();
        // Only an offered window can be chosen, and only for one row.
        let offered = ids.len() == 1 && self.rows().any(|r| picked.contains(&r.id) && r.offer_window.is_some());
        // With the screen unlocked every row is on the PC. A locked vault is unlocked first.
        if self.locked || self.vault.is_none() || !self.picked.is_empty() || (window.is_some() && !offered) {
            return;
        }
        self.picked = picked;
        self.picked_window = window;
    }

    /// Opens a window for the row's session, key and server, if the row may have one. It replaces an earlier one, of any
    /// session if the key is shared, as that one covers every session.
    fn open_window(&mut self, row: Row, time: WindowTime) -> bool {
        let (Some(_), Some((session, name)), Some(host)) = (row.offer_window, row.session, row.server) else {
            return false;
        };
        let key = row.key;
        let shared = self.keys.get(&key).is_some_and(|k| k.shared);
        self.windows.retain(|w| !((shared || w.session == session) && (&w.key, &w.host) == (&key, &host)));
        self.windows.push(Window { session, name, key, host, until: self.now.saturating_add(time.duration()) });
        true
    }

    /// Signs one row on the phone, if the paired phone signed exactly its request. A choice that is not allowed is never
    /// turned into another one.
    fn phone_approve(&mut self, id: RequestId, approval: &PhoneApproval, actions: &mut Vec<Action>) {
        let genuine = self.phone.as_ref().is_some_and(|p| p.key == *approval.key())
            && self.phone_request(id).is_some_and(|r| r.accepts(approval.signed(), approval.choice()));
        let Some(row) = self.rows().find(|r| r.id == id).filter(|r| genuine && self.offers(&r.key)).cloned() else {
            return;
        };
        let how = match approval.choice() {
            None => Approval::PhoneOnce,
            Some(time) if self.phone_window(id).is_some() && self.open_window(row, time) => Approval::PhoneNewWindow,
            Some(_) => return,
        };
        for pending in self.take_rows(|r| r.id == id) {
            actions.extend([sign(pending, how), Action::CloseRow(id)]);
        }
    }

    /// Signs the picked rows of `key`.
    fn approve(&mut self, key: &KeyId, actions: &mut Vec<Action>) {
        if self.locked || self.vault.is_none() {
            return;
        }
        let picked = self.picked.clone();
        let approved = |r: &Row| r.key == *key && picked.contains(&r.id);
        let mut how = Approval::Once;
        let row = self.rows().find(|r| approved(r)).cloned();
        if let Some(time) = self.picked_window
            && let Some(row) = row
            && self.open_window(row, time)
        {
            how = Approval::NewWindow;
        }
        for pending in self.take_rows(approved) {
            let id = pending.id;
            actions.extend([sign(pending, how), Action::CloseRow(id)]);
        }
    }
}

fn sign(pending: Pending, how: Approval) -> Action {
    let r = pending.request;
    Action::Sign { id: pending.id, key: r.key().clone(), data: r.data().to_vec(), flags: r.flags(), how }
}
