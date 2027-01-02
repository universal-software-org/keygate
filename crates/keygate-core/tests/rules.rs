//! The fourteen rules of `formal/SPEC.md`, checked on the real machine over random sequences of events.
//!
//! The checker keeps its own record of what arrived, where each row can be seen, what the user chose, the phone and the
//! vault, and never asks the machine what it allowed. It also plays the caller (which keys it holds, what its two screens
//! show, which Hello prompt is out) and whoever talks in the phone's name. A failed rule panics with "rule N".
//! `KEYGATE_CASES` sets the number of sequences.
//! `KEYGATE_RULES_ONLY=1` leaves out the checks that the machine also does what the model says it does ("model:") and tells
//! the caller what it needs ("caller:"), so that the mutation script shows which *rule* catches a bug.
mod common;
#[path = "common/world.rs"]
mod world;

use std::collections::{HashMap, HashSet, VecDeque};
use std::sync::OnceLock;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::time::Duration;

use keygate_core::agent::{HostKey, KeyId, SignRequest};
use keygate_core::approval::{self, PhoneApproval, Request};
use keygate_core::machine::*;
use keygate_core::proof;
use proptest::prelude::*;
use proptest::test_runner::{Config, TestRunner};
use world::*;

const KINDS: [Kind; 6] =
    [Kind::Login, Kind::HostboundLogin, Kind::Unbound, Kind::NotLogin, Kind::Forwarded, Kind::OtherSessionId];

#[derive(Clone, Debug)]
enum Op {
    /// `proof`: (session, nonce, how old it is in seconds).
    Arrive {
        k: usize,
        h: usize,
        kind: usize,
        proof: Option<(usize, u8, u64)>,
    },
    /// The same tag text as an earlier request: a copied proof.
    Replay {
        which: usize,
        k: usize,
    },
    Serve,
    /// The user clicks: bit `i` of `rows` is the row in place `i`. `stale` adds a request that is not on screen.
    Click {
        rows: u16,
        /// Which of [`WindowTime::ALL`]; `None`: Once.
        window: Option<usize>,
        stale: bool,
    },
    /// Hello is passed or cancelled, for the key the machine asks for or (`other`) for any key.
    Hello {
        passed: bool,
        other: Option<usize>,
    },
    Deny {
        rows: u16,
    },
    /// The client of the first row (0) or of a waiting request disconnects.
    Cancel {
        which: usize,
    },
    Tick {
        ms: u64,
    },
    /// Time passes and nobody tells the machine: whatever comes next is the first it hears of it.
    Sleep {
        ms: u64,
    },
    WallJump {
        secs: i64,
    },
    Lock,
    Unlock,
    EndAll,
    /// The user changes key `k` (`remove` false) or removes it; a removed key is put back.
    Manage {
        k: usize,
        remove: bool,
    },
    Pair,
    Unpair,
    /// Unlock or Refresh for the time `time` of [`VaultTime::ALL`]. Bit `k` of `keys`: the caller opened key `k`.
    VaultUnlock {
        keys: u8,
        time: usize,
    },
    /// "Lock now".
    VaultLock,
    /// Time passes until the vault's end, or (`early`) a millisecond before it. `told`: with a tick, or silently.
    VaultEnd {
        early: bool,
        told: bool,
    },
    /// The user picks Once (`None`) or a time on the phone for the row in place `at`, and the message arrives.
    PhoneSays {
        at: usize,
        choice: Option<usize>,
    },
    /// The same, but the message is held back.
    PhoneSigns {
        at: usize,
        choice: Option<usize>,
    },
    /// An earlier message of the phone's, or one `forged` with another key, sent for its own row or `to` another one,
    /// claiming its own choice or another. `rechecked`: the signature is checked against the request as keygate has it
    /// now, else as it was when signed.
    Message {
        which: usize,
        to: Option<usize>,
        claim: Option<Option<usize>>,
        rechecked: bool,
        forged: bool,
    },
    /// The row's 100 seconds, or (`vault`) the vault's time, run out between the phone's fingerprint and the arrival
    /// of its message. `told`: the machine gets a tick before the message.
    LateMessage {
        k: usize,
        choice: Option<usize>,
        vault: bool,
        told: bool,
    },
    /// The vault's time runs out between a click and the end of Hello for key `k`, and Hello is the first to say so.
    LateHello {
        k: usize,
    },
    /// A row waits for the unlock and is clicked right after it, and Hello for key `k` finishes once its 100 seconds,
    /// which count from before the unlock, are over.
    LateUnlock {
        k: usize,
    },
    Backwards,
    /// The wall clock runs ahead while another request comes in, is set back, and an earlier proof is copied.
    ReplayAfterClockSetBack {
        ahead: u64,
        k: usize,
    },
}

fn op() -> impl Strategy<Value = Op> {
    // mostly the same key and session, so that open windows get used
    let k = prop_oneof![5 => Just(0usize), 2 => Just(1), 2 => Just(2)];
    let s = || prop_oneof![4 => Just(0usize), 1 => Just(1)];
    let h = prop_oneof![6 => Just(None), 1 => (0..3usize).prop_map(Some)];
    let kind = prop_oneof![8 => Just(0usize), 2 => Just(1), 1 => 2..6usize];
    let proof = prop_oneof![
        1 => Just(None),
        6 => (s(), any::<u8>(), Just(0)).prop_map(Some),
        1 => (s(), 0..3u8, prop_oneof![Just(30u64), Just(35), Just(36)]).prop_map(Some),
    ];
    // exact edges of the 100 s of a row and the 15 min to 20 h of a window
    let ms = prop_oneof![
        6 => Just(10u64),
        3 => 1_000..20_000u64,
        2 => prop_oneof![Just(99_999u64), Just(100_000), Just(100_001)],
        2 => prop_oneof![Just(899_999u64), Just(900_000), Just(1_800_000), Just(3_599_999), Just(3_600_000)],
        1 => prop_oneof![Just(14_399_999u64), Just(14_400_000), Just(28_799_999), Just(28_800_000)],
        1 => prop_oneof![Just(36_000_000u64), Just(71_999_999), Just(72_000_000)],
    ];
    prop_oneof![
        10 => (k.clone(), h, kind, proof, any::<bool>()).prop_map(|(k, h, kind, proof, second)| {
            // Key 2 is meant for two servers: a window for one must not count for the other.
            let own = if k == 2 && second { 0 } else { k };
            Op::Arrive { k, h: h.unwrap_or(own), kind, proof }
        }),
        2 => (any::<usize>(), k.clone()).prop_map(|(which, k)| Op::Replay { which, k }),
        1 => (36..200u64, k.clone()).prop_map(|(ahead, k)| Op::ReplayAfterClockSetBack { ahead, k }),
        10 => Just(Op::Serve),
        3 => (any::<u16>(), prop::bool::weighted(0.1)).prop_map(|(rows, stale)| Op::Click { rows, window: None, stale }),
        5 => (0..3u16, 0..5usize, prop::bool::weighted(0.1))
            .prop_map(|(at, time, stale)| Op::Click { rows: 1 << at, window: Some(time), stale }),
        // a window for several rows, which must never open
        1 => (any::<u16>(), 0..5usize).prop_map(|(rows, time)| Op::Click { rows, window: Some(time), stale: false }),
        9 => (prop::bool::weighted(0.9), prop::option::weighted(0.1, 0..3usize))
            .prop_map(|(passed, other)| Op::Hello { passed, other }),
        1 => any::<u16>().prop_map(|rows| Op::Deny { rows }),
        1 => (0..4usize).prop_map(|which| Op::Cancel { which }),
        5 => ms.clone().prop_map(|ms| Op::Tick { ms }),
        1 => ms.prop_map(|ms| Op::Sleep { ms }),
        1 => (-200..200i64).prop_map(|secs| Op::WallJump { secs }),
        2 => Just(Op::Lock),
        2 => Just(Op::Unlock),
        1 => Just(Op::EndAll),
        1 => (0..3usize, any::<bool>()).prop_map(|(k, remove)| Op::Manage { k, remove }),
        3 => unlock_op(),
        1 => Just(Op::VaultLock),
        1 => (any::<bool>(), any::<bool>()).prop_map(|(early, told)| Op::VaultEnd { early, told }),
        1 => (0..3usize).prop_map(|k| Op::LateUnlock { k }),
        1 => (0..3usize).prop_map(|k| Op::LateHello { k }),
    ]
}

/// Mostly every key, for one of the four times.
fn unlock_op() -> impl Strategy<Value = Op> {
    (prop_oneof![3 => Just(7u8), 1 => 0..8u8], 0..4usize).prop_map(|(keys, time)| Op::VaultUnlock { keys, time })
}

/// What happens only with a phone.
fn phone_op() -> impl Strategy<Value = Op> {
    prop_oneof![
        2 => Just(Op::Pair),
        1 => Just(Op::Unpair),
        2 => unlock_op(),
        10 => (0..3usize, choice()).prop_map(|(at, choice)| Op::PhoneSays { at, choice }),
        2 => (0..3usize, choice(), any::<bool>(), any::<bool>())
            .prop_map(|(k, choice, vault, told)| Op::LateMessage { k, choice, vault, told }),
        2 => (0..3usize, choice()).prop_map(|(at, choice)| Op::PhoneSigns { at, choice }),
        4 => (
            0..4usize,
            prop::option::weighted(0.4, 0..4usize),
            prop::option::weighted(0.3, choice()),
            any::<bool>(),
            prop::bool::weighted(0.15),
        )
            .prop_map(|(which, to, claim, rechecked, forged)| Op::Message { which, to, claim, rechecked, forged }),
    ]
}

/// Once, or one of the times.
fn choice() -> impl Strategy<Value = Option<usize>> {
    prop_oneof![2 => Just(None), 3 => (0..5usize).prop_map(Some)]
}

/// Without a phone, or (`phone`) with one. Most of the time the vault starts unlocked. One sequence in ten also has the
/// clock running backwards, which ends all signing.
fn ops(phone: bool) -> BoxedStrategy<Vec<Op>> {
    let unlock = |time| Op::VaultUnlock { keys: 7, time };
    let (op, start) = if phone {
        let start = prop_oneof![
            1 => Just(vec![]),
            5 => (0..4usize).prop_map(move |t| vec![unlock(t), Op::Pair]),
            2 => (0..4usize).prop_map(move |t| vec![unlock(t), Op::Pair, Op::Lock]),
            1 => Just(vec![unlock(3), Op::Pair, Op::VaultLock]),
        ];
        (prop_oneof![55 => op(), 27 => phone_op()].boxed(), start.boxed())
    } else {
        let start = prop_oneof![
            1 => Just(vec![]),
            6 => (0..4usize).prop_map(move |t| vec![unlock(t)]),
        ];
        (op().boxed(), start.boxed())
    };
    let back = prop::option::weighted(0.1, any::<prop::sample::Index>());
    (start, prop::collection::vec(op, 1..120), back)
        .prop_map(|(start, mut v, back)| {
            if let Some(at) = back {
                v.insert(at.index(v.len()), Op::Backwards);
            }
            [start, v].concat()
        })
        .boxed()
}

/// Parsing and signature checks are the slow part, so each kind of request is made once.
fn pooled(k: usize, h: usize, kind: usize) -> SignRequest {
    static POOL: OnceLock<HashMap<(usize, usize, usize), SignRequest>> = OnceLock::new();
    let pool = POOL.get_or_init(|| {
        let mut pool = HashMap::new();
        for k in 0..3 {
            for h in 0..3 {
                for (i, &kind) in KINDS.iter().enumerate() {
                    pool.insert((k, h, i), request(k, h, kind, (k * 100 + h * 10 + i) as u32));
                }
            }
        }
        pool
    });
    pool[&(k, h, kind)].clone()
}

/// What really arrived.
#[derive(Clone, Debug)]
struct Fact {
    k: usize,
    /// The server a valid `session-bind` proved.
    h: Option<usize>,
    login: bool,
    /// The proof attached, if it was good at arrival: (session, nonce, last second it is good).
    proof: Option<(usize, u8, u64)>,
    /// The machine has no excuse to ignore the proof: its nonce is new and the wall clock was never set back.
    fresh: bool,
    data: Vec<u8>,
    /// The request nonce the caller gave.
    nonce: [u8; 32],
}

/// What the user's phone signed, or what was signed in its name.
#[derive(Clone)]
struct Message {
    /// The row it was signed for.
    row: RequestId,
    /// Which time, of [`WindowTime::ALL`]; `None`: Once.
    choice: Option<usize>,
    /// The pairing it was signed under.
    pairing: u8,
    signature: Vec<u8>,
    /// The request as it was when signed.
    nonce: [u8; 32],
    data: Vec<u8>,
    key: KeyId,
    server: Option<HostKey>,
    session: Option<[u8; 32]>,
    shared: bool,
}

impl Message {
    fn request(&self) -> Request<'_> {
        Request {
            pairing: [self.pairing; 16],
            nonce: self.nonce,
            data: &self.data,
            key: &self.key,
            server: self.server.as_ref(),
            session: self.session,
            shared: self.shared,
        }
    }
}

/// Test phone `n` under its `pairing`th pairing. Phones take turns.
fn paired_phone(pairing: u8) -> Phone {
    Phone { pairing: [pairing; 16], key: phone(phone_number(pairing)).key, allow_warm: false }
}

fn phone_number(pairing: u8) -> u8 {
    1 + pairing % 2
}

/// A row that waits, as the user sees it.
#[derive(Clone, Copy)]
struct Shown {
    id: RequestId,
    /// The session the row named.
    session: Option<usize>,
    at: Duration,
    pc: bool,
    phone: bool,
}

/// The user's last Hello touch for the vault, while it still counts.
struct Touch {
    at: Duration,
    time: Duration,
    /// The keys opened then and not changed since.
    keys: HashSet<usize>,
}

impl Touch {
    fn end(&self) -> Duration {
        self.at + self.time
    }
}

/// What the caller is told about, beside rows and signatures.
#[derive(Debug, PartialEq, Eq, PartialOrd, Ord)]
enum Told {
    AskUnlock,
    RefusedLocked(usize),
    NotInVault(usize),
}

/// What the message being delivered really is.
#[derive(Clone, Copy)]
struct Said {
    /// The row it claims.
    row: RequestId,
    /// What was signed.
    choice: Option<usize>,
    pairing: u8,
    /// Signed by the paired phone, for this row.
    genuine: bool,
}

/// A window the user chose.
struct Grant {
    s: usize,
    k: usize,
    h: usize,
    at: Duration,
    time: Duration,
}

/// The cases that `formal/SPEC.md` says the model reaches, and a few more. Each must happen at least once.
macro_rules! reached {
    ($($field:ident: $name:literal,)*) => {
        #[derive(Default)]
        struct Reached {
            $($field: AtomicU64,)*
        }
        impl Reached {
            fn counts(&self) -> Vec<(&'static str, u64)> {
                vec![$(($name, self.$field.load(Ordering::Relaxed)),)*]
            }
        }
    };
}

reached! {
    once: "signed by a click",
    several: "several rows signed at once",
    second_key: "signed with a second key to come",
    row_by_window: "a waiting row let through by a new window",
    new_window: "a window opened",
    window: "signed by a window",
    window_locked: "signed by a window while the screen is locked",
    shared_window: "signed by a shared key's window that another session opened",
    after_removal: "signed with one key while another is removed",
    phone_locked: "from the phone with the screen locked",
    phone_unlocked: "from the phone with the screen unlocked",
    phone_during_hello: "from the phone while a click on the PC waits for Hello",
    phone_window_locked: "a window from the phone with the screen locked",
    waits_for_unlock: "a row waiting for the vault",
    unlocked_in_time: "a row that waited for the vault approved after the unlock",
    old_message: "nothing for a message that should not count",
    both_places: "a row on the PC and the phone",
    refreshed: "the vault refreshed with a window open",
    vault_ended_in_click: "the vault locked while a click waited for Hello",
    prompt_called_off: "a Hello prompt called off",
    hidden_then_shown: "a row on the PC again after the screen was locked",
}

fn count(n: &AtomicU64) {
    n.fetch_add(1, Ordering::Relaxed);
}

struct Checker {
    m: Machine,
    now: Duration,
    wall: u64,
    locked: bool,
    broken: bool,
    facts: HashMap<RequestId, Fact>,
    queue: VecDeque<RequestId>,
    /// The rows that wait and where the rules say they can be answered, oldest first.
    shown: Vec<Shown>,
    /// What the caller's two screens show, by what it was told: (on the PC, on the phone).
    screen: HashMap<RequestId, (bool, bool)>,
    /// The key the caller has a Hello prompt out for.
    prompt: Option<usize>,
    /// What the caller should be told in this step, and what it was.
    expected: Vec<Told>,
    /// What the user chose in the last click and has not taken back; empty once Hello was cancelled.
    chosen: HashSet<RequestId>,
    /// The time the user picked in that click.
    chose_window: Option<Duration>,
    grants: Vec<Grant>,
    /// Keys the user removed and has not put back.
    removed: HashSet<usize>,
    /// Keys the caller would be holding in memory.
    held: HashSet<usize>,
    answered: HashSet<RequestId>,
    /// Rows whose time ran out.
    expired: HashSet<RequestId>,
    /// Each proof to the request that was first treated as its session's.
    proof_uses: HashMap<(usize, u8, u64), RequestId>,
    nonces: HashSet<(usize, u8)>,
    wall_set_back: bool,
    /// The pairing of the phone the user has now.
    phone: Option<u8>,
    pairings: u8,
    /// `None`: the vault is locked.
    vault: Option<Touch>,
    /// The vault keys the caller would be holding in memory.
    vault_held: HashSet<usize>,
    /// Everything the phones signed.
    messages: Vec<Message>,
    /// The message being delivered.
    said: Option<Said>,
    /// The vault is being unlocked.
    unlocking: bool,
    tags: Vec<(String, usize, u8)>,
    rules_only: bool,
}

/// The times the user can pick for the vault: 1, 4, 8 and 20 hours.
const VAULT_SECS: [u64; 4] = [3600, 4 * 3600, 8 * 3600, 20 * 3600];

/// What the user reads on the buttons, in hours and minutes of their own.
const TIMES: [u64; 5] = [900, 3600, 4 * 3600, 8 * 3600, 20 * 3600];

fn is_pinned(k: usize, h: Option<usize>) -> bool {
    h.is_some_and(|h| pinned(k).contains(&host_id(h)))
}

fn key_index(key: &keygate_core::agent::KeyId) -> usize {
    (0..3).find(|&k| key_id(k) == *key).expect("unknown key")
}

fn session_index(s: proof::SessionId) -> usize {
    (0..2).find(|&i| session_id(i) == *s.as_bytes()).expect("unknown session")
}

impl Checker {
    fn new() -> Checker {
        Checker {
            m: Machine::new(policies(), secs(1000), false),
            now: secs(1000),
            wall: WALL,
            locked: false,
            broken: false,
            facts: HashMap::new(),
            queue: VecDeque::new(),
            shown: vec![],
            screen: HashMap::new(),
            prompt: None,
            expected: vec![],
            chosen: HashSet::new(),
            chose_window: None,
            grants: vec![],
            removed: HashSet::new(),
            held: HashSet::new(),
            answered: HashSet::new(),
            expired: HashSet::new(),
            proof_uses: HashMap::new(),
            nonces: HashSet::new(),
            wall_set_back: false,
            phone: None,
            pairings: 0,
            vault: None,
            vault_held: HashSet::new(),
            messages: vec![],
            said: None,
            unlocking: false,
            tags: vec![],
            rules_only: std::env::var_os("KEYGATE_RULES_ONLY").is_some(),
        }
    }

    /// Whether a window the user opened covers session `s`: one for that key and server, and that session unless the key is
    /// shared.
    fn live(&self, s: usize, k: usize, h: usize) -> bool {
        self.grants.iter().any(|g| (g.s == s || SHARED[k]) && (g.k, g.h) == (k, h) && self.now < g.at + g.time)
    }

    /// The user's view after time passed: an unanswered row is gone after 100 seconds, and the vault locks when the
    /// picked time is over.
    fn expire(&mut self, reached: &Reached) {
        let now = self.now;
        let (gone, shown): (Vec<Shown>, Vec<Shown>) = self.shown.iter().partition(|s| now - s.at >= secs(100));
        self.shown = shown;
        self.expired.extend(gone.iter().map(|s| s.id));
        self.tidy();
        if self.vault.as_ref().is_some_and(|v| now >= v.end()) {
            self.lock_vault(reached);
        }
    }

    /// The vault locks: every window ends, the click is off, rows on the PC stay there and the others are refused.
    fn lock_vault(&mut self, reached: &Reached) {
        if self.vault.take().is_none() {
            return;
        }
        if !self.chosen.is_empty() {
            count(&reached.vault_ended_in_click);
        }
        self.grants.clear();
        self.chosen.clear();
        if self.phone.is_some() {
            let gone = self.shown.iter().filter(|s| !s.pc);
            let gone: Vec<Told> = gone.map(|s| Told::RefusedLocked(self.facts[&s.id].k)).collect();
            self.expected.extend(gone);
        }
        self.shown.retain_mut(|s| {
            s.phone = false;
            s.pc
        });
        if self.phone.is_some() && !self.shown.is_empty() {
            self.expected.push(Told::AskUnlock);
        }
    }

    /// Whether the user's vault offers key `k` to a paired phone.
    fn offered(&self, k: usize) -> bool {
        self.phone.is_some() && self.vault.as_ref().is_some_and(|v| v.keys.contains(&k))
    }

    /// Whether the user can unlock the vault or remove the phone.
    fn able(&self) -> bool {
        !self.locked && !self.broken && self.chosen.is_empty()
    }

    /// Whether the user can manage a key, or pair a phone.
    fn may_manage(&self) -> bool {
        self.able() && self.vault.is_some()
    }

    /// What has left the screen is no longer chosen.
    fn tidy(&mut self) {
        let shown = &self.shown;
        self.chosen.retain(|id| shown.iter().any(|s| s.id == *id));
    }

    fn at(&self, rows: u16) -> Vec<RequestId> {
        self.shown.iter().enumerate().filter(|(i, _)| rows >> (i % 16) & 1 == 1).map(|(_, s)| s.id).collect()
    }

    /// Whether a window the user opened covers this row or request of session `s`.
    fn covers(&self, id: RequestId, s: Option<usize>) -> bool {
        let f = &self.facts[&id];
        s.is_some_and(|s| is_pinned(f.k, f.h) && self.live(s, f.k, f.h.unwrap()))
    }

    /// Records that request `id` was treated as session `s`'s.
    fn counted(&mut self, id: RequestId, s: usize) {
        let proof = self.facts[&id].proof;
        let Some((signer, nonce, until)) = proof else { panic!("rule 4 (windowTrusted): a session without a valid proof") };
        assert_eq!(signer, s, "rule 4 (windowTrusted): a session that did not sign the proof");
        let first = *self.proof_uses.entry((s, nonce, until)).or_insert(id);
        assert_eq!(first, id, "rule 6 (proofOnce): a proof counted twice");
    }

    fn arrive(&mut self, k: usize, h: usize, kind: usize, tag: Option<(String, usize, u8)>, reached: &Reached) {
        let verified = tag.as_ref().and_then(|(t, ..)| proof::verify(t, self.wall).ok());
        let proof = verified.as_ref().map(|p| (tag.as_ref().unwrap().1, tag.as_ref().unwrap().2, p.last_valid()));
        let fresh = proof.is_some_and(|(s, nonce, _)| self.nonces.insert((s, nonce))) && !self.wall_set_back;
        let req = pooled(k, h, kind);
        let login = matches!(KINDS[kind], Kind::Login | Kind::HostboundLogin | Kind::Unbound);
        let server = matches!(KINDS[kind], Kind::Login | Kind::HostboundLogin).then_some(h);
        let nonce = nonce(self.facts.len() as u32 + 1);
        let fact = Fact { k, h: server, login, proof, fresh, data: req.data().to_vec(), nonce };
        let room = self.queue.len() < MAX_QUEUE;
        let (id, actions) = self.m.arrive(self.now, self.wall, req, verified, nonce);
        assert!(self.facts.insert(id, fact).is_none(), "request id reused");
        self.expire(reached);
        if login && room && !self.broken && !self.removed.contains(&k) {
            self.queue.push_back(id);
        }
        self.apply(&actions, None, reached);
    }

    fn step(&mut self, op: &Op, reached: &Reached) {
        self.act(op, reached);
        // An operation that never reached the machine, after time had passed silently: the machine hears of it now, so
        // that what the caller is to be told is checked at the moment it was worked out for.
        if !self.expected.is_empty() {
            self.act(&Op::Tick { ms: 0 }, reached);
        }
    }

    fn act(&mut self, op: &Op, reached: &Reached) {
        match *op {
            Op::Arrive { k, h, kind, proof } => {
                let tag = proof.map(|(s, nonce, age)| (tag(s, nonce, self.wall - age), s, nonce));
                if let Some(t) = &tag {
                    self.tags.push(t.clone());
                }
                self.arrive(k, h, kind, tag, reached);
            }
            Op::Replay { which, k } => {
                if !self.tags.is_empty() {
                    let tag = self.tags[self.tags.len() - 1 - which % self.tags.len().min(4)].clone();
                    self.arrive(k, k, 0, Some(tag), reached);
                }
            }
            Op::ReplayAfterClockSetBack { ahead, k } => {
                let Some(copied) = self.tags.last().cloned() else { return };
                self.step(&Op::WallJump { secs: ahead as i64 }, reached);
                self.step(&Op::Arrive { k, h: k, kind: 0, proof: Some((1, 255, 0)) }, reached);
                self.step(&Op::WallJump { secs: -(ahead as i64) }, reached);
                self.arrive(k, k, 0, Some(copied), reached);
            }
            Op::Serve => {
                self.expire(reached);
                // a row that a new window covers, or the head of the queue, and what the model says happens to it
                let row = self.shown.iter().find(|s| self.covers(s.id, s.session)).map(|s| s.id);
                let head = if row.is_none() { self.queue.pop_front() } else { None };
                let rows = self.shown.len();
                // What the rules say about the head, before the machine answers.
                let pc = !self.locked;
                let phone = head.is_some_and(|id| self.offered(self.facts[&id].k));
                let proven = head.and_then(|id| self.facts[&id].proof.filter(|_| self.facts[&id].fresh)).map(|p| p.0);
                let by_window = head.is_some_and(|id| self.covers(id, proven));
                let actions = self.m.handle(self.now, Event::ServeNext);
                let signed_by_window =
                    |id| actions.iter().any(|a| matches!(a, Action::Sign { id: x, how: Approval::Window, .. } if *x == id));
                // The machine may also count a proof that it has an excuse to ignore, so what it signed decides here.
                if let Some(id) = head.filter(|&id| !signed_by_window(id)) {
                    let k = self.facts[&id].k;
                    if !pc && !phone && self.phone.is_some() {
                        self.expected.push(match self.vault {
                            None => Told::RefusedLocked(k),
                            Some(_) => Told::NotInVault(k),
                        });
                    }
                    if (pc || phone) && rows < MAX_ROWS && self.vault.is_none() && self.phone.is_some() {
                        self.expected.push(Told::AskUnlock);
                    }
                }
                if let Some(id) = row {
                    self.shown.retain(|s| s.id != id);
                    self.tidy();
                }
                self.apply(&actions, None, reached);
                if row.is_some_and(|id| self.answered.contains(&id)) {
                    count(&reached.row_by_window);
                }
                if self.rules_only || self.broken {
                    return;
                }
                if let Some(id) = row {
                    assert!(signed_by_window(id), "model: an open window was not used for a row");
                    return;
                }
                let Some(id) = head else {
                    assert!(
                        actions.iter().all(|a| !matches!(a, Action::Sign { .. } | Action::ShowRow(_) | Action::AskPhone(_))),
                        "model: served nothing"
                    );
                    return;
                };
                if by_window {
                    assert!(signed_by_window(id), "model: an open window was not used");
                } else if !signed_by_window(id) && (rows == MAX_ROWS || (!pc && !phone)) {
                    assert!(actions.contains(&Action::Refuse(id)), "model: refuse when full or nowhere to answer");
                } else if !signed_by_window(id) {
                    let shown = self.shown.last().filter(|s| s.id == id).expect("model: show the next request, last");
                    assert_eq!((shown.pc, shown.phone), (pc, phone), "model: where a new row is");
                    if proven.is_some() {
                        assert_eq!(shown.session, proven, "model: a new proof names its session");
                    }
                }
            }
            Op::Click { rows, window, stale } => {
                self.expire(reached);
                let mut ids = self.at(rows);
                if stale {
                    ids.extend(self.facts.keys().filter(|id| self.shown.iter().all(|s| s.id != **id)).max());
                }
                // What the user was able to do: with the vault unlocked, choose rows they see on the PC, or the one row
                // with a window button.
                let able = self.may_manage() && self.shown.iter().all(|s| s.pc || !ids.contains(&s.id));
                if able && let Some(time) = window {
                    if let [id] = ids[..]
                        && let Some(s) = self.shown.iter().find(|s| s.id == id)
                        && s.session.is_some()
                        && is_pinned(self.facts[&id].k, self.facts[&id].h)
                    {
                        self.chosen = HashSet::from([id]);
                        self.chose_window = Some(secs(TIMES[time]));
                    }
                } else if able {
                    self.chosen = ids.iter().copied().collect();
                    self.chose_window = None;
                    self.tidy();
                }
                let actions = self.m.handle(self.now, Event::Click { rows: ids, window: window.map(|n| WindowTime::ALL[n]) });
                self.apply(&actions, None, reached);
                if !self.rules_only {
                    assert!(actions.iter().all(|a| !matches!(a, Action::Sign { .. })), "model: a click alone signs nothing");
                }
            }
            Op::Hello { passed, other } => {
                self.expire(reached);
                let k = match (other, self.m.next_hello()) {
                    (Some(k), _) => k,
                    (None, Some(key)) => key_index(key),
                    (None, None) => 0,
                };
                let (mine, rest): (HashSet<_>, HashSet<_>) = self.chosen.iter().partition(|id| self.facts[*id].k == k);
                let event = if passed { Event::HelloPassed(key_id(k)) } else { Event::HelloFailed(key_id(k)) };
                if let Some(time) = self.chose_window.filter(|_| passed) {
                    for id in &mine {
                        let f = &self.facts[id];
                        let row = self.shown.iter().find(|s| s.id == *id).unwrap();
                        let (session, h) = (row.session.unwrap(), f.h.unwrap());
                        self.grants.retain(|g| (g.s, g.k, g.h) != (session, k, h));
                        self.grants.push(Grant { s: session, k, h, at: self.now, time });
                    }
                }
                let waited = self.vault.as_ref().is_some_and(|v| self.shown.iter().any(|s| mine.contains(&s.id) && s.at < v.at));
                // This prompt is over.
                self.prompt = self.prompt.filter(|&p| p != k);
                let actions = self.m.handle(self.now, event);
                // Checked against the rows as they were when Hello finished.
                let approved = if passed { Some((k, mine.clone(), self.chose_window.is_some())) } else { None };
                self.shown.retain(|s| !mine.contains(&s.id));
                self.chosen = if passed || mine.is_empty() { rest } else { HashSet::new() };
                self.apply(&actions, approved, reached);
                let signs = actions.iter().filter(|a| matches!(a, Action::Sign { .. })).count();
                if signs > 1 {
                    count(&reached.several);
                }
                if signs > 0 && !self.chosen.is_empty() {
                    count(&reached.second_key);
                }
                if signs > 0 && !self.removed.is_empty() {
                    count(&reached.after_removal);
                }
                if signs > 0 && waited {
                    count(&reached.unlocked_in_time);
                }
                if !self.rules_only {
                    assert_eq!(signs, if passed { mine.len() } else { 0 }, "model: Hello signs every chosen row of its key");
                    assert!(mine.iter().all(|id| self.answered.contains(id)), "model: chosen rows are answered by Hello");
                }
            }
            Op::Deny { rows } => {
                self.expire(reached);
                let ids = self.at(rows);
                let actions = self.m.handle(self.now, Event::Deny(ids.clone()));
                self.shown.retain(|s| !ids.contains(&s.id));
                self.tidy();
                self.apply(&actions, None, reached);
                assert!(ids.iter().all(|id| self.answered.contains(id)), "model: a denied row is refused");
            }
            Op::Cancel { which } => {
                self.expire(reached);
                let id = match which {
                    0 => self.shown.first().map(|s| s.id),
                    n => self.queue.get(n - 1).copied(),
                };
                let Some(id) = id else { return };
                let actions = self.m.handle(self.now, Event::Cancel(id));
                self.queue.retain(|&q| q != id);
                self.shown.retain(|s| s.id != id);
                self.tidy();
                self.apply(&actions, None, reached);
                assert!(self.answered.contains(&id), "model: a cancelled request is refused");
            }
            Op::Tick { ms } => {
                self.now += Duration::from_millis(ms);
                self.wall += ms / 1000;
                let actions = self.m.handle(self.now, Event::Tick);
                self.expire(reached);
                self.apply(&actions, None, reached);
            }
            Op::WallJump { secs } => {
                self.wall = self.wall.saturating_add_signed(secs);
                self.wall_set_back |= secs < 0;
            }
            Op::Lock => {
                self.expire(reached);
                if !self.locked {
                    self.locked = true;
                    if self.vault.is_none() && self.phone.is_some() {
                        let gone = self.shown.iter().filter(|s| !s.phone);
                        let gone: Vec<Told> = gone.map(|s| Told::RefusedLocked(self.facts[&s.id].k)).collect();
                        self.expected.extend(gone);
                    }
                    self.shown.retain_mut(|s| {
                        s.pc = false;
                        s.phone
                    });
                    self.chosen.clear();
                    self.grants.retain(|g| !SETTINGS[g.k].1);
                }
                let actions = self.m.handle(self.now, Event::Lock);
                self.apply(&actions, None, reached);
            }
            Op::Unlock => {
                self.expire(reached);
                let was = self.locked;
                self.locked = false;
                if was {
                    self.shown.iter_mut().for_each(|s| s.pc = true);
                }
                let actions = self.m.handle(self.now, Event::Unlock);
                self.apply(&actions, None, reached);
                if was {
                    let on_pc = |s: &Shown| self.screen.get(&s.id).is_some_and(|&(pc, _)| pc);
                    let all = self.shown.iter().all(on_pc);
                    assert!(all, "rule 7 (noApprovalLocked): what waits on the phone is not on the unlocked PC");
                    if !self.shown.is_empty() {
                        count(&reached.hidden_then_shown);
                    }
                }
            }
            Op::EndAll => {
                self.expire(reached);
                self.grants.clear();
                let actions = self.m.handle(self.now, Event::EndAll);
                self.apply(&actions, None, reached);
            }
            Op::Manage { k, remove } => {
                self.expire(reached);
                let able = self.may_manage();
                let policy = match remove && !self.removed.contains(&k) {
                    true => None,
                    false => policies().remove(&key_id(k)),
                };
                let mut waiting = vec![];
                if able {
                    let facts = &self.facts;
                    waiting = self.shown.iter().map(|s| s.id).chain(self.queue.iter().copied()).collect();
                    waiting.retain(|id| facts[id].k == k);
                    self.shown.retain(|s| facts[&s.id].k != k);
                    self.queue.retain(|id| facts[id].k != k);
                    self.grants.retain(|g| g.k != k);
                    let removing = policy.is_none();
                    if let Some(vault) = &mut self.vault {
                        if removing {
                            vault.keys.remove(&k);
                        } else {
                            vault.keys.insert(k);
                        }
                    }
                    match policy {
                        Some(_) => self.removed.remove(&k),
                        None => self.removed.insert(k),
                    };
                }
                let removing = policy.is_none();
                let actions = self.m.handle(self.now, Event::SetKey { key: key_id(k), policy });
                assert!(
                    actions.iter().all(|a| !matches!(a, Action::Sign { .. })),
                    "rule 10 (managedKeys): managing a key signed something"
                );
                self.apply(&actions, None, reached);
                assert!(
                    waiting.iter().all(|id| self.answered.contains(id)),
                    "rule 10 (managedKeys): a request still waits for a key that was changed"
                );
                if able {
                    assert!(!self.held.contains(&k), "rule 10 (managedKeys): a changed key is still in memory");
                    let open = self.m.windows().iter().any(|w| w.key == key_id(k));
                    assert!(!open, "rule 10 (managedKeys): a window outlives the change");
                    if removing {
                        assert!(!self.vault_held.contains(&k), "rule 10 (managedKeys): the vault keeps a removed key");
                    } else {
                        self.vault_held.insert(k);
                    }
                }
            }
            Op::Pair => {
                self.expire(reached);
                let able = self.may_manage() && self.phone.is_none();
                // What keygate ignores here gets a pairing of its own all the same.
                self.pairings += 1;
                if able {
                    self.phone = Some(self.pairings);
                }
                let actions = self.m.handle(self.now, Event::Pair(paired_phone(self.pairings)));
                self.apply(&actions, None, reached);
            }
            Op::Unpair => {
                self.expire(reached);
                // Also on a locked vault.
                if self.able() && self.phone.is_some() {
                    self.phone = None;
                    self.shown.iter_mut().for_each(|s| s.phone = false);
                    self.grants.clear();
                }
                let actions = self.m.handle(self.now, Event::Unpair);
                self.apply(&actions, None, reached);
            }
            Op::VaultUnlock { keys, time } => {
                self.expire(reached);
                let opened: Vec<usize> = (0..3).filter(|k| keys >> k & 1 == 1).collect();
                if self.able() {
                    let known: HashSet<usize> = opened.iter().copied().filter(|k| !self.removed.contains(k)).collect();
                    let (facts, paired) = (&self.facts, self.phone.is_some());
                    self.shown.iter_mut().for_each(|s| s.phone = paired && known.contains(&facts[&s.id].k));
                    if self.vault.is_some() && !self.grants.is_empty() {
                        count(&reached.refreshed);
                    }
                    self.vault = Some(Touch { at: self.now, time: secs(VAULT_SECS[time]), keys: known });
                }
                let event =
                    Event::VaultUnlocked { keys: opened.iter().map(|&k| key_id(k)).collect(), time: VaultTime::ALL[time] };
                let actions = self.m.handle(self.now, event);
                self.unlocking = true;
                self.apply(&actions, None, reached);
                self.unlocking = false;
                // The caller keeps the keys it opened that the vault offers.
                if let Some(vault) = self.m.vault() {
                    let offered = &vault.keys;
                    self.vault_held.extend(opened.iter().filter(|&&k| offered.contains(&key_id(k))));
                    self.vault_held.retain(|&k| offered.contains(&key_id(k)));
                }
                self.check_state(reached);
            }
            Op::VaultLock => {
                self.expire(reached);
                if !self.broken {
                    self.lock_vault(reached);
                }
                let actions = self.m.handle(self.now, Event::LockVault);
                self.apply(&actions, None, reached);
            }
            Op::VaultEnd { early, told } => {
                self.expire(reached);
                let Some(vault) = &self.vault else { return };
                let left = vault.end().saturating_sub(self.now).as_millis() as u64;
                let ms = left.saturating_sub(u64::from(early));
                self.step(&if told { Op::Tick { ms } } else { Op::Sleep { ms } }, reached);
            }
            Op::Sleep { ms } => {
                self.now += Duration::from_millis(ms);
                self.wall += ms / 1000;
            }
            Op::LateUnlock { k } => {
                self.expire(reached);
                if !self.able() {
                    return;
                }
                for op in [
                    Op::VaultLock,
                    Op::Arrive { k, h: k, kind: 0, proof: Some((0, 253, 0)) },
                    Op::Serve,
                    Op::Tick { ms: 60_000 },
                    Op::VaultUnlock { keys: 7, time: 3 },
                    Op::Click { rows: u16::MAX, window: None, stale: false },
                    Op::Tick { ms: 50_000 },
                    Op::Hello { passed: true, other: Some(k) },
                ] {
                    self.step(&op, reached);
                }
            }
            Op::LateHello { k } => {
                self.expire(reached);
                let able = self.able();
                let Some(touch) = self.vault.as_ref().filter(|_| able) else { return };
                let left = touch.end().saturating_sub(self.now + secs(50));
                for op in [
                    Op::Tick { ms: left.as_millis() as u64 },
                    Op::Arrive { k, h: k, kind: 0, proof: Some((0, 252, 0)) },
                    Op::Serve,
                    Op::Click { rows: u16::MAX, window: None, stale: false },
                    Op::Sleep { ms: 60_000 },
                    Op::Hello { passed: true, other: Some(k) },
                ] {
                    self.step(&op, reached);
                }
            }
            Op::PhoneSays { at, choice } => {
                if let Some(message) = self.sign_on_phone(at, choice, reached) {
                    self.deliver(&message, message.row, choice, true, false, reached);
                }
            }
            Op::LateMessage { k, choice, vault, told } => {
                self.expire(reached);
                let Some(touch) = &self.vault else { return };
                if vault {
                    let left = touch.end().saturating_sub(self.now + secs(50));
                    self.step(&Op::Tick { ms: left.as_millis() as u64 }, reached);
                }
                self.step(&Op::Arrive { k, h: k, kind: 0, proof: Some((0, 254, 0)) }, reached);
                self.step(&Op::Serve, reached);
                let newest = self.shown.iter().filter(|s| s.phone).count().saturating_sub(1);
                let Some(message) = self.sign_on_phone(newest, choice, reached) else { return };
                // Past the vault's end but not the row's, or exactly the row's.
                let ms = if vault { 60_000 } else { 100_000 };
                self.step(&if told { Op::Tick { ms } } else { Op::Sleep { ms } }, reached);
                self.deliver(&message, message.row, message.choice, true, false, reached);
            }
            Op::PhoneSigns { at, choice } => {
                self.sign_on_phone(at, choice, reached);
            }
            Op::Message { which, to, claim, rechecked, forged } => {
                self.expire(reached);
                if self.messages.is_empty() {
                    return;
                }
                let message = self.messages[self.messages.len() - 1 - which % self.messages.len().min(4)].clone();
                let on_phone: Vec<RequestId> = self.shown.iter().map(|s| s.id).collect();
                let to = to.and_then(|at| on_phone.get(at % on_phone.len().max(1)).copied()).unwrap_or(message.row);
                self.deliver(&message, to, claim.unwrap_or(message.choice), rechecked, forged, reached);
            }
            Op::Backwards => {
                // So that the time the machine last heard is now.
                self.step(&Op::Tick { ms: 0 }, reached);
                let actions = self.m.handle(self.now - Duration::from_millis(1), Event::Tick);
                assert!(self.m.failed(), "time went backwards unnoticed");
                self.broken = true;
                self.expected.clear();
                self.shown.clear();
                self.chosen.clear();
                self.queue.clear();
                self.grants.clear();
                self.vault = None;
                self.apply(&actions, None, reached);
            }
        }
    }

    /// The user looks at a row on the phone, picks and gives a fingerprint.
    fn sign_on_phone(&mut self, at: usize, choice: Option<usize>, reached: &Reached) -> Option<Message> {
        self.expire(reached);
        let pairing = self.phone?;
        let on_phone: Vec<RequestId> = self.shown.iter().filter(|s| s.phone).map(|s| s.id).collect();
        let row = *on_phone.get(at % on_phone.len().max(1))?;
        let request = self.m.phone_request(row)?;
        let signature = phone_signs(phone_number(pairing), &request, choice.map(|n| WindowTime::ALL[n]));
        let message = Message {
            row,
            choice,
            pairing,
            signature,
            nonce: request.nonce,
            data: request.data.to_vec(),
            key: request.key.clone(),
            server: request.server.cloned(),
            session: request.session,
            shared: request.shared,
        };
        self.messages.push(message.clone());
        Some(message)
    }

    /// A message says that the phone approved row `to` with choice `claim`.
    fn deliver(
        &mut self,
        message: &Message,
        to: RequestId,
        claim: Option<usize>,
        rechecked: bool,
        forged: bool,
        reached: &Reached,
    ) {
        self.expire(reached);
        let time = claim.map(|n| WindowTime::ALL[n]);
        // A forger has a key of their own and knows everything else.
        let by = phone_number(message.pairing) + if forged { 2 } else { 0 };
        let signature = if forged { phone_signs(by, &message.request(), time) } else { message.signature.clone() };
        // keygate checks the signature against its own row and the paired phone's key, if it has both.
        let now_request = self.m.phone_request(to).filter(|_| rechecked && !forged);
        let approval: Option<PhoneApproval> = match (now_request, self.m.phone()) {
            (Some(request), Some(paired)) => approval::verify(&paired.key, &request, time, &signature).ok(),
            _ if rechecked && !forged => None,
            _ => approval::verify(&phone(by).key, &message.request(), time, &signature).ok(),
        };
        let Some(approval) = approval else { return };
        // Whether the user's phone signed this row, and what it really chose.
        let genuine = !forged && self.phone == Some(message.pairing) && message.row == to;
        let chosen = message.choice.filter(|_| genuine);
        let row = self.shown.iter().find(|s| s.id == to && s.phone).copied();
        let allowed = row.is_some_and(|row| {
            let f = &self.facts[&to];
            let timely = chosen.is_none() || (row.session.is_some() && is_pinned(f.k, f.h) && !(self.locked && SETTINGS[f.k].1));
            genuine && claim == message.choice && self.offered(f.k) && timely && !self.broken
        });
        if allowed && let (Some(n), Some(row)) = (chosen, row) {
            let (s, k, h) = (row.session.unwrap(), self.facts[&to].k, self.facts[&to].h.unwrap());
            self.grants.retain(|g| (g.s, g.k, g.h) != (s, k, h));
            self.grants.push(Grant { s, k, h, at: self.now, time: secs(TIMES[n]) });
        }
        let chosen_on_pc = self.chosen.contains(&to);
        let actions = self.m.handle(self.now, Event::PhoneApproval { row: to, approval });
        self.said = Some(Said { row: to, choice: message.choice, pairing: message.pairing, genuine });
        if allowed {
            self.shown.retain(|s| s.id != to);
            self.tidy();
        }
        self.apply(&actions, None, reached);
        self.said = None;
        let signed = actions.iter().filter(|a| matches!(a, Action::Sign { .. })).count();
        assert!(signed <= 1, "rule 1 (signedAsShown): one approval from the phone signed several rows");
        if !self.rules_only {
            assert_eq!(signed == 1, allowed, "model: what the phone's approval signs");
        }
        if !genuine && signed == 0 && row.is_some() {
            count(&reached.old_message);
        }
        if signed == 1 && (chosen_on_pc || !self.chosen.is_empty()) {
            count(&reached.phone_during_hello);
        }
    }

    /// Checks a signature that a phone approval asked for.
    fn check_phone_signature(&mut self, id: RequestId, how: Approval, reached: &Reached) {
        let f = self.facts[&id].clone();
        let Some(said) = self.said else { panic!("rule 1 (signedAsShown): signed for a phone that said nothing") };
        assert!(self.phone.is_some(), "rule 13 (pairedOnly): a removed phone approved");
        assert!(self.phone == Some(said.pairing), "rule 13 (pairedOnly): a phone that is not paired approved");
        assert!(!self.expired.contains(&id), "rule 9 (nothingLate): signed after its time ran out");
        assert!(said.genuine && said.row == id, "rule 1 (signedAsShown): the phone did not approve this row");
        assert!(self.offered(f.k), "rule 11 (vaultBacked): signed with a key the vault does not offer");
        assert!(self.vault_held.contains(&f.k), "rule 11 (vaultBacked): the caller has no such vault key");
        if how == Approval::PhoneNewWindow {
            let Some(n) = said.choice else { panic!("rule 8 (batchOnceOnly): Once on the phone opened a window") };
            assert!(f.proof.is_some() && is_pinned(f.k, f.h), "rule 4 (windowTrusted): window for an untrusted request");
            assert!(!(self.locked && SETTINGS[f.k].1), "rule 7 (noApprovalLocked): a window the lock setting forbids");
            let until = self.now + secs(TIMES[n]);
            let longest = self.m.windows().iter().filter(|w| key_index(&w.key) == f.k).map(|w| w.until).max();
            assert!(longest.is_some(), "rule 1 (signedAsShown): no window for the time chosen");
            assert!(
                self.m.windows().iter().any(|w| key_index(&w.key) == f.k && w.until == until),
                "rule 3 (windowBounded): not the time chosen on the phone"
            );
            self.held.insert(f.k);
            if self.locked {
                count(&reached.phone_window_locked);
            }
        } else {
            assert!(said.choice.is_none(), "rule 1 (signedAsShown): a time on the phone became Once");
        }
        count(if self.locked { &reached.phone_locked } else { &reached.phone_unlocked });
    }

    /// Checks everything the machine asked for, then its state. `approved`: the key Hello was just passed for, the
    /// rows of that key the user had chosen, and whether for a window.
    fn apply(&mut self, actions: &[Action], approved: Option<(usize, HashSet<RequestId>, bool)>, reached: &Reached) {
        // Rows that this step shows for the first time.
        let mut new_rows = HashSet::new();
        let mut told = vec![];
        for action in actions {
            match action {
                Action::Sign { id, key, data, how, .. } => {
                    let f = self.facts[id].clone();
                    assert!(!self.broken, "signed after time went backwards");
                    assert!(f.login, "rule 5 (loginsOnly): signed something that is not a login");
                    assert!(!self.removed.contains(&f.k), "rule 10 (managedKeys): a removed key signed");
                    assert_eq!((key_index(key), data), (f.k, &f.data), "rule 1 (signedAsShown): not the bytes of this request");
                    assert!(self.answered.insert(*id), "rule 1 (signedAsShown): a request answered twice");
                    let open = self.vault.as_ref().is_some_and(|v| self.now < v.end());
                    assert!(open, "rule 11 (vaultBacked): signed with the vault locked");
                    match how {
                        Approval::PhoneOnce | Approval::PhoneNewWindow => self.check_phone_signature(*id, *how, reached),
                        Approval::Once | Approval::NewWindow => {
                            assert!(!self.locked, "rule 7 (noApprovalLocked): approved while locked");
                            let Some((k, chosen, window)) = &approved else {
                                panic!("rule 1 (signedAsShown): signed without Hello")
                            };
                            if !chosen.contains(id) {
                                // Say which rule it is: chosen in time, or not chosen at all.
                                let late = self.expired.contains(id);
                                assert!(!late, "rule 9 (nothingLate): signed after its time ran out");
                                panic!("rule 1 (signedAsShown): signed what the user did not choose");
                            }
                            assert_eq!(f.k, *k, "rule 1 (signedAsShown): signed with a key Hello was not passed for");
                            assert!(
                                *how == Approval::Once || (*window && chosen.len() == 1),
                                "rule 8 (batchOnceOnly): a window nobody chose"
                            );
                            if *how == Approval::NewWindow {
                                assert!(
                                    is_pinned(f.k, f.h) && f.proof.is_some(),
                                    "rule 4 (windowTrusted): window for an untrusted request"
                                );
                                self.held.insert(f.k);
                                count(&reached.new_window);
                            } else {
                                count(&reached.once);
                            }
                        }
                        Approval::Window => {
                            let Some((s, ..)) = f.proof else { panic!("rule 4 (windowTrusted): window used without a proof") };
                            assert!(is_pinned(f.k, f.h), "rule 4 (windowTrusted): window used for an unpinned server");
                            self.counted(*id, s);
                            assert!(!self.expired.contains(id), "rule 9 (nothingLate): signed after its time ran out");
                            assert!(
                                self.live(s, f.k, f.h.unwrap()),
                                "rule 2 (windowBacked): no window of the user's covers this"
                            );
                            count(&reached.window);
                            if !self.grants.iter().any(|g| (g.s, g.k, Some(g.h)) == (s, f.k, f.h)) {
                                count(&reached.shared_window);
                            }
                            if self.locked {
                                count(&reached.window_locked);
                            }
                        }
                    }
                }
                Action::Refuse(id) => {
                    assert!(self.answered.insert(*id), "rule 1 (signedAsShown): a request answered twice");
                }
                Action::ShowRow(p) | Action::AskPhone(p) => {
                    let on_phone = matches!(action, Action::AskPhone(_));
                    assert!(on_phone || !self.locked, "rule 7 (noApprovalLocked): row added while locked");
                    let f = self.facts[&p.id].clone();
                    assert!(f.login, "rule 5 (loginsOnly): row for something that is not a login");
                    let server = f.h.map(host_id);
                    assert_eq!(
                        (key_index(&p.key), &p.server),
                        (f.k, &server),
                        "rule 1 (signedAsShown): row shows another request"
                    );
                    assert_eq!(p.pinned, is_pinned(f.k, f.h), "rule 4 (windowTrusted): row is wrong about the server");
                    let session = p.session.as_ref().map(|(s, _)| session_index(*s));
                    if let Some(s) = session {
                        self.counted(p.id, s);
                    }
                    if p.offer_window.is_some() {
                        assert!(p.pinned && session.is_some(), "rule 4 (windowTrusted): window offered for an untrusted request");
                        assert_eq!(p.offer_window, Some(SETTINGS[f.k].0), "model: not the key's own time offered");
                    }
                    if on_phone {
                        assert!(self.phone.is_some(), "rule 13 (pairedOnly): asked a phone that is not paired");
                        let r = self.m.phone_request(p.id).expect("rule 1 (signedAsShown): the phone gets no request");
                        assert_eq!(
                            (r.data, key_index(r.key), r.server, r.nonce, [r.pairing[0]; 16]),
                            (&f.data[..], f.k, server.as_ref(), f.nonce, r.pairing),
                            "rule 1 (signedAsShown): the phone gets another request"
                        );
                        assert_eq!(Some(r.pairing[0]), self.phone, "rule 13 (pairedOnly): a request for another pairing");
                        let session = p.session.as_ref().map(|(s, _)| *s.as_bytes());
                        assert_eq!(r.session, session, "rule 1 (signedAsShown): the phone gets another session");
                    }
                    if self.shown.iter().all(|s| s.id != p.id) {
                        assert!(!self.answered.contains(&p.id), "rule 1 (signedAsShown): a row for an answered request");
                        self.shown.push(Shown { id: p.id, session, at: self.now, pc: false, phone: false });
                        new_rows.insert(p.id);
                    }
                    let shown = self.shown.iter_mut().find(|s| s.id == p.id).unwrap();
                    if new_rows.contains(&p.id) {
                        *if on_phone { &mut shown.phone } else { &mut shown.pc } = true;
                    }
                    if !self.rules_only {
                        assert_eq!(p.until, shown.at + secs(100), "model: the row's time");
                        assert!(if on_phone { p.phone } else { p.pc }, "model: the row says where it is");
                    }
                    let screen = self.screen.entry(p.id).or_default();
                    let side = if on_phone { &mut screen.1 } else { &mut screen.0 };
                    assert!(!*side, "rule 1 (signedAsShown): a row shown twice");
                    *side = true;
                }
                Action::HideRow(id) => self.screen.entry(*id).or_default().0 = false,
                Action::WithdrawRow(id) => self.screen.entry(*id).or_default().1 = false,
                Action::CloseRow(id) => {
                    self.screen.remove(id);
                }
                Action::CancelHello(key) => {
                    let k = key_index(key);
                    let wanted = self.chosen.iter().any(|id| self.facts[id].k == k);
                    if !self.rules_only {
                        assert!(!wanted, "caller: a Hello prompt that is still wanted was called off");
                    }
                    if self.prompt == Some(k) {
                        self.prompt = None;
                        count(&reached.prompt_called_off);
                    }
                }
                Action::AskUnlock => told.push(Told::AskUnlock),
                Action::RefusedLocked(key) => told.push(Told::RefusedLocked(key_index(key))),
                Action::NotInVault(key) => told.push(Told::NotInVault(key_index(key))),
                Action::DropKey(key) => {
                    self.held.remove(&key_index(key));
                }
                Action::WipeVault => self.vault_held.clear(),
                Action::WipeWarm => {}
                Action::WipeKey(key) => {
                    self.vault_held.remove(&key_index(key));
                }
            }
        }
        // A vault being unlocked is checked once the caller has put its keys away.
        if !self.unlocking {
            self.check_state(reached);
        }
        let mut expected = std::mem::take(&mut self.expected);
        expected.sort();
        told.sort();
        if !self.rules_only && !self.broken {
            assert_eq!(told, expected, "caller: what it is told beside the rows");
        }
        if !self.rules_only
            && let Some(k) = self.prompt
        {
            let wanted = self.chosen.iter().any(|id| self.facts[id].k == k);
            assert!(wanted, "caller: a Hello prompt that nothing needs is still out");
        }
        // The caller asks for the key the machine names.
        if self.prompt.is_none() {
            self.prompt = self.m.next_hello().map(key_index);
        }
    }

    /// What must hold after every step.
    fn check_state(&self, reached: &Reached) {
        if self.vault.is_none() {
            assert!(self.m.vault().is_none(), "rule 12 (vaultBounded): the vault is open without the user's touch");
        }
        for w in self.m.windows() {
            let gone = self.removed.contains(&key_index(&w.key));
            assert!(!gone, "rule 10 (managedKeys): a window for a removed key");
        }
        for r in self.m.rows() {
            let gone = self.removed.contains(&key_index(&r.key));
            assert!(!gone, "rule 10 (managedKeys): a row for a removed key");
        }
        for w in self.m.windows() {
            let (s, k) = (session_index(w.session), key_index(&w.key));
            let h = (0..3).find(|&h| host_id(h) == w.host);
            assert!(is_pinned(k, h), "rule 4 (windowTrusted): window for an unpinned server");
            let grant = self.grants.iter().find(|g| (g.s, g.k, Some(g.h)) == (s, k, h));
            let Some(grant) = grant else { panic!("rule 2 (windowBacked): a window the user never opened, or that has ended") };
            assert!(w.until <= grant.at + grant.time, "rule 3 (windowBounded): a window outlasts what the user approved");
            assert!(self.now < w.until, "rule 2 (windowBacked): an expired window is still there");
        }
        for &k in &self.held {
            assert!(
                self.grants.iter().any(|g| g.k == k && self.now < g.at + g.time),
                "rule 2 (windowBacked): a key stays in memory with no window of the user's"
            );
        }
        // Where rows can be answered, as the machine has them and as the caller's screens show them.
        let machine = self.m.rows().map(|r| (r.pc, r.phone));
        let places: Vec<(bool, bool)> = machine.chain(self.screen.values().copied()).collect();
        assert!(places.iter().all(|&(pc, phone)| pc || phone), "rule 14 (rowsVisible): a row waits out of sight");
        if self.locked {
            assert!(places.iter().all(|&(pc, _)| !pc), "rule 7 (noApprovalLocked): row waiting on the PC while locked");
            assert!(self.m.picked().is_empty(), "rule 7 (noApprovalLocked): click pending while locked");
            let kept = self.m.windows().iter().all(|w| !SETTINGS[key_index(&w.key)].1);
            assert!(kept, "rule 7 (noApprovalLocked): a window the lock setting ends is there while locked");
        }
        let on_phone = places.iter().any(|&(_, phone)| phone);
        if self.phone.is_none() {
            assert!(!on_phone, "rule 13 (pairedOnly): a row waits on a phone that is not paired");
        }
        match &self.vault {
            None => {
                assert!(self.m.windows().is_empty(), "rule 12 (vaultBounded): a window while the vault is locked");
                assert!(self.m.picked().is_empty(), "rule 12 (vaultBounded): a click waits while the vault is locked");
                assert!(!on_phone, "rule 12 (vaultBounded): a row on the phone while the vault is locked");
                if !self.shown.is_empty() {
                    count(&reached.waits_for_unlock);
                }
            }
            Some(touch) => {
                if let Some(vault) = self.m.vault() {
                    assert!(vault.until <= touch.end(), "rule 12 (vaultBounded): open longer than picked");
                    for key in &vault.keys {
                        let k = key_index(key);
                        assert!(touch.keys.contains(&k), "rule 10 (managedKeys): the vault offers a changed key");
                    }
                }
            }
        }
        for k in &self.vault_held {
            let kept = self.vault.as_ref().is_some_and(|v| v.keys.contains(k));
            assert!(kept, "rule 12 (vaultBounded): the caller keeps a vault key it was not told to wipe");
        }
        if self.screen.values().any(|&(pc, phone)| pc && phone) {
            count(&reached.both_places);
        }
        if !self.rules_only {
            let wanted: Vec<_> = self.shown.iter().map(|s| (s.id, s.pc, s.phone)).collect();
            let rows: Vec<_> = self.m.rows().map(|r| (r.id, r.pc, r.phone)).collect();
            assert_eq!(rows, wanted, "model: the rows and where they are");
            let screen: HashMap<_, _> = wanted.iter().map(|&(id, pc, phone)| (id, (pc, phone))).collect();
            assert_eq!(self.screen, screen, "caller: what its screens show");
            assert_eq!(self.m.phone(), self.phone.map(paired_phone).as_ref(), "model: the paired phone");
            let vault = self.m.vault().map(|v| (v.until, v.keys.iter().map(key_index).collect::<HashSet<_>>()));
            let mine = self.vault.as_ref().map(|v| (v.end(), v.keys.clone()));
            assert_eq!(vault, mine, "model: the vault");
            assert_eq!(*self.m.picked(), self.chosen.iter().copied().collect(), "model: the rows waiting for Hello");
            assert_eq!(self.m.queued(), self.queue.len(), "model: queue length");
        }
    }
}

/// The sequences are shared out over this many threads, each with its own random seed.
const THREADS: u32 = 4;

fn config() -> Config {
    let env = |name: &str, default: u32| std::env::var(name).ok().and_then(|v| v.parse().ok()).unwrap_or(default);
    Config {
        cases: env("KEYGATE_CASES", 6000).div_ceil(THREADS),
        max_shrink_iters: env("KEYGATE_SHRINK", 4000),
        failure_persistence: None,
        ..Config::default()
    }
}

#[test]
fn the_rules_hold_after_every_step() {
    let reached = Reached::default();
    // Half the threads run without a phone, so that the rules on the PC are tried as often as before there was one.
    // Once one thread has found a failure, the others have nothing to add.
    let failed = AtomicBool::new(false);
    let run = |phone: bool| {
        let result = TestRunner::new(config()).run(&ops(phone), |ops| {
            if failed.load(Ordering::Relaxed) {
                return Ok(());
            }
            let mut c = Checker::new();
            for op in &ops {
                c.step(op, &reached);
            }
            Ok(())
        });
        failed.fetch_or(result.is_err(), Ordering::Relaxed);
        result
    };
    std::thread::scope(|scope| {
        let threads: Vec<_> = (0..THREADS).map(|i| scope.spawn(move || run(i % 2 == 1))).collect();
        for thread in threads {
            if let Err(e) = thread.join().expect("the checker itself failed") {
                panic!("{e}");
            }
        }
    });
    // The model's `neverApproved` and friends: a machine that signed nothing would pass every rule.
    let cases = u64::from(config().cases * THREADS);
    for (name, n) in reached.counts() {
        println!("{name}: {n}");
        // With few sequences the rare ones may be missed.
        assert!(n > 0 || cases < 6000, "the sequences never reach: {name}");
    }
}
