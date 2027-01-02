//! Examples of the behaviour. The rules themselves are checked in `rules.rs`.
mod common;
#[path = "common/world.rs"]
mod world;

use keygate_core::agent::KeyId;
use keygate_core::approval::{self, PhoneApproval, Request};
use keygate_core::machine::*;
use keygate_core::proof::{self, Proof};
use world::*;

struct T {
    m: Machine,
    now: std::time::Duration,
    n: u32,
}

const EVERY_KEY: [usize; 3] = [0, 1, 2];

impl T {
    /// The screen and the vault unlocked, for 20 hours, and no phone.
    fn new() -> T {
        let mut t = T::locked();
        assert_eq!(t.unlock_vault(&EVERY_KEY), []);
        t
    }
    /// As keygate starts: the vault locked.
    fn locked() -> T {
        T { m: Machine::new(policies(), secs(100), false), now: secs(100), n: 0 }
    }
    /// Unlock the vault, or refresh it, with these keys.
    fn unlock_for(&mut self, keys: &[usize], time: VaultTime) -> Vec<Action> {
        self.on(Event::VaultUnlocked { keys: keys.iter().map(|&k| key_id(k)).collect(), time })
    }
    fn unlock_vault(&mut self, keys: &[usize]) -> Vec<Action> {
        self.unlock_for(keys, VaultTime::Hours20)
    }
    fn proof(&mut self) -> Proof {
        self.proof_of(0)
    }
    /// A fresh proof by session `s`.
    fn proof_of(&mut self, s: usize) -> Proof {
        self.n += 1;
        proof::verify(&tag(s, self.n as u8, WALL), WALL).unwrap()
    }
    fn arrive(&mut self, k: usize, proof: Option<Proof>) -> (RequestId, Vec<Action>) {
        self.n += 1;
        self.m.arrive(self.now, WALL, request(k, k, Kind::Login, self.n), proof, nonce(self.n))
    }
    fn on(&mut self, e: Event) -> Vec<Action> {
        self.m.handle(self.now, e)
    }
    /// A request with a fresh proof, put on screen; also on the phone if there is one.
    fn row(&mut self, k: usize) -> RequestId {
        let p = self.proof();
        let (id, a) = self.arrive(k, Some(p));
        assert_eq!(a, []);
        let a = self.on(Event::ServeNext);
        assert!(matches!(a.first(), Some(Action::ShowRow(r)) if r.id == id), "{a:?}");
        id
    }
    fn window(&mut self, k: usize) {
        let id = self.row(k);
        assert_eq!(signed(&self.approve(k, &[id], true)), [(id, Approval::NewWindow)]);
    }
    fn click(&mut self, rows: &[RequestId], window: bool) -> Vec<Action> {
        // The time the row offers; one that offers none is asked for one all the same.
        let offered = self.m.rows().find(|r| rows.contains(&r.id)).and_then(|r| r.offer_window);
        let window = window.then_some(offered.unwrap_or(WindowTime::Hour));
        self.on(Event::Click { rows: rows.to_vec(), window })
    }
    /// A click, then Hello for key `k`.
    fn approve(&mut self, k: usize, rows: &[RequestId], window: bool) -> Vec<Action> {
        assert_eq!(self.click(rows, window), []);
        self.on(Event::HelloPassed(key_id(k)))
    }
    fn deny(&mut self, id: RequestId) -> Vec<Action> {
        self.on(Event::Deny(vec![id]))
    }
    fn on_screen(&self) -> Vec<RequestId> {
        self.m.rows().map(|r| r.id).collect()
    }
}

fn signed(a: &[Action]) -> Vec<(RequestId, Approval)> {
    a.iter()
        .filter_map(|a| match a {
            Action::Sign { id, how, .. } => Some((*id, *how)),
            _ => None,
        })
        .collect()
}

fn set(k: usize, policy: Option<KeyPolicy>) -> Event {
    Event::SetKey { key: key_id(k), policy }
}

#[test]
fn removing_a_key_refuses_its_requests_and_ends_its_windows() {
    let mut t = T::new();
    t.window(0);
    t.window(1);
    let (unknown, _) = t.arrive(0, None);
    t.on(Event::ServeNext);
    let other = t.arrive(2, None).0;
    t.on(Event::ServeNext);
    let (queued, _) = t.arrive(0, None);
    let a = t.on(set(0, None));
    assert_eq!(
        a,
        [&closed(unknown)[..], &[Action::Refuse(queued), Action::WipeKey(key_id(0)), Action::DropKey(key_id(0))]].concat()
    );
    assert_eq!((t.on_screen(), t.m.windows().len()), (vec![other], 1));
    let p = t.proof();
    let (id, a) = t.arrive(0, Some(p));
    assert_eq!(a, [Action::Refuse(id)]);
    // Put back, it starts with nothing open.
    assert_eq!(t.on(set(0, policies().remove(&key_id(0)))), []);
    t.row(0);
}

#[test]
fn a_changed_key_follows_its_new_settings() {
    let mut t = T::new();
    t.window(0);
    let policy = KeyPolicy { pinned: vec![host_id(1)], time: WindowTime::Hours20, end_on_lock: false, shared: false };
    assert_eq!(t.on(set(0, Some(policy))), [Action::DropKey(key_id(0))]);
    t.row(0);
    let row = t.m.rows().next().unwrap();
    assert_eq!((row.pinned, row.offer_window), (false, None));
}

#[test]
fn keys_are_not_managed_while_locked_or_during_an_approval() {
    let mut t = T::locked();
    assert!(!t.m.can_manage() && t.m.can_unlock());
    assert_eq!(t.on(set(1, None)), []);
    t.unlock_vault(&EVERY_KEY);
    t.row(1);

    let mut t = T::new();
    let id = t.row(1);
    t.click(&[id], false);
    assert!(!t.m.can_manage() && !t.m.can_unlock());
    assert_eq!(t.on(set(1, None)), []);
    assert_eq!(signed(&t.on(Event::HelloPassed(key_id(1)))), [(id, Approval::Once)]);
    t.on(Event::Lock);
    assert!(!t.m.can_manage());
    t.on(set(1, None));
    t.on(Event::Unlock);
    assert!(t.m.can_manage());
    t.row(1);
}

fn closed(id: RequestId) -> [Action; 2] {
    [Action::Refuse(id), Action::CloseRow(id)]
}

#[test]
fn a_row_then_once() {
    let mut t = T::new();
    let id = t.row(0);
    let r = t.m.rows().next().unwrap().clone();
    assert_eq!((r.pinned, r.offer_window, r.session.unwrap().1), (true, Some(WindowTime::Hour), "session 0".into()));
    assert_eq!(r.until, secs(200));
    let a = t.approve(0, &[id], false);
    assert_eq!(signed(&a), [(id, Approval::Once)]);
    assert!(a.contains(&Action::CloseRow(id)));
    assert_eq!(t.approve(0, &[id], false), []);
}

#[test]
fn nothing_is_signed_before_hello_or_for_another_key() {
    let mut t = T::new();
    let id = t.row(0);
    assert_eq!(t.on(Event::HelloPassed(key_id(0))), [], "Hello without a click");
    assert_eq!(t.click(&[id], false), []);
    assert_eq!(t.m.next_hello(), Some(&key_id(0)));
    assert_eq!(t.on(Event::HelloPassed(key_id(1))), []);
    assert_eq!(t.on_screen(), [id]);
}

#[test]
fn ticked_rows_are_signed_once_with_one_touch_per_key() {
    let mut t = T::new();
    let (a, b, c, unticked) = (t.row(0), t.row(1), t.row(0), t.row(0));
    assert_eq!(t.on_screen(), [a, b, c, unticked], "in order of arrival");
    assert_eq!(t.click(&[c, a, b], false), []);
    let late = t.row(0);
    assert_eq!(t.m.next_hello(), Some(&key_id(0)));
    assert_eq!(signed(&t.on(Event::HelloPassed(key_id(0)))), [(a, Approval::Once), (c, Approval::Once)]);
    assert_eq!(t.m.next_hello(), Some(&key_id(1)));
    assert_eq!(signed(&t.on(Event::HelloPassed(key_id(1)))), [(b, Approval::Once)]);
    assert_eq!(t.m.next_hello(), None);
    assert_eq!(t.on_screen(), [unticked, late]);
    assert!(t.m.windows().is_empty());
}

#[test]
fn hello_cancelled_refuses_that_key_and_ends_the_click() {
    let mut t = T::new();
    let (a, b, c) = (t.row(0), t.row(1), t.row(1));
    t.click(&[a, b, c], false);
    assert_eq!(t.on(Event::HelloFailed(key_id(0))), [&closed(a)[..], &[Action::CancelHello(key_id(1))]].concat());
    assert_eq!((t.on_screen(), t.m.next_hello()), (vec![b, c], None));
    assert_eq!(t.on(Event::HelloPassed(key_id(1))), []);
    assert_eq!(t.on(Event::HelloFailed(key_id(1))), []);
    // The rest can be chosen again.
    assert_eq!(signed(&t.approve(1, &[b], false)), [(b, Approval::Once)]);
}

#[test]
fn a_second_click_waits_for_the_first() {
    let mut t = T::new();
    let (a, b) = (t.row(0), t.row(0));
    t.click(&[a], false);
    t.click(&[b], true);
    t.click(&[a, b], false);
    assert_eq!(signed(&t.on(Event::HelloPassed(key_id(0)))), [(a, Approval::Once)]);
    assert_eq!(t.on_screen(), [b]);
}

#[test]
fn a_row_denied_or_gone_during_hello_is_not_signed() {
    let mut t = T::new();
    let (a, b, c) = (t.row(0), t.row(0), t.row(0));
    t.click(&[a, b, c], false);
    assert_eq!(t.deny(a), closed(a));
    assert_eq!(t.on(Event::Cancel(b)), closed(b));
    assert_eq!(signed(&t.on(Event::HelloPassed(key_id(0)))), [(c, Approval::Once)]);
}

#[test]
fn a_window_is_for_one_row_and_lets_the_same_through() {
    let mut t = T::new();
    let (a, same, other) = (t.row(0), t.row(0), t.row(1));
    let (unknown, _) = t.arrive(0, None);
    t.on(Event::ServeNext);
    assert_eq!(t.click(&[a, same], true), []);
    assert_eq!(t.m.next_hello(), None, "a window for several rows");
    assert_eq!(signed(&t.approve(0, &[a], true)), [(a, Approval::NewWindow)]);
    let served = t.on(Event::ServeNext);
    assert_eq!(signed(&served), [(same, Approval::Window)]);
    assert!(served.contains(&Action::CloseRow(same)));
    assert_eq!(t.on(Event::ServeNext), []);
    assert_eq!(t.on_screen(), [other, unknown]);
}

#[test]
fn a_shared_keys_window_covers_every_session_with_a_proof_and_another_only_its_own() {
    for k in [0, 1] {
        let shared = SHARED[k];
        let mut t = T::new();
        t.window(k);
        let p = t.proof_of(1);
        let (other, _) = t.arrive(k, Some(p));
        let by_window = signed(&t.on(Event::ServeNext)) == [(other, Approval::Window)];
        assert_eq!(by_window, shared, "key {k}: another session's request");
        let (unknown, _) = t.arrive(k, None);
        assert_eq!(signed(&t.on(Event::ServeNext)), [], "key {k}: a request without a proof");
        assert!(t.on_screen().contains(&unknown));
    }
}

#[test]
fn deny_all() {
    let mut t = T::new();
    let (a, b, c) = (t.row(0), t.row(1), t.row(0));
    t.click(&[a, b], false);
    let mut unwanted = [key_id(0), key_id(1)];
    unwanted.sort();
    let wanted = [&[closed(a), closed(b), closed(c)].concat()[..], &unwanted.map(Action::CancelHello)].concat();
    assert_eq!(t.on(Event::Deny(vec![b, a, c, a])), wanted);
    assert_eq!(t.m.next_hello(), None);
}

#[test]
fn window_signs_without_a_prompt_until_its_limit() {
    for (k, limit) in [(0, 3600), (1, 72_000)] {
        let mut t = T::new();
        t.window(k);
        t.now += secs(limit - 1);
        let p = t.proof();
        let (id, _) = t.arrive(k, Some(p));
        assert_eq!(signed(&t.on(Event::ServeNext)), [(id, Approval::Window)]);
        assert_eq!(t.m.next_deadline(), Some(secs(100 + limit)));
        t.now += secs(1);
        let wipe = (limit == 72_000).then_some(Action::WipeVault);
        assert_eq!(t.on(Event::Tick), wipe.into_iter().chain([Action::DropKey(key_id(k))]).collect::<Vec<_>>());
        assert!(t.m.windows().is_empty());
    }
}

#[test]
fn a_window_lasts_as_long_as_was_picked_whatever_the_key_offers() {
    for (k, time) in [(0, WindowTime::Hours20), (1, WindowTime::Minutes15), (1, WindowTime::Hours4), (2, WindowTime::Hours8)] {
        let mut t = T::new();
        let id = t.row(k);
        t.on(Event::Click { rows: vec![id], window: Some(time) });
        t.on(Event::HelloPassed(key_id(k)));
        assert_eq!(t.m.windows()[0].until, t.now + time.duration());
        // The next row offers the key's own time again.
        let other = t.arrive(k, None).0;
        t.on(Event::ServeNext);
        assert!(t.on_screen().contains(&other));
        t.on(Event::EndAll);
        t.row(k);
        assert_eq!(t.m.rows().last().unwrap().offer_window, Some(SETTINGS[k].0));
    }
    let minutes = WindowTime::ALL.map(|t| t.duration().as_secs() / 60);
    assert_eq!(minutes, [15, 60, 240, 480, 1200]);
}

#[test]
fn each_row_times_out_100_seconds_after_it_appeared() {
    let mut t = T::new();
    let first = t.row(0);
    t.now += secs(40);
    let second = t.row(0);
    assert_eq!(t.m.next_deadline(), Some(secs(200)));
    t.click(&[first, second], false);
    t.now = secs(200) - std::time::Duration::from_millis(1);
    assert_eq!(t.on(Event::Tick), []);
    t.now = secs(200);
    let a = t.on(Event::HelloPassed(key_id(0)));
    assert_eq!(a[..2], closed(first));
    assert_eq!(signed(&a), [(second, Approval::Once)]);
}

#[test]
fn rows_that_are_not_there_are_ignored() {
    let mut t = T::new();
    let first = t.row(0);
    let p = t.proof();
    let (waiting, _) = t.arrive(1, Some(p));
    assert_eq!(t.approve(1, &[waiting], false), []);
    assert_eq!(t.deny(waiting), []);
    assert_eq!(t.deny(first), closed(first));
    t.on(Event::ServeNext);
    assert_eq!(t.approve(0, &[first], false), []);
    assert_eq!(t.deny(first), []);
    assert_eq!(signed(&t.approve(1, &[first, waiting], false)), [(waiting, Approval::Once)]);
}

#[test]
fn no_window_without_proof() {
    let mut t = T::new();
    let (id, _) = t.arrive(0, None);
    t.on(Event::ServeNext);
    assert_eq!(t.m.rows().next().unwrap().offer_window, None);
    assert_eq!(t.approve(0, &[id], true), []);
    assert_eq!(signed(&t.approve(0, &[id], false)), [(id, Approval::Once)]);
}

#[test]
fn lock_refuses_every_row_and_ends_windows_only_where_set() {
    let mut t = T::new();
    t.window(0);
    t.window(2);
    let (id, id2) = (t.row(1), t.row(1));
    t.click(&[id, id2], false);
    let a = t.on(Event::Lock);
    let wanted = [&closed(id)[..], &closed(id2), &[Action::CancelHello(key_id(1)), Action::DropKey(key_id(2))]].concat();
    assert_eq!(a, wanted);
    assert_eq!(t.m.next_hello(), None);
    assert_eq!(t.on(Event::HelloPassed(key_id(1))), []);
    let p = t.proof();
    let (covered, _) = t.arrive(0, Some(p));
    assert_eq!(signed(&t.on(Event::ServeNext)), [(covered, Approval::Window)]);
    let p = t.proof();
    let (other, _) = t.arrive(1, Some(p));
    assert_eq!(t.on(Event::ServeNext), [Action::Refuse(other)]);
    t.on(Event::Unlock);
    t.row(1);
}

#[test]
fn end_all() {
    let mut t = T::new();
    t.window(0);
    t.window(1);
    let a = t.on(Event::EndAll);
    assert_eq!(a.len(), 2);
    assert!(a.iter().all(|a| matches!(a, Action::DropKey(_))) && t.m.windows().is_empty());
}

#[test]
fn a_proof_counts_once_even_if_the_wall_clock_is_set_back() {
    let mut t = T::new();
    let p = t.proof();
    let show = |t: &mut T, p: Proof, wall: u64| {
        let (id, _) = t.m.arrive(t.now, wall, request(0, 0, Kind::Login, 1), Some(p), nonce(1));
        t.on(Event::ServeNext);
        let session = t.m.rows().next().unwrap().session.clone();
        t.deny(id);
        session.is_some()
    };
    assert!(show(&mut t, p.clone(), WALL));
    assert!(!show(&mut t, p.clone(), WALL));
    // much later the machine forgets it
    let later = t.proof();
    assert!(!show(&mut t, later, WALL + 1000), "expired on arrival");
    assert!(!show(&mut t, p, WALL), "clock set back");
}

#[test]
fn rows_queue_and_proof_store_are_bounded() {
    let mut t = T::new();
    let shown: Vec<_> = (0..MAX_ROWS).map(|_| t.row(1)).collect();
    let (id, _) = t.arrive(1, None);
    assert_eq!(t.on(Event::ServeNext), [Action::Refuse(id)]);
    // A request that needs no row is still served.
    t.approve(1, &shown[..1], true);
    while !t.on(Event::ServeNext).is_empty() {}
    assert!(t.on_screen().is_empty());

    let mut t = T::new();
    for _ in 0..MAX_QUEUE {
        assert_eq!(t.arrive(0, None).1, []);
    }
    let (id, a) = t.arrive(0, None);
    assert_eq!(a, [Action::Refuse(id)]);
    assert_eq!(t.m.queued(), MAX_QUEUE);

    let mut t = T::new();
    let mut sessions = vec![];
    for i in 0..=MAX_USED_PROOFS {
        let mut nonce = [0; 16];
        nonce[..8].copy_from_slice(&(i as u64).to_be_bytes());
        let sk = p384::ecdsa::SigningKey::from_slice(&[1u8; 48]).unwrap();
        let p = proof::verify(&proof::encode(&sk, "", nonce, WALL).unwrap(), WALL).unwrap();
        let (id, _) = t.m.arrive(t.now, WALL, request(0, 0, Kind::Login, 1), Some(p), world::nonce(i as u32));
        t.on(Event::ServeNext);
        sessions.push(t.m.rows().next().unwrap().session.is_some());
        t.deny(id);
    }
    assert_eq!(sessions.pop(), Some(false), "a full store gives no session");
    assert!(sessions.iter().all(|&s| s));
}

#[test]
fn unknown_keys_and_non_logins_are_refused() {
    let mut t = T::new();
    for (i, kind) in [Kind::NotLogin, Kind::Forwarded, Kind::OtherSessionId].into_iter().enumerate() {
        let (id, a) = t.m.arrive(t.now, WALL, request(0, 0, kind, i as u32), None, nonce(i as u32));
        assert_eq!(a, [Action::Refuse(id)], "{kind:?}");
    }
    let mut m = Machine::new(Default::default(), secs(0), false);
    let (id, a) = m.arrive(secs(0), WALL, request(0, 0, Kind::Login, 1), None, nonce(1));
    assert_eq!(a, [Action::Refuse(id)]);
    assert_eq!(KeyId::new(vec![1]).blob(), [1]);
}

#[test]
fn time_going_backwards_stops_everything() {
    let mut t = T::new();
    t.window(0);
    let id = t.row(1);
    t.click(&[id], false);
    let (queued, _) = t.arrive(1, None);
    t.now -= secs(1);
    let a = t.on(Event::HelloPassed(key_id(1)));
    let refused = [Action::WipeVault, Action::Refuse(id), Action::CloseRow(id), Action::Refuse(queued)];
    assert_eq!(a, [&refused[..], &[Action::DropKey(key_id(0))]].concat());
    assert!(t.m.failed() && t.m.windows().is_empty());
    assert!(!t.m.can_unlock(), "no Hello prompt for an unlock that would not count");
    t.now += secs(10);
    let p = t.proof();
    let (id, a) = t.arrive(0, Some(p));
    assert_eq!(a, [Action::Refuse(id)]);
    assert_eq!(t.on(Event::ServeNext), []);
}

#[test]
fn a_disconnected_client_loses_its_row_or_its_place() {
    let mut t = T::new();
    let shown = t.row(0);
    let (waiting, _) = t.arrive(0, None);
    let (next, _) = t.arrive(1, None);
    assert_eq!(t.on(Event::Cancel(waiting)), [Action::Refuse(waiting)]);
    assert_eq!(t.on_screen(), [shown]);
    assert_eq!(t.on(Event::Cancel(shown)), closed(shown));
    assert_eq!(t.on(Event::Cancel(shown)), []);
    assert_eq!(t.approve(0, &[shown], false), []);
    assert!(matches!(&t.on(Event::ServeNext)[..], [Action::ShowRow(r)] if r.id == next));
}

// The vault.

#[test]
fn a_click_on_a_locked_vault_does_nothing_and_unlocking_approves_nothing() {
    let mut t = T::locked();
    let id = t.row(0);
    assert_eq!(t.approve(0, &[id], false), []);
    assert_eq!((t.m.next_hello(), t.on_screen()), (None, vec![id]));
    assert_eq!(t.unlock_vault(&EVERY_KEY), []);
    assert_eq!((t.m.next_hello(), t.on_screen()), (None, vec![id]));
    assert_eq!(t.on(Event::ServeNext), []);
    assert_eq!(signed(&t.approve(0, &[id], false)), [(id, Approval::Once)]);
}

#[test]
fn a_row_waits_for_the_unlock_within_its_100_seconds() {
    let mut t = T::locked();
    let id = t.row(0);
    assert_eq!(t.m.next_deadline(), Some(secs(200)));
    t.now = secs(160);
    t.unlock_vault(&EVERY_KEY);
    assert_eq!(t.m.rows().next().unwrap().until, secs(200), "the unlock gives no more time");
    t.click(&[id], false);
    t.now = secs(200);
    assert_eq!(t.on(Event::HelloPassed(key_id(0))), closed(id));
}

#[test]
fn the_vault_takes_the_picked_time_and_only_these() {
    let hours = VaultTime::ALL.map(VaultTime::hours);
    assert_eq!(hours, [1, 4, 8, 20]);
    for time in VaultTime::ALL {
        let mut t = T::locked();
        let mut keys = std::collections::BTreeSet::from([key_id(0), KeyId::new(vec![1])]);
        assert_eq!(t.on(Event::VaultUnlocked { keys: keys.clone(), time }), []);
        keys.remove(&KeyId::new(vec![1]));
        let until = secs(100) + time.duration();
        assert_eq!(t.m.vault(), Some(&Vault { until, keys }), "known keys only");
        assert_eq!(t.m.next_deadline(), Some(until));
        // Using it does not extend it.
        t.now = until - secs(1);
        let id = t.row(0);
        assert_eq!(signed(&t.approve(0, &[id], false)), [(id, Approval::Once)]);
        assert_eq!(t.m.next_deadline(), Some(until));
        t.now = until;
        assert_eq!(t.on(Event::Tick), [Action::WipeVault]);
        assert_eq!(t.m.vault(), None);
    }
}

#[test]
fn refresh_starts_the_time_anew_and_keeps_the_windows() {
    let mut t = T::locked();
    t.unlock_for(&EVERY_KEY, VaultTime::Hour);
    let id = t.row(1);
    t.on(Event::Click { rows: vec![id], window: Some(WindowTime::Hours4) });
    t.on(Event::HelloPassed(key_id(1)));
    t.now += secs(1800);
    assert_eq!(t.unlock_for(&EVERY_KEY, VaultTime::Hours8), []);
    assert_eq!(t.m.vault().unwrap().until, t.now + secs(8 * 3600));
    assert_eq!(t.m.windows()[0].until, secs(100 + 4 * 3600), "the window keeps its own time");
    // A shorter time is also from now.
    t.unlock_for(&EVERY_KEY, VaultTime::Hour);
    assert_eq!(t.m.vault().unwrap().until, t.now + secs(3600));
    // The vault's end takes the window, which had hours left.
    t.now += secs(3600);
    assert_eq!(t.on(Event::Tick), [Action::WipeVault, Action::DropKey(key_id(1))]);
    assert_eq!(t.m.windows(), []);
}

#[test]
fn the_vaults_end_takes_the_click_back_and_keeps_the_rows() {
    for lock_now in [true, false] {
        let mut t = T::locked();
        t.unlock_for(&EVERY_KEY, VaultTime::Hour);
        t.window(0);
        t.now += secs(3550);
        let (a, b) = (t.row(1), t.row(2));
        t.click(&[a, b], false);
        let actions = if lock_now {
            t.on(Event::LockVault)
        } else {
            t.now += secs(50);
            t.on(Event::HelloPassed(key_id(1)))
        };
        // The Hello prompt that the caller has out is not to be called unwanted when it is the one that answered.
        let prompts: &[usize] = if lock_now { &[1, 2] } else { &[2] };
        let mut cancel: Vec<_> = prompts.iter().map(|&k| key_id(k)).collect();
        cancel.sort();
        let mut wanted = vec![Action::WipeVault];
        wanted.extend(cancel.into_iter().map(Action::CancelHello));
        wanted.push(Action::DropKey(key_id(0)));
        assert_eq!(actions, wanted);
        assert_eq!((t.on_screen(), t.m.next_hello(), t.m.vault()), (vec![a, b], None, None));
        assert_eq!(t.on(Event::LockVault), [], "already locked");
        t.unlock_vault(&EVERY_KEY);
        assert_eq!(signed(&t.approve(1, &[a], false)), [(a, Approval::Once)]);
    }
}

#[test]
fn nothing_is_unlocked_during_a_click_or_with_the_screen_locked() {
    let mut t = T::new();
    let before = t.m.vault().cloned();
    let id = t.row(0);
    t.click(&[id], false);
    t.now += secs(1);
    t.unlock_vault(&EVERY_KEY);
    assert_eq!(t.m.vault().cloned(), before);
    t.on(Event::Lock);
    t.unlock_vault(&EVERY_KEY);
    assert_eq!(t.m.vault().cloned(), before, "the screen locking keeps the vault, and it is not refreshed there");
    let mut t = T::locked();
    t.on(Event::Lock);
    t.unlock_vault(&EVERY_KEY);
    assert_eq!(t.m.vault(), None);
}

#[test]
fn a_locked_vault_and_a_locked_screen_refuse_at_once() {
    // Without a phone there is nobody to tell.
    let mut t = T::locked();
    let id = t.row(0);
    t.on(Event::Lock);
    assert_eq!(t.on_screen(), []);
    let other = t.arrive(0, None).0;
    assert_eq!(t.on(Event::ServeNext), [Action::Refuse(other)]);
    assert_eq!(t.on(Event::Cancel(id)), []);

    let mut t = T::locked();
    t.m = Machine::new(policies(), t.now, false).paired(phone(1));
    let p = t.proof();
    let (id, _) = t.arrive(0, Some(p));
    let a = t.on(Event::ServeNext);
    assert!(matches!(&a[..], [Action::ShowRow(r), Action::AskUnlock] if r.id == id && !r.phone), "{a:?}");
    assert_eq!(t.on(Event::Lock), [&[Action::RefusedLocked(key_id(0))][..], &closed(id)].concat());
    let (id, _) = t.arrive(1, None);
    assert_eq!(t.on(Event::ServeNext), [Action::RefusedLocked(key_id(1)), Action::Refuse(id)]);
}

#[test]
fn managing_while_the_screen_is_locked_or_the_vault_is_locked_does_nothing() {
    let mut t = T::new();
    t.on(Event::LockVault);
    assert!(!t.m.can_manage());
    assert_eq!(t.on(set(0, None)), []);
    t.row(0);
}

// The phone.

impl T {
    /// Test phone 1 paired, the screen unlocked and the vault unlocked with every key.
    fn with_phone() -> T {
        let mut t = T::locked();
        t.m = Machine::new(policies(), t.now, false).paired(phone(1));
        t.unlock_vault(&EVERY_KEY);
        t
    }
    /// A request with a fresh proof, put on the phone, and on the PC if the screen is unlocked.
    fn ask(&mut self, k: usize) -> RequestId {
        let p = self.proof();
        let (id, a) = self.arrive(k, Some(p));
        assert_eq!(a, []);
        let a = self.on(Event::ServeNext);
        assert!(matches!(a.last(), Some(Action::AskPhone(r)) if r.id == id && r.phone), "{a:?}");
        id
    }
    fn places(&self) -> Vec<(RequestId, bool, bool)> {
        self.m.rows().map(|r| (r.id, r.pc, r.phone)).collect()
    }
}

/// Paired, the vault unlocked with every key, and the screen locked.
fn away() -> T {
    let mut t = T::with_phone();
    t.on(Event::Lock);
    t
}

fn shown(id: RequestId, a: &Action) -> bool {
    matches!(a, Action::ShowRow(r) if r.id == id && r.pc)
}

#[test]
fn a_request_is_on_the_pc_and_the_phone_and_on_the_phone_only_while_the_screen_is_locked() {
    let mut t = T::with_phone();
    let p = t.proof();
    let (both, _) = t.arrive(0, Some(p));
    let a = t.on(Event::ServeNext);
    assert!(matches!(&a[..], [Action::ShowRow(r), Action::AskPhone(q)] if r == q && r.id == both && r.pc && r.phone));
    assert_eq!(t.on(Event::Lock), [Action::HideRow(both)]);
    assert_eq!(t.places(), [(both, false, true)]);
    let p = t.proof();
    let (locked, _) = t.arrive(1, Some(p));
    let a = t.on(Event::ServeNext);
    assert!(matches!(&a[..], [Action::AskPhone(r)] if r.id == locked && !r.pc), "{a:?}");
    // Unlocking the screen puts them on the PC as well, for the time they have left.
    t.now += secs(40);
    let a = t.on(Event::Unlock);
    assert!(a.len() == 2 && shown(both, &a[0]) && shown(locked, &a[1]), "{a:?}");
    assert_eq!(t.places(), [(both, true, true), (locked, true, true)]);
    assert_eq!(t.m.next_deadline(), Some(secs(200)));
    assert_eq!(t.on(Event::Unlock), [], "no lock before it");
}

#[test]
fn unlocking_the_vault_puts_waiting_rows_on_the_phone() {
    let mut t = T::with_phone();
    let a = t.on(Event::LockVault);
    assert_eq!(a, [Action::WipeVault]);
    let p = t.proof();
    let (id, _) = t.arrive(0, Some(p));
    let a = t.on(Event::ServeNext);
    assert!(matches!(&a[..], [Action::ShowRow(r), Action::AskUnlock] if r.id == id), "{a:?}");
    assert!(t.m.phone_request(id).is_none());
    let (other, _) = t.arrive(1, None);
    t.on(Event::ServeNext);
    let a = t.unlock_vault(&[0]);
    assert!(matches!(&a[..], [Action::AskPhone(r)] if r.id == id && r.pc), "{a:?}");
    assert_eq!(t.places(), [(id, true, true), (other, true, false)], "not a key that the vault lacks");
    assert_eq!(signed(&t.phone_says(id, None)), [(id, Approval::PhoneOnce)]);
}

#[test]
fn the_vaults_end_takes_rows_off_the_phone_and_refuses_those_only_there() {
    let mut t = T::with_phone();
    let id = t.ask(0);
    assert_eq!(t.on(Event::LockVault), [Action::WipeVault, Action::WithdrawRow(id), Action::AskUnlock]);
    assert_eq!(t.places(), [(id, true, false)]);

    let mut t = away();
    let id = t.ask(0);
    let wanted = [&[Action::WipeVault, Action::RefusedLocked(key_id(0))][..], &closed(id)].concat();
    assert_eq!(t.on(Event::LockVault), wanted);
    assert_eq!(t.places(), []);
}

#[test]
fn a_key_the_vault_does_not_offer_waits_on_the_pc_only() {
    let mut t = T::with_phone();
    let (gone, kept) = (t.ask(0), t.ask(1));
    assert_eq!(t.unlock_vault(&[1]), [Action::WithdrawRow(gone)]);
    assert_eq!(t.places(), [(gone, true, false), (kept, true, true)]);
    let p = t.proof();
    let (id, _) = t.arrive(0, Some(p));
    assert!(matches!(&t.on(Event::ServeNext)[..], [Action::ShowRow(r)] if r.id == id && !r.phone));
    // With the screen locked it is nowhere, and the phone says which key.
    let a = t.on(Event::Lock);
    assert_eq!(a, [&closed(gone)[..], &closed(id), &[Action::HideRow(kept)]].concat());
    let p = t.proof();
    let (id, _) = t.arrive(0, Some(p));
    assert_eq!(t.on(Event::ServeNext), [Action::NotInVault(key_id(0)), Action::Refuse(id)]);
}

#[test]
fn a_phone_approval_takes_its_row_out_of_the_click() {
    let mut t = T::with_phone();
    let (a, b, c) = (t.ask(0), t.ask(0), t.ask(1));
    t.click(&[a, b, c], false);
    // The key still has a row to sign, so the prompt stays.
    assert_eq!(signed(&t.phone_says(a, None)), [(a, Approval::PhoneOnce)]);
    assert!(t.m.needs_hello(&key_id(0)));
    let actions = t.phone_says(b, None);
    assert_eq!(signed(&actions), [(b, Approval::PhoneOnce)]);
    assert!(actions.contains(&Action::CancelHello(key_id(0))), "{actions:?}");
    assert_eq!(t.on(Event::HelloPassed(key_id(0))), []);
    assert_eq!(signed(&t.on(Event::HelloPassed(key_id(1)))), [(c, Approval::Once)]);
}

#[test]
fn a_denial_from_either_side_takes_the_row_and_its_prompt() {
    let mut t = T::with_phone();
    let id = t.ask(0);
    t.click(&[id], false);
    assert_eq!(t.deny(id), [&closed(id)[..], &[Action::CancelHello(key_id(0))]].concat());
    assert_eq!(t.places(), []);
}

#[test]
fn without_a_phone_there_is_a_vault_and_nothing_on_a_phone() {
    let mut t = T::new();
    let id = t.row(0);
    assert!(t.m.vault().is_some() && t.m.phone_request(id).is_none());
    assert_eq!(t.on(Event::Lock), closed(id));
}

#[test]
fn only_one_phone_is_paired_and_only_when_managing_is_allowed() {
    let mut t = T::locked();
    t.on(Event::Pair(phone(1)));
    assert_eq!(t.m.phone(), None, "the vault is locked");
    t.unlock_vault(&EVERY_KEY);
    let id = t.row(0);
    t.click(&[id], false);
    t.on(Event::Pair(phone(1)));
    assert_eq!(t.m.phone(), None);
    t.on(Event::HelloPassed(key_id(0)));
    t.on(Event::Lock);
    t.on(Event::Pair(phone(1)));
    assert_eq!(t.m.phone(), None);
    t.on(Event::Unlock);
    t.on(Event::Pair(phone(1)));
    t.on(Event::Pair(phone(2)));
    assert_eq!(t.m.phone(), Some(&phone(1)));
}

#[test]
fn removing_the_phone_takes_its_rows_and_every_window_and_leaves_the_vault() {
    let mut t = T::with_phone();
    t.window(0);
    let id = t.ask(1);
    t.on(Event::Lock);
    assert_eq!(t.on(Event::Unpair), [], "not with the screen locked");
    t.on(Event::Unlock);
    let vault = t.m.vault().cloned();
    assert_eq!(t.on(Event::Unpair), [Action::WithdrawRow(id), Action::DropKey(key_id(0))]);
    assert_eq!((t.m.phone(), t.m.vault().cloned(), t.places()), (None, vault, vec![(id, true, false)]));

    // Also on a locked vault, which stays locked.
    let mut t = T::with_phone();
    t.on(Event::LockVault);
    assert!(t.m.can_unlock());
    assert_eq!(t.on(Event::Unpair), []);
    assert_eq!((t.m.phone(), t.m.vault()), (None, None));
}

#[test]
fn editing_a_key_keeps_it_in_the_vault_and_removing_wipes_it() {
    let mut t = T::with_phone();
    let id = t.ask(0);
    let a = t.on(set(0, policies().remove(&key_id(0))));
    assert_eq!(a, closed(id));
    assert!(t.m.vault().unwrap().keys.contains(&key_id(0)));
    let p = t.proof();
    let (id, _) = t.arrive(0, Some(p));
    assert!(
        matches!(&t.on(Event::ServeNext)[..], [Action::ShowRow(r), Action::AskPhone(r2)] if r.id == id && r.phone && r2.id == id)
    );
    assert_eq!(t.on(set(0, None)), [&closed(id)[..], &[Action::WipeKey(key_id(0))]].concat());
    assert!(!t.m.vault().unwrap().keys.contains(&key_id(0)));
}

#[test]
fn a_clock_going_backwards_closes_the_vault() {
    let mut t = away();
    let id = t.ask(0);
    t.now -= secs(1);
    assert_eq!(t.on(Event::Tick), [&[Action::WipeVault][..], &closed(id)].concat());
    assert_eq!(t.m.vault(), None);
    assert_eq!(t.unlock_vault(&[0]), []);
    assert_eq!(t.m.vault(), None);
}

impl T {
    /// What phone 1 signs for this row.
    fn sign_on_phone(&self, id: RequestId, choice: Option<WindowTime>) -> PhoneApproval {
        let request = self.m.phone_request(id).expect("no such row on the phone");
        approval::verify(&phone(1).key, &request, choice, &phone_signs(1, &request, choice)).unwrap()
    }
    fn send(&mut self, row: RequestId, approval: &PhoneApproval) -> Vec<Action> {
        self.on(Event::PhoneApproval { row, approval: approval.clone() })
    }
    fn phone_says(&mut self, id: RequestId, choice: Option<WindowTime>) -> Vec<Action> {
        let approval = self.sign_on_phone(id, choice);
        self.send(id, &approval)
    }
}

#[test]
fn the_phone_approves_one_row_once() {
    let mut t = away();
    let (a, b) = (t.ask(0), t.ask(0));
    let row = t.m.rows().next().unwrap().clone();
    let request = t.m.phone_request(a).unwrap();
    assert_eq!((request.pairing, request.key, request.server), ([1; 16], &row.key, row.server.as_ref()));
    assert_eq!(request.session, Some(session_id(0)));
    let approval = t.sign_on_phone(a, None);
    let actions = t.send(a, &approval);
    assert_eq!(signed(&actions), [(a, Approval::PhoneOnce)]);
    assert!(actions.contains(&Action::CloseRow(a)));
    assert!(t.m.windows().is_empty());
    assert_eq!(t.send(a, &approval), [], "replayed");
    assert_eq!(t.send(b, &approval), [], "for another row");
    assert_eq!(t.on_screen(), [b]);
}

#[test]
fn each_request_has_its_own_nonce() {
    let mut t = away();
    let (a, b) = (t.ask(0), t.ask(0));
    let nonces = [a, b].map(|id| t.m.phone_request(id).unwrap().nonce);
    assert_ne!(nonces[0], nonces[1]);
}

#[test]
fn a_time_picked_on_the_phone_opens_a_window() {
    for time in WindowTime::ALL {
        let mut t = away();
        let (id, same) = (t.ask(0), t.ask(0));
        let actions = t.phone_says(id, Some(time));
        assert_eq!(signed(&actions), [(id, Approval::PhoneNewWindow)]);
        assert_eq!(t.m.windows()[0].until, t.now + time.duration());
        // The window covers the other row and new requests, and ends at its time.
        assert_eq!(signed(&t.on(Event::ServeNext)), [(same, Approval::Window)]);
        t.now += time.duration() - secs(1);
        let p = t.proof();
        let (next, _) = t.arrive(0, Some(p));
        assert_eq!(signed(&t.on(Event::ServeNext)), [(next, Approval::Window)]);
        t.now += secs(1);
        let actions = t.on(Event::Tick);
        assert!(actions.contains(&Action::DropKey(key_id(0))) && t.m.windows().is_empty(), "{actions:?}");
    }
}

#[test]
fn a_window_from_the_phone_also_lets_a_row_through_that_is_only_on_the_pc() {
    let mut t = T::with_phone();
    t.on(Event::LockVault);
    let p = t.proof();
    let (at_pc, _) = t.arrive(0, Some(p));
    t.on(Event::ServeNext);
    t.unlock_vault(&EVERY_KEY);
    let id = t.ask(0);
    t.phone_says(id, Some(WindowTime::Hour));
    assert_eq!(signed(&t.on(Event::ServeNext)), [(at_pc, Approval::Window)]);
}

#[test]
fn a_time_that_is_not_allowed_signs_nothing() {
    let mut t = away();
    let (unproven, _) = t.arrive(0, None);
    t.on(Event::ServeNext);
    let ends_on_lock = t.ask(2);
    for id in [unproven, ends_on_lock] {
        assert_eq!(t.m.phone_window(id), None);
        assert_eq!(t.phone_says(id, Some(WindowTime::Minutes15)), []);
        assert!(t.on_screen().contains(&id), "the row keeps waiting");
    }
    assert_eq!(signed(&t.phone_says(unproven, None)), [(unproven, Approval::PhoneOnce)]);
    assert_eq!(signed(&t.phone_says(ends_on_lock, None)), [(ends_on_lock, Approval::PhoneOnce)]);
    // With the screen unlocked, the lock setting is no obstacle.
    t.on(Event::Unlock);
    let id = t.ask(2);
    assert_eq!(t.m.phone_window(id), Some(WindowTime::Hour));
    assert_eq!(signed(&t.phone_says(id, Some(WindowTime::Hour))), [(id, Approval::PhoneNewWindow)]);
}

#[test]
fn an_approval_from_anyone_but_the_paired_phone_counts_for_nothing() {
    let mut t = away();
    let id = t.ask(0);
    let request = t.m.phone_request(id).unwrap();
    let mut forged = vec![approval::verify(&phone(2).key, &request, None, &phone_signs(2, &request, None)).unwrap()];
    // The right key over something else: another pairing, or other bytes to sign.
    for altered in [Request { pairing: [2; 16], ..request }, Request { data: b"other", ..request }] {
        forged.push(approval::verify(&phone(1).key, &altered, None, &phone_signs(1, &altered, None)).unwrap());
    }
    for approval in forged {
        assert_eq!(t.send(id, &approval), []);
    }
    assert_eq!(t.on_screen(), [id]);
}

#[test]
fn an_older_apps_approval_counts_only_for_a_key_that_is_not_shared() {
    let mut t = away();
    let plain = t.ask(0);
    let request = t.m.phone_request(plain).unwrap();
    let old = approval::verify(&phone(1).key, &request, None, &old_phone_signs(1, &request, None)).unwrap();
    assert_eq!(signed(&t.send(plain, &old)), [(plain, Approval::PhoneOnce)]);
    // For a shared key, even an approval checked against a request that claims otherwise, as a bridge could send it.
    let shared = t.ask(1);
    let request = t.m.phone_request(shared).unwrap();
    assert!(request.shared);
    let unshared = Request { shared: false, ..request };
    let old = approval::verify(&phone(1).key, &unshared, None, &old_phone_signs(1, &unshared, None)).unwrap();
    let claims_unshared = approval::verify(&phone(1).key, &unshared, None, &phone_signs(1, &unshared, None)).unwrap();
    assert_eq!(t.send(shared, &old), []);
    assert_eq!(t.send(shared, &claims_unshared), []);
    assert_eq!(t.on_screen(), [shared]);
}

#[test]
fn a_removed_phones_approval_counts_for_nothing() {
    let mut t = away();
    let id = t.ask(0);
    let approval = t.sign_on_phone(id, None);
    t.on(Event::Unlock);
    assert_eq!(t.on(Event::Unpair), [Action::WithdrawRow(id)]);
    assert_eq!(t.send(id, &approval), []);
    t.on(Event::Pair(phone(2)));
    let id = t.ask(0);
    let request = t.m.phone_request(id).unwrap();
    let old = approval::verify(&phone(1).key, &request, None, &phone_signs(1, &request, None)).unwrap();
    assert_eq!(t.send(id, &old), []);
}

#[test]
fn a_late_approval_counts_for_nothing() {
    let mut t = away();
    let id = t.ask(0);
    let approval = t.sign_on_phone(id, None);
    t.now += ROW_TIMEOUT;
    assert_eq!(t.send(id, &approval), closed(id));

    let mut t = away();
    t.now += VaultTime::Hours20.duration() - secs(10);
    let id = t.ask(0);
    let approval = t.sign_on_phone(id, None);
    t.now += secs(10);
    let wanted = [&[Action::WipeVault, Action::RefusedLocked(key_id(0))][..], &closed(id)].concat();
    assert_eq!(t.send(id, &approval), wanted);

    let mut t = away();
    let id = t.ask(0);
    let approval = t.sign_on_phone(id, None);
    t.on(Event::LockVault);
    assert_eq!(t.send(id, &approval), []);
}

#[test]
fn a_click_takes_nothing_while_the_screen_is_locked() {
    let mut t = away();
    let id = t.ask(0);
    for window in [false, true] {
        t.click(&[id], window);
        assert_eq!(t.m.next_hello(), None);
    }
    t.on(Event::Unlock);
    assert_eq!(signed(&t.approve(0, &[id], false)), [(id, Approval::Once)]);
}

#[test]
fn a_row_on_the_phone_can_be_denied_and_times_out() {
    let mut t = away();
    let (a, b) = (t.ask(0), t.ask(1));
    assert_eq!(t.m.next_deadline(), Some(t.now + ROW_TIMEOUT));
    assert_eq!(t.deny(a), closed(a));
    assert_eq!(t.on(Event::Cancel(b)), closed(b));
    let c = t.ask(0);
    t.now += ROW_TIMEOUT;
    assert_eq!(t.on(Event::Tick), closed(c));
}

#[test]
fn undeliverable_phone_row_stays_on_pc_when_unlocked_and_is_refused_when_locked() {
    let mut t = T::with_phone();
    let id = t.ask(0);
    assert_eq!(t.on(Event::WithdrawPhone(id)), [Action::WithdrawRow(id)]);
    assert_eq!(t.on_screen(), [id]);
    assert!(t.m.phone_request(id).is_none());

    let mut t = away();
    let id = t.ask(0);
    assert_eq!(t.on(Event::WithdrawPhone(id)), closed(id));
    assert_eq!(t.on_screen(), []);
}

#[test]
fn dropping_a_vault_key_withdraws_phone_rows_and_refuses_locked_ones() {
    let mut t = T::with_phone();
    let pc_row = t.ask(0);
    assert_eq!(t.on(Event::DropVaultKey(key_id(0))), [Action::WipeKey(key_id(0)), Action::WithdrawRow(pc_row)]);
    assert_eq!(t.on_screen(), [pc_row]);
    assert!(t.m.phone_request(pc_row).is_none());
    assert!(!t.m.vault().unwrap().keys.contains(&key_id(0)));

    let mut t = away();
    let locked_row = t.ask(0);
    let wanted =
        [Action::WipeKey(key_id(0)), Action::NotInVault(key_id(0)), Action::Refuse(locked_row), Action::CloseRow(locked_row)];
    assert_eq!(t.on(Event::DropVaultKey(key_id(0))), wanted);
    assert_eq!(t.on_screen(), []);
    // Subsequent requests for that key while locked are refused immediately as NotInVault.
    let (next, _) = t.arrive(0, None);
    assert_eq!(t.on(Event::ServeNext), [Action::NotInVault(key_id(0)), Action::Refuse(next)]);
}
