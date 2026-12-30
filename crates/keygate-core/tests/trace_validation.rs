//! Quint ITF trace validation for `keygate_core::machine::Machine`.
//!
//! Replays Informal Trace Format (ITF) traces generated from `formal/keygate.qnt`
//! with `quint run --mbt --out-itf=...` onto the real `Machine` and asserts after
//! every step that the emitted `Action`s and observable state match the model.
//!
//! # Time mapping
//! `formal/keygate.qnt` uses coarse abstract time (`ROW_TIME = 2`,
//! `TIMES = {0, 1, 2}`, `VAULT_TIMES = {1, 2}`, `MAX_TIME = 3`), whereas
//! `Machine` uses real durations (`ROW_TIMEOUT = 100s`,
//! `WindowTime::Minutes15 = 900s`, `WindowTime::Hour = 3600s`,
//! `VaultTime::Hour = 3600s`, `VaultTime::Hours4 = 14400s`).
//!
//! - One Quint `tick` advances `Machine`'s monotonic clock by `ROW_TICK = 50s`
//!   (`ROW_TIMEOUT / 2`), so rows expire after exactly `2` ticks (`100s`).
//! - `TIMES`: `0 -> None` (Once), `1 -> WindowTime::Minutes15`, `2 -> WindowTime::Hour`.
//! - `VAULT_TIMES`: `1 -> VaultTime::Hour`, `2 -> VaultTime::Hours4`.
//! - When a Quint `tick` expires the vault (while rows still have time left),
//!   we send `Event::LockVault` at that same `now` — the exact semantic
//!   equivalent in `Machine` of vault expiry with surviving PC rows.
//! - When a Quint `tick` expires *all* open windows while the vault stays open,
//!   we send `Event::EndAll` at that same `now`.
//! - If a Quint `tick` expires only a *strict subset* of open windows while the
//!   vault stays open (which `Machine` cannot express with a single event while
//!   `ROW_TIMEOUT < WindowTime::Minutes15`), we stop replaying that trace at
//!   that step after verifying all earlier steps.
//!
//! # Queue ordering
//! Quint models `queue` as an unordered `Set[Req]`, while `Machine` uses a FIFO
//! `VecDeque` and prioritizes covered waiting rows before popping the queue.
//! When Quint takes `serve(r)` for a request that is not at the front of the
//! queue (or while a waiting row is already covered), we stop replaying that
//! trace at that step after verifying all earlier steps.
//!
//! Set `KEYGATE_ITF_DIR` to validate freshly generated traces (used by
//! `scripts/verify-traces.sh`). Otherwise the checked-in corpus under
//! `tests/traces/` is validated offline.

mod common;
#[path = "common/world.rs"]
mod world;

use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::fs;
use std::path::{Path, PathBuf};
use std::time::Duration;

use keygate_core::agent::KeyId;
use keygate_core::approval::{self, PhoneApproval};
use keygate_core::machine::{Action, Approval, Event, KeyPolicy, Machine, ROW_TIMEOUT, RequestId, VaultTime, WindowTime};
use keygate_core::proof::{self, Proof};
use serde_json::Value;

use world::{Kind, WALL, host_id, key_id, nonce, phone, phone_signs, secs, session_id};

/// One Quint clock step maps to half of `ROW_TIMEOUT` (50s), so `ROW_TIME = 2`
/// expires rows after exactly 100s.
const ROW_TICK: Duration = Duration::from_secs(ROW_TIMEOUT.as_secs() / 2);

fn map_key(k: &str) -> KeyId {
    match k {
        "w" => key_id(0),
        "r" => key_id(1),
        other => panic!("unknown Quint key {other:?}"),
    }
}

fn map_key_idx(k: &str) -> usize {
    match k {
        "w" => 0,
        "r" => 1,
        other => panic!("unknown Quint key {other:?}"),
    }
}

fn map_host_idx(h: &str) -> usize {
    match h {
        "hw" => 0,
        "hr" => 1,
        other => panic!("unknown Quint host {other:?}"),
    }
}

fn map_session(s: &str) -> Option<[u8; 32]> {
    match s {
        "none" => None,
        "s1" => Some(session_id(1)),
        "s2" => Some(session_id(2)),
        other => panic!("unknown Quint session {other:?}"),
    }
}

fn map_window_time(t: i64) -> Option<WindowTime> {
    match t {
        0 => None,
        1 => Some(WindowTime::Minutes15),
        2 => Some(WindowTime::Hour),
        other => panic!("unknown Quint window time {other}"),
    }
}

fn map_vault_time(t: i64) -> VaultTime {
    match t {
        1 => VaultTime::Hour,
        2 => VaultTime::Hours4,
        other => panic!("unknown Quint vault time {other}"),
    }
}

fn make_proof(p: i64) -> Option<Proof> {
    let (session, n) = match p {
        0 => return None,
        1 => (1, 1),
        2 => (1, 2),
        3 => (2, 3),
        other => panic!("unknown Quint proof {other}"),
    };
    let encoded = world::tag(session, n, WALL);
    Some(proof::verify(&encoded, WALL).expect("valid synthetic proof"))
}

fn key_policy(k: &str, end_on_lock: bool) -> KeyPolicy {
    let idx = map_key_idx(k);
    KeyPolicy {
        pinned: vec![host_id(idx)],
        time: WindowTime::Hour,
        end_on_lock,
    }
}

fn all_policies(end_on_lock: bool) -> BTreeMap<KeyId, KeyPolicy> {
    ["w", "r"].into_iter().map(|k| (map_key(k), key_policy(k, end_on_lock))).collect()
}

// --- Minimal ITF JSON decoding helpers ---

fn as_int(v: &Value) -> i64 {
    if let Some(s) = v.get("#bigint").and_then(Value::as_str) {
        s.parse::<i64>().expect("bigint fits in i64")
    } else if let Some(n) = v.as_i64() {
        n
    } else {
        panic!("expected ITF int, got {v}");
    }
}

fn as_bool(v: &Value) -> bool {
    v.as_bool().unwrap_or_else(|| panic!("expected bool, got {v}"))
}

fn as_str(v: &Value) -> &str {
    v.as_str().unwrap_or_else(|| panic!("expected str, got {v}"))
}

fn as_set(v: &Value) -> &[Value] {
    v.get("#set")
        .and_then(Value::as_array)
        .map(Vec::as_slice)
        .unwrap_or_else(|| panic!("expected ITF #set, got {v}"))
}

fn pick<'a>(state: &'a Value, name: &str) -> &'a Value {
    let opt = &state["mbt::nondetPicks"][name];
    match opt.get("tag").and_then(Value::as_str) {
        Some("Some") => &opt["value"],
        other => panic!("expected Some for nondet pick {name}, got {other:?} in {opt}"),
    }
}

fn row_summary(state: &Value) -> BTreeSet<(i64, bool, bool, String)> {
    as_set(&state["rows"])
        .iter()
        .map(|w| {
            (
                as_int(&w["r"]["id"]),
                as_bool(&w["pc"]),
                as_bool(&w["phone"]),
                as_str(&w["r"]["k"]).to_owned(),
            )
        })
        .collect()
}

fn window_summary(state: &Value) -> BTreeSet<(Option<[u8; 32]>, KeyId, keygate_core::agent::HostKey)> {
    as_set(&state["windows"])
        .iter()
        .map(|w| {
            (
                map_session(as_str(&w["s"])),
                map_key(as_str(&w["k"])),
                host_id(map_host_idx(as_str(&w["h"]))),
            )
        })
        .collect()
}

fn picked_ids(state: &Value) -> BTreeSet<i64> {
    as_set(&state["picked"]).iter().map(as_int).collect()
}

fn vault_keys(state: &Value) -> BTreeSet<KeyId> {
    as_set(&state["vault"]["keys"]).iter().map(|k| map_key(as_str(k))).collect()
}

fn last_signed_ids(state: &Value) -> BTreeSet<i64> {
    as_set(&state["last"]["signed"]).iter().map(|w| as_int(&w["r"]["id"])).collect()
}

#[derive(Default)]
struct Stats {
    traces: usize,
    full_traces: usize,
    steps: usize,
    stop_queue_order: usize,
    stop_covered_row_before_queue: usize,
    stop_partial_window_expiry: usize,
    with_phone: usize,
    without_phone: usize,
    end_on_lock_true: usize,
    end_on_lock_false: usize,
    actions_seen: BTreeMap<String, usize>,
}

enum StepOutcome {
    Continue,
    StopQueueOrder,
    StopCoveredRow,
    StopPartialWindowExpiry,
}

fn check_state(
    path: &Path,
    idx: usize,
    action: &str,
    next: &Value,
    machine: &Machine,
    req_ids: &BTreeMap<i64, RequestId>,
    actions: &[Action],
    expected_signed: &BTreeSet<i64>,
    expected_how: &str,
    opened: bool,
) {
    let ctx = format!("{}: step {idx} ({action})", path.display());

    // Check emitted signatures match Quint's last.signed and last.how.
    let mut actual_signed: BTreeSet<RequestId> = BTreeSet::new();
    let expected_approval = match (expected_how, opened) {
        ("approved", false) => Some(Approval::Once),
        ("approved", true) => Some(Approval::NewWindow),
        ("phone", false) => Some(Approval::PhoneOnce),
        ("phone", true) => Some(Approval::PhoneNewWindow),
        ("window", _) => Some(Approval::Window),
        ("none", _) => None,
        other => panic!("{ctx}: unexpected (how, opened) = {other:?}"),
    };
    for act in actions {
        if let Action::Sign { id, how, .. } = act {
            actual_signed.insert(*id);
            assert_eq!(
                Some(*how),
                expected_approval,
                "{ctx}: wrong Approval kind for {id:?}"
            );
        }
    }
    let want_signed: BTreeSet<RequestId> = expected_signed
        .iter()
        .map(|qid| *req_ids.get(qid).unwrap_or_else(|| panic!("{ctx}: missing RequestId for Quint id {qid}")))
        .collect();
    assert_eq!(actual_signed, want_signed, "{ctx}: signed request set mismatch");

    // Check visible rows (id, pc, phone, key).
    let id_to_qid: BTreeMap<RequestId, i64> = req_ids.iter().map(|(&q, &r)| (r, q)).collect();
    let actual_rows: BTreeSet<(i64, bool, bool, String)> = machine
        .rows()
        .map(|r| {
            let qid = id_to_qid[&r.id];
            let k = if r.key == key_id(0) { "w" } else { "r" }.to_owned();
            (qid, r.pc, r.phone, k)
        })
        .collect();
    assert_eq!(actual_rows, row_summary(next), "{ctx}: rows mismatch");

    // Rule 14: every waiting row must be visible somewhere.
    assert!(machine.rows().all(|r| r.pc || r.phone), "{ctx}: rule 14 violated (invisible row)");

    // Check picked set and needs_hello.
    let actual_picked: BTreeSet<i64> = machine.picked().iter().map(|id| id_to_qid[id]).collect();
    let want_picked = picked_ids(next);
    assert_eq!(actual_picked, want_picked, "{ctx}: picked mismatch");
    for k in ["w", "r"] {
        let want_hello = as_set(&next["rows"]).iter().any(|w| {
            as_str(&w["r"]["k"]) == k && want_picked.contains(&as_int(&w["r"]["id"]))
        });
        assert_eq!(machine.needs_hello(&map_key(k)), want_hello, "{ctx}: needs_hello({k}) mismatch");
    }

    // Check phone paired status.
    let want_paired = as_bool(&next["vault"]["paired"]);
    assert_eq!(machine.phone().is_some(), want_paired, "{ctx}: phone paired mismatch");

    // Check vault open/closed and offered keys.
    let want_open = as_int(&next["vault"]["until"]) > 0;
    assert_eq!(machine.vault().is_some(), want_open, "{ctx}: vault open/closed mismatch");
    if let Some(vault) = machine.vault() {
        assert_eq!(vault.keys, vault_keys(next), "{ctx}: vault offered keys mismatch");
    } else {
        // Rule 12: while vault is locked, no windows, no picked, nothing on phone.
        assert!(machine.windows().is_empty(), "{ctx}: rule 12 violated (window while vault locked)");
        assert!(machine.picked().is_empty(), "{ctx}: rule 12 violated (picked while vault locked)");
        assert!(machine.rows().all(|r| !r.phone), "{ctx}: rule 12 violated (phone row while vault locked)");
    }

    // Check open windows (session, key, host).
    let actual_windows: BTreeSet<(Option<[u8; 32]>, KeyId, keygate_core::agent::HostKey)> = machine
        .windows()
        .iter()
        .map(|w| (Some(*w.session.as_bytes()), w.key.clone(), w.host.clone()))
        .collect();
    assert_eq!(actual_windows, window_summary(next), "{ctx}: windows mismatch");

    // Check queued count.
    assert_eq!(machine.queued(), as_set(&next["queue"]).len(), "{ctx}: queue length mismatch");

    // Rule 7: while locked, no PC rows and no picked click.
    if as_bool(&next["locked"]) {
        assert!(machine.rows().all(|r| !r.pc), "{ctx}: rule 7 violated (PC row while locked)");
        assert!(machine.picked().is_empty(), "{ctx}: rule 7 violated (picked while locked)");
    }
    // Rule 13: no phone rows when unpaired.
    if !want_paired {
        assert!(machine.rows().all(|r| !r.phone), "{ctx}: rule 13 violated (phone row when unpaired)");
    }
}

fn validate_trace(path: &Path, stats: &mut Stats) {
    let raw = fs::read_to_string(path).unwrap_or_else(|e| panic!("read {}: {e}", path.display()));
    let doc: Value = serde_json::from_str(&raw).unwrap_or_else(|e| panic!("parse {}: {e}", path.display()));
    let states = doc["states"].as_array().expect("ITF doc has states array");
    assert!(!states.is_empty(), "{}: empty trace", path.display());

    let init = &states[0];
    assert_eq!(as_str(&init["mbt::actionTaken"]), "init", "{}: state 0 is not init", path.display());

    let end_on_lock = as_bool(&init["endOnLock"]);
    let start_paired = as_bool(&init["vault"]["paired"]);
    if start_paired {
        stats.with_phone += 1;
    } else {
        stats.without_phone += 1;
    }
    if end_on_lock {
        stats.end_on_lock_true += 1;
    } else {
        stats.end_on_lock_false += 1;
    }

    let mut now = secs(0);
    let mut machine = Machine::new(all_policies(end_on_lock), now, false);
    if start_paired {
        machine = machine.paired(phone(1));
    } else {
        // Non-phone Quint runs start with vault = { paired: false, until: 2, keys: KEYS }.
        let keys: BTreeSet<KeyId> = ["w", "r"].into_iter().map(map_key).collect();
        let time = map_vault_time(as_int(&init["real"]["time"]));
        let init_actions = machine.handle(now, Event::VaultUnlocked { keys, time });
        assert!(init_actions.is_empty(), "{}: unexpected actions during init unlock: {init_actions:?}", path.display());
        assert_eq!(machine.vault().unwrap().until, now + time.duration());
    }

    let mut req_ids: BTreeMap<i64, RequestId> = BTreeMap::new();
    let mut queue_order: VecDeque<i64> = VecDeque::new();
    let mut phone_choices: BTreeMap<i64, Option<WindowTime>> = BTreeMap::new();
    let mut not_login_toggle = false;

    check_state(
        path,
        0,
        "init",
        init,
        &machine,
        &req_ids,
        &[],
        &BTreeSet::new(),
        "none",
        false,
    );

    let mut completed = true;
    for i in 1..states.len() {
        let prev = &states[i - 1];
        let next = &states[i];
        let action = as_str(&next["mbt::actionTaken"]);
        *stats.actions_seen.entry(action.to_owned()).or_insert(0) += 1;
        let expected_signed = last_signed_ids(next);
        let expected_how = as_str(&next["last"]["how"]);
        let expected_opened = as_bool(&next["last"]["opened"]);

        let (actions, outcome) = match action {
            "arrive" => {
                let k = as_str(pick(next, "k"));
                let h = as_str(pick(next, "h"));
                let p = as_int(pick(next, "p"));
                let login = as_bool(pick(next, "login"));
                let qid = as_int(&next["arrived"]);
                let kind = if login {
                    Kind::Login
                } else {
                    not_login_toggle = !not_login_toggle;
                    if not_login_toggle { Kind::NotLogin } else { Kind::Forwarded }
                };
                let req = world::request(map_key_idx(k), map_host_idx(h), kind, qid as u32);
                let proof = make_proof(p);
                let (id, acts) = machine.arrive(now, WALL, req, proof, nonce(qid as u32));
                req_ids.insert(qid, id);
                let prev_q: BTreeSet<i64> = as_set(&prev["queue"]).iter().map(|r| as_int(&r["id"])).collect();
                let next_q: BTreeSet<i64> = as_set(&next["queue"]).iter().map(|r| as_int(&r["id"])).collect();
                if next_q.contains(&qid) && !prev_q.contains(&qid) {
                    queue_order.push_back(qid);
                } else {
                    assert!(acts.contains(&Action::Refuse(id)), "{}: step {i} (arrive): expected Refuse({id:?})", path.display());
                }
                (acts, StepOutcome::Continue)
            }
            "serve" => {
                let r = pick(next, "r");
                let qid = as_int(&r["id"]);
                // Check if any waiting row is covered before popping the queue.
                let open_windows = window_summary(prev);
                let vault_open = as_int(&prev["vault"]["until"]) > 0;
                let any_covered_row = vault_open
                    && as_set(&prev["rows"]).iter().any(|w| {
                        let s = map_session(as_str(&w["r"]["s"]));
                        let k = as_str(&w["r"]["k"]);
                        let h = as_str(&w["r"]["h"]);
                        let pinned = (k == "w" && h == "hw") || (k == "r" && h == "hr");
                        s.is_some() && pinned && open_windows.contains(&(s, map_key(k), host_id(map_host_idx(h))))
                    });
                if any_covered_row {
                    (vec![], StepOutcome::StopCoveredRow)
                } else if queue_order.front().copied() != Some(qid) {
                    (vec![], StepOutcome::StopQueueOrder)
                } else {
                    queue_order.pop_front();
                    (machine.handle(now, Event::ServeNext), StepOutcome::Continue)
                }
            }
            "serveRow" => {
                let acts = machine.handle(now, Event::ServeNext);
                (acts, StepOutcome::Continue)
            }
            "click" => {
                let ws = as_set(pick(next, "ws"));
                let time = as_int(pick(next, "time"));
                let ids: Vec<RequestId> = ws.iter().map(|w| req_ids[&as_int(&w["r"]["id"])]).collect();
                let acts = machine.handle(now, Event::Click { rows: ids, window: map_window_time(time) });
                (acts, StepOutcome::Continue)
            }
            "helloPassed" => {
                let k = as_str(pick(next, "k"));
                let before_time = as_int(&prev["pickedTime"]);
                let acts = machine.handle(now, Event::HelloPassed(map_key(k)));
                if expected_opened {
                    let wt = map_window_time(before_time).expect("window time > 0");
                    assert!(
                        machine.windows().iter().any(|w| w.key == map_key(k) && w.until == now + wt.duration()),
                        "{}: step {i} (helloPassed): window deadline mismatch",
                        path.display()
                    );
                }
                (acts, StepOutcome::Continue)
            }
            "helloCancelled" => {
                let k = as_str(pick(next, "k"));
                (machine.handle(now, Event::HelloFailed(map_key(k))), StepOutcome::Continue)
            }
            "deny" => {
                let ws = as_set(pick(next, "ws"));
                let ids: Vec<RequestId> = ws.iter().map(|w| req_ids[&as_int(&w["r"]["id"])]).collect();
                (machine.handle(now, Event::Deny(ids)), StepOutcome::Continue)
            }
            "manage" => {
                let k = as_str(pick(next, "k"));
                let what = as_str(pick(next, "what"));
                let policy = if what == "remove" { None } else { Some(key_policy(k, end_on_lock)) };
                queue_order.retain(|qid| {
                    as_set(&next["queue"]).iter().any(|r| as_int(&r["id"]) == *qid)
                });
                let acts = machine.handle(now, Event::SetKey { key: map_key(k), policy });
                assert!(
                    !acts.iter().any(|a| matches!(a, Action::Sign { .. })),
                    "{}: step {i} (manage): must never sign",
                    path.display()
                );
                (acts, StepOutcome::Continue)
            }
            "tick" => {
                now += ROW_TICK;
                let mut acts = machine.handle(now, Event::Tick);
                let prev_vault_open = as_int(&prev["vault"]["until"]) > 0;
                let next_vault_open = as_int(&next["vault"]["until"]) > 0;
                let prev_wins = as_set(&prev["windows"]);
                let next_wins = as_set(&next["windows"]);
                if prev_vault_open && !next_vault_open {
                    acts.extend(machine.handle(now, Event::LockVault));
                    (acts, StepOutcome::Continue)
                } else if !prev_wins.is_empty() && next_wins.is_empty() {
                    acts.extend(machine.handle(now, Event::EndAll));
                    (acts, StepOutcome::Continue)
                } else if next_wins.len() < prev_wins.len() {
                    (acts, StepOutcome::StopPartialWindowExpiry)
                } else {
                    (acts, StepOutcome::Continue)
                }
            }
            "lock" => (machine.handle(now, Event::Lock), StepOutcome::Continue),
            "unlock" => (machine.handle(now, Event::Unlock), StepOutcome::Continue),
            "endAll" => (machine.handle(now, Event::EndAll), StepOutcome::Continue),
            "vaultUnlock" => {
                let time = map_vault_time(as_int(pick(next, "time")));
                let keys = vault_keys(next);
                let acts = machine.handle(now, Event::VaultUnlocked { keys, time });
                assert_eq!(
                    machine.vault().map(|v| v.until),
                    Some(now + time.duration()),
                    "{}: step {i} (vaultUnlock): vault deadline mismatch",
                    path.display()
                );
                (acts, StepOutcome::Continue)
            }
            "vaultLock" => (machine.handle(now, Event::LockVault), StepOutcome::Continue),
            "unpair" => (machine.handle(now, Event::Unpair), StepOutcome::Continue),
            "phoneSays" => {
                let w = pick(next, "w");
                let qid = as_int(&w["r"]["id"]);
                let time = map_window_time(as_int(pick(next, "time")));
                phone_choices.insert(qid, time);
                (vec![], StepOutcome::Continue)
            }
            "phoneMessage" => {
                let w = pick(next, "w");
                let qid = as_int(&w["r"]["id"]);
                let time = map_window_time(as_int(pick(next, "time")));
                let req_id = req_ids[&qid];
                let req = machine
                    .phone_request(req_id)
                    .unwrap_or_else(|| panic!("{}: step {i} (phoneMessage): row {qid} not on phone", path.display()));
                let signed_choice = phone_choices.get(&qid).copied().unwrap_or(time);
                assert_eq!(signed_choice, time, "{}: step {i} (phoneMessage): valid choice mismatch", path.display());
                let sig = phone_signs(1, &req, signed_choice);
                let paired = machine.phone().expect("phone paired");
                let approval: PhoneApproval = approval::verify(&paired.key, &req, time, &sig).expect("valid phone approval");
                let acts = machine.handle(now, Event::PhoneApproval { row: req_id, approval });
                if expected_opened {
                    let wt = time.expect("window time > 0");
                    assert!(
                        machine.windows().iter().any(|win| win.until == now + wt.duration()),
                        "{}: step {i} (phoneMessage): window deadline mismatch",
                        path.display()
                    );
                }
                (acts, StepOutcome::Continue)
            }
            other => panic!("{}: step {i}: unknown Quint action {other:?}", path.display()),
        };

        match outcome {
            StepOutcome::Continue => {
                check_state(
                    path,
                    i,
                    action,
                    next,
                    &machine,
                    &req_ids,
                    &actions,
                    &expected_signed,
                    expected_how,
                    expected_opened,
                );
                stats.steps += 1;
            }
            StepOutcome::StopQueueOrder => {
                stats.stop_queue_order += 1;
                completed = false;
                break;
            }
            StepOutcome::StopCoveredRow => {
                stats.stop_covered_row_before_queue += 1;
                completed = false;
                break;
            }
            StepOutcome::StopPartialWindowExpiry => {
                stats.stop_partial_window_expiry += 1;
                completed = false;
                break;
            }
        }
    }

    stats.traces += 1;
    if completed {
        stats.full_traces += 1;
    }
}

fn trace_dir() -> PathBuf {
    if let Ok(dir) = std::env::var("KEYGATE_ITF_DIR") {
        PathBuf::from(dir)
    } else {
        PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("tests").join("traces")
    }
}

#[test]
fn validate_quint_itf_traces() {
    let dir = trace_dir();
    let mut files: Vec<PathBuf> = fs::read_dir(&dir)
        .unwrap_or_else(|e| panic!("read trace dir {}: {e}", dir.display()))
        .filter_map(|e| e.ok().map(|e| e.path()))
        .filter(|p| p.extension().is_some_and(|ext| ext == "json"))
        .collect();
    files.sort();
    assert!(!files.is_empty(), "no .itf.json traces found in {}", dir.display());

    let mut stats = Stats::default();
    for path in &files {
        validate_trace(path, &mut stats);
    }

    eprintln!(
        "ITF trace validation passed: {} traces ({} full), {} steps validated \
         [phone: {}, no-phone: {}; endOnLock true: {}, false: {}] \
         [stopped early: queue_order={}, covered_row={}, partial_window_expiry={}]",
        stats.traces,
        stats.full_traces,
        stats.steps,
        stats.with_phone,
        stats.without_phone,
        stats.end_on_lock_true,
        stats.end_on_lock_false,
        stats.stop_queue_order,
        stats.stop_covered_row_before_queue,
        stats.stop_partial_window_expiry,
    );
    eprintln!("Actions seen: {:?}", stats.actions_seen);
}
