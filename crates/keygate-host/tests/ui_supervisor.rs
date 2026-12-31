use std::collections::BTreeSet;
use std::time::Duration;

use keygate_host::ui_supervisor::{SupervisorEffect, UiRequest, UiSupervisor};
use keygate_host::waiting::DEAF;
use keygate_wire::ui::{ClickChoice, FromUi, MainPage, MainUiEvent, ToUi};

fn ms(n: u64) -> Duration {
    Duration::from_millis(n)
}

fn req(id: u64, until_ms: u64) -> UiRequest {
    UiRequest {
        request_id: id,
        until: ms(until_ms),
        session: "s".to_string(),
        server: "srv".to_string(),
        key: "k".to_string(),
        command: format!("cmd-{id}"),
        window_secs: 600,
        shared: false,
        known_server: true,
    }
}

fn accepted(effects: &[SupervisorEffect]) -> Vec<(u64, ClickChoice)> {
    effects
        .iter()
        .filter_map(|e| match e {
            SupervisorEffect::Accept { request_id, choice } => Some((*request_id, choice.clone())),
            _ => None,
        })
        .collect()
}

fn spawned(effects: &[SupervisorEffect]) -> Vec<u64> {
    effects
        .iter()
        .filter_map(|e| match e {
            SupervisorEffect::SpawnUi { session_id } => Some(*session_id),
            _ => None,
        })
        .collect()
}

fn quit_sessions(effects: &[SupervisorEffect]) -> Vec<u64> {
    effects
        .iter()
        .filter_map(|e| match e {
            SupervisorEffect::Send(ToUi::Quit { session_id }) => Some(*session_id),
            _ => None,
        })
        .collect()
}

#[test]
fn rule1_visible_before_deaf_slow_spawn() {
    let mut sup = UiSupervisor::new();
    let eff = sup.arrive(req(1, 10_000), ms(0));
    let s = sup.live_session();
    let g = sup.layout_gen();
    assert_eq!(spawned(&eff), vec![s]);
    assert_eq!(sup.visible_at(), None);
    assert!(sup.is_deaf(ms(0)));

    // Even 3 seconds after arrive, before Visible arrives, still deaf.
    assert!(sup.is_deaf(ms(3_000)));
    let click_early = sup.on_from_ui(
        FromUi::Click { session_id: s, request_id: 1, layout_gen: g, choice: ClickChoice::Once },
        ms(3_000),
    );
    assert!(accepted(&click_early).is_empty());

    // Now UI reports Visible at 3_000 ms; deaf window starts here!
    let vis_eff = sup.on_from_ui(FromUi::Visible { session_id: s, layout_gen: g }, ms(3_000));
    assert!(vis_eff.is_empty());
    assert_eq!(sup.visible_at(), Some(ms(3_000)));

    // Duplicate Visible must not reset or push forward visible_at.
    sup.on_from_ui(FromUi::Visible { session_id: s, layout_gen: g }, ms(3_200));
    assert_eq!(sup.visible_at(), Some(ms(3_000)));
}

#[test]
fn rule2_deaf_blocks_click_until_500ms_after_visible() {
    let mut sup = UiSupervisor::new();
    sup.arrive(req(1, 10_000), ms(100));
    let s = sup.live_session();
    let g = sup.layout_gen();

    sup.on_from_ui(FromUi::Visible { session_id: s, layout_gen: g }, ms(400));
    let almost = ms(400) + DEAF - ms(1);
    assert!(sup.is_deaf(almost));
    assert!(accepted(&sup.on_from_ui(
        FromUi::Click { session_id: s, request_id: 1, layout_gen: g, choice: ClickChoice::Once },
        almost,
    ))
    .is_empty());

    let ready = ms(400) + DEAF;
    assert!(!sup.is_deaf(ready));
    let eff = sup.on_from_ui(
        FromUi::Click { session_id: s, request_id: 1, layout_gen: g, choice: ClickChoice::Once },
        ready,
    );
    assert_eq!(accepted(&eff), vec![(1, ClickChoice::Once)]);
}

#[test]
fn rule3_exact_generation_only_on_mid_prompt_arrival() {
    let mut sup = UiSupervisor::new();
    sup.arrive(req(1, 10_000), ms(0));
    let s = sup.live_session();
    let g1 = sup.layout_gen();

    sup.on_from_ui(FromUi::Visible { session_id: s, layout_gen: g1 }, ms(0));
    assert!(!sup.is_deaf(ms(500)));

    // Second request arrives mid-prompt: bumps layout_gen and clears visible_at.
    sup.arrive(req(2, 10_000), ms(600));
    let g2 = sup.layout_gen();
    assert!(g2 > g1);
    assert_eq!(sup.visible_at(), None);
    assert!(sup.is_deaf(ms(600)));

    // Click with stale generation g1 is rejected even after DEAF.
    assert!(accepted(&sup.on_from_ui(
        FromUi::Click { session_id: s, request_id: 1, layout_gen: g1, choice: ClickChoice::Once },
        ms(2_000),
    ))
    .is_empty());

    // Visible with stale generation g1 is ignored.
    sup.on_from_ui(FromUi::Visible { session_id: s, layout_gen: g1 }, ms(700));
    assert_eq!(sup.visible_at(), None);

    // Visible for g2 starts a fresh DEAF wait.
    sup.on_from_ui(FromUi::Visible { session_id: s, layout_gen: g2 }, ms(700));
    assert!(accepted(&sup.on_from_ui(
        FromUi::Click { session_id: s, request_id: 1, layout_gen: g2, choice: ClickChoice::Once },
        ms(1_199),
    ))
    .is_empty());
    let eff = sup.on_from_ui(
        FromUi::Click { session_id: s, request_id: 1, layout_gen: g2, choice: ClickChoice::Once },
        ms(1_200),
    );
    assert_eq!(accepted(&eff), vec![(1, ClickChoice::Once)]);
}

#[test]
fn rule4_crash_means_no_answer_and_respawns_with_fresh_deaf() {
    let mut sup = UiSupervisor::new();
    sup.arrive(req(1, 10_000), ms(0));
    let s1 = sup.live_session();
    let g1 = sup.layout_gen();
    sup.on_from_ui(FromUi::Visible { session_id: s1, layout_gen: g1 }, ms(0));

    // Crash after DEAF window had elapsed.
    let eff = sup.on_ui_exit(s1, ms(600));
    assert!(accepted(&eff).is_empty());
    assert_eq!(sup.open_count(), 1);

    let s2 = sup.live_session();
    let g2 = sup.layout_gen();
    assert_ne!(s2, 0);
    assert_ne!(s2, s1);
    assert!(g2 > g1);
    assert_eq!(spawned(&eff), vec![s2]);
    assert_eq!(sup.visible_at(), None);
    assert!(sup.is_deaf(ms(1_500)));

    // New session must send Visible for g2 and wait a fresh 500ms.
    sup.on_from_ui(FromUi::Visible { session_id: s2, layout_gen: g2 }, ms(1_000));
    assert!(accepted(&sup.on_from_ui(
        FromUi::Click { session_id: s2, request_id: 1, layout_gen: g2, choice: ClickChoice::Window(300) },
        ms(1_499),
    ))
    .is_empty());
    let ok = sup.on_from_ui(
        FromUi::Click { session_id: s2, request_id: 1, layout_gen: g2, choice: ClickChoice::Window(300) },
        ms(1_500),
    );
    assert_eq!(accepted(&ok), vec![(1, ClickChoice::Window(300))]);
}

#[test]
fn rule5_old_session_ignored() {
    let mut sup = UiSupervisor::new();
    sup.arrive(req(1, 10_000), ms(0));
    let s1 = sup.live_session();
    let g1 = sup.layout_gen();
    sup.on_ui_exit(s1, ms(100));
    let s2 = sup.live_session();
    let g2 = sup.layout_gen();

    // Delayed Visible from dead s1 is ignored (even with current g2!).
    sup.on_from_ui(FromUi::Visible { session_id: s1, layout_gen: g2 }, ms(200));
    assert_eq!(sup.visible_at(), None);

    // Legit Visible from s2.
    sup.on_from_ui(FromUi::Visible { session_id: s2, layout_gen: g2 }, ms(200));

    // Late Click from dead s1 is ignored (both with g1 and with g2).
    assert!(accepted(&sup.on_from_ui(
        FromUi::Click { session_id: s1, request_id: 1, layout_gen: g1, choice: ClickChoice::Once },
        ms(1_000),
    ))
    .is_empty());
    assert!(accepted(&sup.on_from_ui(
        FromUi::Click { session_id: s1, request_id: 1, layout_gen: g2, choice: ClickChoice::Once },
        ms(1_000),
    ))
    .is_empty());

    // Late MainEvent from dead s1 is ignored.
    assert!(sup
        .on_from_ui(FromUi::MainEvent { session_id: s1, event: MainUiEvent::SelectPage(MainPage::Keys) }, ms(1_000))
        .is_empty());
    assert!(!sup.main_open());
}

#[test]
fn rule6_no_stale_approval_after_external_close_or_expiry() {
    let mut sup = UiSupervisor::new();
    sup.arrive(req(1, 1_000), ms(0));
    sup.arrive(req(2, 5_000), ms(0));
    let s = sup.live_session();
    let g = sup.layout_gen();
    sup.on_from_ui(FromUi::Visible { session_id: s, layout_gen: g }, ms(0));

    // Request 1 expires at 1_000ms without tick called yet: click MUST still be rejected.
    assert!(accepted(&sup.on_from_ui(
        FromUi::Click { session_id: s, request_id: 1, layout_gen: g, choice: ClickChoice::Once },
        ms(1_000),
    ))
    .is_empty());

    // Closed request 1 never re-opens on arrive.
    sup.tick(ms(1_000));
    sup.arrive(req(1, 9_000), ms(1_100));
    assert_eq!(sup.open_count(), 1);

    // External close of request 2 races a click.
    let close_eff = sup.close_external(2, ms(1_200));
    assert_eq!(sup.open_count(), 0);
    assert_eq!(quit_sessions(&close_eff), vec![s]);
    assert_eq!(sup.live_session(), 0);

    // Late click for request 2 rejected.
    assert!(accepted(&sup.on_from_ui(
        FromUi::Click { session_id: s, request_id: 2, layout_gen: g, choice: ClickChoice::Once },
        ms(2_000),
    ))
    .is_empty());
}

#[test]
fn rule7_exit_when_idle_and_respawn_on_next_request() {
    let mut sup = UiSupervisor::new();
    sup.arrive(req(1, 10_000), ms(0));
    let s1 = sup.live_session();
    let g1 = sup.layout_gen();
    sup.on_from_ui(FromUi::Visible { session_id: s1, layout_gen: g1 }, ms(0));

    let eff = sup.on_from_ui(
        FromUi::Click { session_id: s1, request_id: 1, layout_gen: g1, choice: ClickChoice::Deny },
        ms(500),
    );
    assert_eq!(accepted(&eff), vec![(1, ClickChoice::Deny)]);
    // Broker closes request 1 after acting on the forwarded click -> quits UI when idle.
    let close_eff = sup.close_external(1, ms(510));
    assert_eq!(quit_sessions(&close_eff), vec![s1]);
    assert_eq!(sup.live_session(), 0);
    assert_eq!(sup.visible_at(), None);

    // New request spawns a fresh session.
    let eff2 = sup.arrive(req(2, 10_000), ms(1_000));
    let s2 = sup.live_session();
    assert!(s2 > s1);
    assert_eq!(spawned(&eff2), vec![s2]);
    assert_eq!(sup.visible_at(), None);
}

#[test]
fn rule8_main_window_does_not_approve_or_close_requests() {
    let mut sup = UiSupervisor::new();
    sup.arrive(req(1, 10_000), ms(0));
    let s = sup.live_session();
    let g = sup.layout_gen();
    sup.on_from_ui(FromUi::Visible { session_id: s, layout_gen: g }, ms(0));

    let open_eff = sup.open_main(ms(600));
    assert!(accepted(&open_eff).is_empty());
    assert!(sup.main_open());
    assert_eq!(sup.open_count(), 1);

    let sel_eff = sup.on_from_ui(
        FromUi::MainEvent { session_id: s, event: MainUiEvent::SelectPage(MainPage::Keys) },
        ms(700),
    );
    assert!(accepted(&sel_eff).is_empty());
    assert_eq!(sup.open_count(), 1);

    let close_eff = sup.close_main(ms(800));
    assert!(accepted(&close_eff).is_empty());
    assert!(quit_sessions(&close_eff).is_empty());
    assert!(!sup.main_open());
    assert_eq!(sup.open_count(), 1);
    assert_eq!(sup.live_session(), s);
}

#[test]
fn approve_ticked_and_deny_all_behave_safely() {
    let mut sup = UiSupervisor::new();
    sup.arrive(req(1, 2_000), ms(0));
    sup.arrive(req(2, 5_000), ms(0));
    let s = sup.live_session();
    let g = sup.layout_gen();
    sup.on_from_ui(FromUi::Visible { session_id: s, layout_gen: g }, ms(0));

    // Batch containing an expired id (req 1 expires at 2_000) is rejected completely.
    assert!(accepted(&sup.on_from_ui(
        FromUi::Click {
            session_id: s,
            request_id: 1,
            layout_gen: g,
            choice: ClickChoice::ApproveTicked(vec![1, 2]),
        },
        ms(2_000),
    ))
    .is_empty());
    assert_eq!(sup.open_count(), 2);

    // DenyAll forwards Accept without closing rows until the broker closes them.
    let eff = sup.on_from_ui(
        FromUi::Click { session_id: s, request_id: 2, layout_gen: g, choice: ClickChoice::DenyAll },
        ms(2_000),
    );
    assert_eq!(accepted(&eff), vec![(2, ClickChoice::DenyAll)]);
    assert_eq!(sup.open_count(), 2);

    // Broker closes both rows -> UI quits since main is closed.
    sup.close_external(1, ms(2_010));
    let close2 = sup.close_external(2, ms(2_010));
    assert_eq!(sup.open_count(), 0);
    assert_eq!(quit_sessions(&close2), vec![s]);
}

#[test]
fn rule9_vault_lock_blocks_approve_and_bumps_generation() {
    let mut sup = UiSupervisor::new();
    sup.arrive(req(1, 10_000), ms(0));
    let s = sup.live_session();
    let g1 = sup.layout_gen();
    sup.on_from_ui(FromUi::Visible { session_id: s, layout_gen: g1 }, ms(0));
    assert!(!sup.is_deaf(ms(500)));

    // Vault locks after deaf window elapsed: bumps layout_gen, clears visible_at, sends locked=true.
    let lock_eff = sup.set_locked(true, ms(600));
    let g2 = sup.layout_gen();
    assert!(g2 > g1);
    assert_eq!(sup.visible_at(), None);
    assert!(lock_eff.iter().any(|e| matches!(e, SupervisorEffect::Send(ToUi::SyncPrompt { locked: true, .. }))));

    // Pre-lock click with old generation g1 is rejected.
    assert!(accepted(&sup.on_from_ui(
        FromUi::Click { session_id: s, request_id: 1, layout_gen: g1, choice: ClickChoice::Once },
        ms(700),
    ))
    .is_empty());

    // Even after Visible(g2) + DEAF, approve clicks are rejected while locked, but Deny is allowed.
    sup.on_from_ui(FromUi::Visible { session_id: s, layout_gen: g2 }, ms(700));
    assert!(accepted(&sup.on_from_ui(
        FromUi::Click { session_id: s, request_id: 1, layout_gen: g2, choice: ClickChoice::Once },
        ms(1_200),
    ))
    .is_empty());
    assert!(accepted(&sup.on_from_ui(
        FromUi::Click { session_id: s, request_id: 1, layout_gen: g2, choice: ClickChoice::ApproveTicked(vec![1]) },
        ms(1_200),
    ))
    .is_empty());
    let deny_eff = sup.on_from_ui(
        FromUi::Click { session_id: s, request_id: 1, layout_gen: g2, choice: ClickChoice::Deny },
        ms(1_200),
    );
    assert_eq!(accepted(&deny_eff), vec![(1, ClickChoice::Deny)]);
}

#[test]
fn broker_owned_closure_multi_key_and_screen_lock_reshow() {
    let mut sup = UiSupervisor::new();
    sup.arrive(req(1, 10_000), ms(0));
    sup.arrive(req(2, 10_000), ms(0));
    let s = sup.live_session();
    let g = sup.layout_gen();
    sup.on_from_ui(FromUi::Visible { session_id: s, layout_gen: g }, ms(0));

    // Multi-key ApproveTicked forwards Accept; if key 1 Hello fails, broker closes only row 1 and row 2 stays open.
    let eff = sup.on_from_ui(
        FromUi::Click { session_id: s, request_id: 1, layout_gen: g, choice: ClickChoice::ApproveTicked(vec![1, 2]) },
        ms(500),
    );
    assert_eq!(accepted(&eff), vec![(1, ClickChoice::ApproveTicked(vec![1, 2]))]);
    assert_eq!(sup.open_count(), 2);
    sup.close_external(1, ms(600));
    assert_eq!(sup.open_count(), 1);

    // Screen lock hides row 2 (quits idle UI), then screen unlock re-shows row 2 with same id.
    let hide_eff = sup.hide_row(2, ms(700));
    assert_eq!(sup.open_count(), 0);
    assert_eq!(quit_sessions(&hide_eff), vec![s]);
    let reshow_eff = sup.arrive(req(2, 10_000), ms(800));
    assert_eq!(sup.open_count(), 1);
    assert_eq!(spawned(&reshow_eff).len(), 1);
    assert_eq!(sup.visible_at(), None);
}

#[test]
fn repeated_crash_before_visible_backs_off_via_tick() {
    let mut sup = UiSupervisor::new();
    sup.arrive(req(1, 20_000), ms(0));
    let s1 = sup.live_session();

    // First crash before Visible respawns immediately.
    let e1 = sup.on_ui_exit(s1, ms(10));
    assert_eq!(spawned(&e1).len(), 1);
    let s2 = sup.live_session();

    // Second crash before Visible backs off (no immediate SpawnUi).
    let e2 = sup.on_ui_exit(s2, ms(20));
    assert!(spawned(&e2).is_empty());
    assert_eq!(sup.live_session(), 0);

    // Tick before backoff expires does not spawn; tick at 20 + 250ms respawns.
    assert!(spawned(&sup.tick(ms(269))).is_empty());
    let e3 = sup.tick(ms(270));
    assert_eq!(spawned(&e3).len(), 1);
}

#[test]
fn open_main_during_backoff_syncs_open_requests_and_bumps_gen() {
    let mut sup = UiSupervisor::new();
    sup.arrive(req(1, 60_000), ms(0));
    let s1 = sup.live_session();
    sup.on_ui_exit(s1, ms(10));
    let s2 = sup.live_session();
    sup.on_ui_exit(s2, ms(20)); // enters backoff: live_session == 0, open == 1
    let gen_before = sup.layout_gen();
    assert_eq!(sup.live_session(), 0);

    let eff = sup.open_main(ms(30));
    let s3 = sup.live_session();
    assert_eq!(spawned(&eff), vec![s3]);
    assert!(sup.layout_gen() > gen_before);
    assert!(eff.iter().any(|e| matches!(e, SupervisorEffect::Send(ToUi::SyncPrompt { session_id, rows, .. }) if *session_id == s3 && rows.len() == 1)));
    assert!(eff.iter().any(|e| matches!(e, SupervisorEffect::Send(ToUi::ShowMain { session_id, .. }) if *session_id == s3)));
}

#[test]
fn close_main_during_backoff_preserves_respawn_for_open_requests() {
    let mut sup = UiSupervisor::new();
    sup.arrive(req(1, 60_000), ms(0));
    sup.open_main(ms(5));
    let s1 = sup.live_session();
    sup.on_ui_exit(s1, ms(10));
    let s2 = sup.live_session();
    sup.on_ui_exit(s2, ms(20)); // enters backoff: live_session == 0, open == 1
    assert_eq!(sup.live_session(), 0);

    let close_eff = sup.close_main(ms(30));
    assert!(close_eff.is_empty());
    assert!(!sup.main_open());
    assert_eq!(sup.open_count(), 1);

    // Backoff tick must still respawn the UI for the open request.
    let tick_eff = sup.tick(ms(270));
    let s3 = sup.live_session();
    assert_eq!(spawned(&tick_eff), vec![s3]);
    assert!(tick_eff.iter().any(|e| matches!(e, SupervisorEffect::Send(ToUi::SyncPrompt { session_id, rows, .. }) if *session_id == s3 && rows.len() == 1)));
}

#[test]
fn long_utf8_names_truncated_without_encode_failure() {
    let mut sup = UiSupervisor::new();
    let mut r = req(1, 10_000);
    r.server = "é".repeat(200); // 400 bytes UTF-8 > MAX_NAME (256)
    let eff = sup.arrive(r, ms(0));
    for e in eff {
        if let SupervisorEffect::Send(msg) = e {
            msg.encode().expect("truncated SyncPrompt must encode within limits");
        }
    }
}

// Simple deterministic PRNG (xorshift64) so tests need zero extra crates.
struct Rng(u64);
impl Rng {
    fn next(&mut self) -> u64 {
        let mut x = self.0;
        x ^= x << 13;
        x ^= x >> 7;
        x ^= x << 17;
        self.0 = x;
        x
    }
    fn pick(&mut self, n: usize) -> usize {
        (self.next() as usize) % n
    }
}

#[test]
fn stateful_property_test_all_eight_rules() {
    let mut rng = Rng(0x5EED_CAFE_1234_5678);
    let mut sup = UiSupervisor::new();
    let mut now = ms(0);
    let mut next_req = 1u64;
    let mut closed_or_expired: BTreeSet<u64> = BTreeSet::new();
    let mut dead_sessions: BTreeSet<u64> = BTreeSet::new();
    let mut sent_vis: Vec<(u64, u64)> = Vec::new();
    let mut seen_vis: BTreeSet<(u64, u64)> = BTreeSet::new();
    let mut req_until: std::collections::BTreeMap<u64, Duration> = std::collections::BTreeMap::new();

    for _step in 0..5_000 {
        let live_before = sup.live_session();
        let gen_before = sup.layout_gen();
        let open_before = sup.open_count();

        let action = rng.pick(11);
        let eff = match action {
            // Advance clock
            0 => {
                now += ms(100 + (rng.next() % 500));
                for (&id, &until) in &req_until {
                    if now >= until {
                        closed_or_expired.insert(id);
                    }
                }
                sup.tick(now)
            }
            // Arrive new request (occasionally retry a closed id to test rule 6)
            1 => {
                let id = if !closed_or_expired.is_empty() && rng.pick(8) == 0 {
                    *closed_or_expired.iter().next().unwrap()
                } else {
                    let id = next_req;
                    next_req += 1;
                    id
                };
                let until = now + ms(800 + (rng.next() % 2_000));
                if !closed_or_expired.contains(&id) {
                    req_until.entry(id).or_insert(until);
                }
                sup.arrive(req(id, until.as_millis() as u64), now)
            }
            // Send Visible from a possibly stale (session, gen)
            2 => {
                let (s, g) = if !sent_vis.is_empty() && rng.pick(2) == 0 {
                    sent_vis[rng.pick(sent_vis.len())]
                } else {
                    (live_before, gen_before)
                };
                let eff = sup.on_from_ui(FromUi::Visible { session_id: s, layout_gen: g }, now);
                if s != 0 && s == live_before && g == gen_before && open_before > 0 && !dead_sessions.contains(&s) {
                    seen_vis.insert((s, g));
                }
                eff
            }
            // Send Click from a possibly stale (session, gen) and request
            3 => {
                let (s, g) = if !sent_vis.is_empty() && rng.pick(2) == 0 {
                    sent_vis[rng.pick(sent_vis.len())]
                } else {
                    (live_before, gen_before)
                };
                let r = if next_req > 1 { 1 + (rng.next() % (next_req - 1)) } else { 1 };
                let choice = match rng.pick(4) {
                    0 => ClickChoice::Once,
                    1 => ClickChoice::Window(600),
                    2 => ClickChoice::Deny,
                    _ => ClickChoice::DenyAll,
                };
                let vis_before = sup.visible_at();
                let locked_before = sup.locked();
                let eff = sup.on_from_ui(
                    FromUi::Click { session_id: s, request_id: r, layout_gen: g, choice: choice.clone() },
                    now,
                );
                for (acc_id, acc_choice) in accepted(&eff) {
                    // Rule 2: deafBlocksClick
                    assert!(vis_before.is_some(), "accepted click before Visible");
                    assert!(now >= vis_before.unwrap() + DEAF, "accepted click during DEAF");
                    // Rule 3: exactGenerationOnly
                    assert_eq!(s, live_before, "accepted click from non-live session");
                    assert_eq!(g, gen_before, "accepted click with wrong layout_gen");
                    assert_eq!(sup.layout_gen(), gen_before + 1, "layout_gen must bump on accept");
                    // Rule 5: oldSessionIgnored
                    assert!(!dead_sessions.contains(&s), "accepted click from dead session");
                    // Rule 6: noStaleApproval (accepting forwards decision without closing row)
                    if !matches!(acc_choice, ClickChoice::DenyAll) {
                        assert!(!closed_or_expired.contains(&acc_id), "accepted closed/expired request {acc_id}");
                        assert!(now < req_until[&acc_id], "accepted expired request {acc_id}");
                    }
                    // Rule 9: lockedBlocksApprove
                    if locked_before {
                        assert!(
                            matches!(acc_choice, ClickChoice::Deny | ClickChoice::DenyAll),
                            "accepted approve while locked"
                        );
                    }
                }
                eff
            }
            // External close
            4 => {
                let r = if next_req > 1 { 1 + (rng.next() % (next_req - 1)) } else { 1 };
                let eff = sup.close_external(r, now);
                if req_until.contains_key(&r) {
                    closed_or_expired.insert(r);
                }
                eff
            }
            // UI crash
            5 => {
                if live_before != 0 {
                    dead_sessions.insert(live_before);
                }
                let eff = sup.on_ui_exit(live_before, now);
                // Rule 4: crashMeansNoAnswer
                assert!(accepted(&eff).is_empty(), "crash must never accept a request");
                assert_eq!(sup.open_count(), open_before, "crash must never close requests");
                assert_eq!(sup.visible_at(), None, "crash must clear visible_at");
                eff
            }
            // open_main
            6 => {
                let eff = sup.open_main(now);
                // Rule 8: mainDoesNotApprove
                assert!(accepted(&eff).is_empty());
                assert_eq!(sup.open_count(), open_before);
                eff
            }
            // close_main
            7 => {
                let eff = sup.close_main(now);
                // Rule 8: mainDoesNotApprove
                assert!(accepted(&eff).is_empty());
                assert_eq!(sup.open_count(), open_before);
                eff
            }
            // toggle vault lock
            8 => sup.set_locked(!sup.locked(), now),
            // hide_row (temporary screen-lock hide)
            9 => {
                let r = if next_req > 1 { 1 + (rng.next() % (next_req - 1)) } else { 1 };
                sup.hide_row(r, now)
            }
            // SelectPage from possibly dead session
            _ => {
                let s = if !dead_sessions.is_empty() && rng.pick(2) == 0 {
                    *dead_sessions.iter().next().unwrap()
                } else {
                    live_before
                };
                let eff = sup.on_from_ui(
                    FromUi::MainEvent { session_id: s, event: MainUiEvent::SelectPage(MainPage::About) },
                    now,
                );
                assert!(accepted(&eff).is_empty());
                assert_eq!(sup.open_count(), open_before);
                eff
            }
        };

        // Record any sent SyncPrompt (session, gen) pairs and quit sessions.
        for e in &eff {
            match e {
                SupervisorEffect::Send(ToUi::SyncPrompt { session_id, layout_gen, .. }) => {
                    sent_vis.push((*session_id, *layout_gen));
                }
                SupervisorEffect::Send(ToUi::Quit { session_id }) => {
                    dead_sessions.insert(*session_id);
                }
                _ => {}
            }
        }

        // Rule 1: visibleBeforeDeaf
        if let Some(vis) = sup.visible_at() {
            assert_ne!(sup.live_session(), 0);
            assert!(seen_vis.contains(&(sup.live_session(), sup.layout_gen())));
            assert!(vis <= now);
        }

        // Rule 7: exitWhenIdle
        if sup.open_count() == 0 && !sup.main_open() {
            assert_eq!(sup.live_session(), 0, "idle supervisor must have no live UI session");
            assert_eq!(sup.visible_at(), None, "idle supervisor must have no visible_at");
        }

        // Liveness: whenever requests are open and a UI is live, it has been synced for (live_session, layout_gen).
        if sup.open_count() > 0 && sup.live_session() != 0 {
            assert!(
                sent_vis.contains(&(sup.live_session(), sup.layout_gen())),
                "live UI missing SyncPrompt for current (session, layout_gen)"
            );
        }
    }
}
