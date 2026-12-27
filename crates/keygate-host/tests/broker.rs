mod common;

use std::sync::mpsc::Receiver;
use std::time::Duration;

use common::*;
use keygate_core::agent::failure;
use keygate_host::broker::*;
use keygate_host::store::hello_message;

const HOUR: Duration = Duration::from_secs(3600);

fn got(answer: &Receiver<Vec<u8>>) -> Vec<u8> {
    answer.try_recv().expect("no reply yet")
}

fn nothing(answer: &Receiver<Vec<u8>>) -> bool {
    answer.try_recv().is_err()
}

#[test]
fn once_asks_hello_signs_and_keeps_nothing() {
    let mut rig = Rig::new();
    let request = login(0, 0, 1);
    let answer = rig.sign(1, request.clone(), Some(tag(0, 1, WALL)));
    let view = rig.world(|w| w.shown[0].clone());
    assert_eq!(view.key, "key 0");
    assert_eq!(view.server, Server::Pinned("server0".into()));
    assert!(view.session.as_ref().unwrap().starts_with("session 0"));
    assert_eq!(view.command, "ssh.exe host");
    assert_eq!(view.window, Some(HOUR_LONG));
    assert!(rig.world(|w| w.asked.is_empty()), "Hello before the user chose");

    rig.click(Choice::Once);
    assert_eq!(rig.world(|w| (w.asked.len(), w.asked[0].0.clone())), (1, hello_message(&record(0).challenge)));
    assert_eq!(rig.world(|w| w.approving.clone()), [[view.id]]);
    assert!(nothing(&answer) && rig.broker.retained() == 0);

    rig.answer(None);
    assert!(signed(&got(&answer), &request));
    assert_eq!(rig.broker.retained(), 0);
    assert_eq!(rig.world(|w| w.closed.clone()), [view.id]);
    assert_eq!(rig.world(|w| w.approving.last().cloned()), Some(vec![]));
    assert_eq!(rig.results(), ["signed once"]);

    // The same session asks again: there is no window, so it is asked again.
    let answer = rig.sign(2, login(0, 0, 2), Some(tag(0, 2, WALL)));
    assert!(nothing(&answer));
    assert_eq!(rig.world(|w| w.shown.len()), 2);
}

#[test]
fn a_window_signs_again_without_hello_until_its_time() {
    let mut rig = Rig::new();
    let answer = rig.sign(1, login(0, 0, 1), Some(tag(0, 1, WALL)));
    rig.click(Choice::Window(HOUR_LONG));
    rig.answer(None);
    assert!(signed(&got(&answer), &login(0, 0, 1)));
    assert_eq!(rig.broker.retained(), 1);
    let row = rig.world(|w| w.opened[0].clone());
    assert_eq!((row.key.as_str(), row.server.as_str(), row.until), ("key 0", "server0", HOUR));
    assert_eq!(rig.world(|w| w.rows.clone()), [row]);

    let request = login(0, 0, 2);
    let answer = rig.sign(2, request.clone(), Some(tag(0, 2, WALL)));
    assert!(signed(&got(&answer), &request));
    assert_eq!(rig.world(|w| (w.asked.len(), w.shown.len(), w.opened.len())), (1, 1, 1));
    assert_eq!(rig.results(), ["signed, new window", "signed, open window"]);

    assert!(rig.broker.wait().unwrap() <= HOUR);
    rig.world(|w| w.now = HOUR);
    rig.send(Msg::Tick);
    assert_eq!(rig.broker.retained(), 0);
    assert!(rig.world(|w| w.rows.is_empty()));
    // What is left to wait for is the vault's own time.
    assert_eq!(rig.broker.wait(), Some(19 * HOUR));
}

#[test]
fn end_all_drops_the_keys() {
    let mut rig = Rig::new();
    rig.sign(1, login(0, 0, 1), Some(tag(0, 1, WALL)));
    rig.click(Choice::Window(HOUR_LONG));
    rig.answer(None);
    rig.send(Msg::EndAll);
    assert_eq!(rig.broker.retained(), 0);
    assert!(rig.world(|w| w.rows.is_empty()));
}

#[test]
fn what_a_row_says_about_servers_and_sessions() {
    let mut rig = Rig::new();
    // A server the key is not pinned to, listed in known_hosts.
    rig.sign(1, login(0, 1, 1), Some(tag(0, 1, WALL)));
    let view = rig.world(|w| w.shown[0].clone());
    let Server::NotPinned(name) = view.server else { panic!("{:?}", view.server) };
    assert!(name.starts_with("known-one (SHA256:"), "{name}");
    assert_eq!(view.window, None);
    // A window cannot be chosen when it was not offered.
    rig.click(Choice::Window(HOUR_LONG));
    assert!(rig.world(|w| w.asked.is_empty()));
    rig.click(Choice::Deny);
    // A bad proof is no session.
    rig.sign(2, login(0, 0, 2), Some("kg1.x.y".into()));
    let view = rig.world(|w| w.shown[1].clone());
    assert_eq!((view.session, view.window), (None, None));
}

#[test]
fn deny_refuses_and_a_stale_click_does_nothing() {
    let mut rig = Rig::new();
    let first = rig.sign(1, login(0, 0, 1), None);
    let stale = rig.world(|w| w.shown[0].id);
    rig.click(Choice::Deny);
    assert_eq!(got(&first), failure());
    let second = rig.sign(2, login(0, 0, 2), None);
    rig.send(Msg::Click { rows: vec![stale], choice: Choice::Once });
    assert!(rig.world(|w| w.asked.is_empty()) && nothing(&second));
    assert_eq!(rig.results(), ["denied"]);
}

#[test]
fn a_second_click_does_not_ask_hello_again() {
    let mut rig = Rig::new();
    rig.sign(1, login(0, 0, 1), None);
    rig.click(Choice::Once);
    rig.click(Choice::Once);
    assert_eq!(rig.world(|w| w.asked.len()), 1);
}

#[test]
fn hello_refused_signs_nothing() {
    let mut rig = Rig::new();
    let answer = rig.sign(1, login(0, 0, 1), Some(tag(0, 1, WALL)));
    rig.click(Choice::Window(HOUR_LONG));
    rig.answer(Some(Err(HelloError::Cancelled)));
    assert_eq!(got(&answer), failure());
    assert_eq!(rig.broker.retained(), 0);
    assert_eq!(rig.results(), ["Windows Hello not completed"]);
}

#[test]
fn a_wrong_hello_signature_opens_no_window() {
    let mut rig = Rig::new();
    let answer = rig.sign(1, login(0, 0, 1), Some(tag(0, 1, WALL)));
    rig.click(Choice::Window(HOUR_LONG));
    rig.answer(Some(Ok(vec![0; 256].into())));
    assert_eq!(got(&answer), failure());
    assert_eq!(rig.broker.retained(), 0);
    assert!(rig.world(|w| w.opened.is_empty()));
    assert_eq!(rig.results(), ["key file did not open"]);
    // And the next request is asked about, not signed.
    let next = rig.sign(2, login(0, 0, 2), Some(tag(0, 2, WALL)));
    assert!(nothing(&next));
}

/// Something ends the request while Hello is up; the approval that arrives afterwards must do nothing.
fn interrupted(interrupt: impl FnOnce(&mut Rig), result: &str) {
    let mut rig = Rig::new();
    let answer = rig.sign(1, login(0, 0, 1), Some(tag(0, 1, WALL)));
    rig.click(Choice::Window(HOUR_LONG));
    interrupt(&mut rig);
    assert_eq!(rig.world(|w| w.cancelled), 1, "Hello prompt left open");
    assert_eq!(got(&answer), failure());
    rig.answer(None);
    assert!(nothing(&answer), "replied twice");
    assert_eq!(rig.broker.retained(), 0);
    assert!(rig.world(|w| w.opened.is_empty()));
    // Quitting also locks the vault, which has a line of its own.
    let results: Vec<_> = rig.results().into_iter().filter(|r| *r != "vault locked").collect();
    assert_eq!(results, [result]);
}

#[test]
fn lock_during_hello() {
    interrupted(|rig| rig.send(Msg::Lock), "locked");
}

#[test]
fn disconnect_during_hello() {
    interrupted(|rig| rig.send(Msg::Gone { conn: 1 }), "client gone");
}

#[test]
fn timeout_during_hello() {
    interrupted(
        |rig| {
            rig.world(|w| w.now = Duration::from_secs(100));
            rig.send(Msg::Tick);
        },
        "no answer in time",
    );
}

#[test]
fn quit_during_hello() {
    interrupted(|rig| rig.send(Msg::Quit), "Keygate quit");
}

#[test]
fn an_approval_after_the_time_limit_signs_nothing_even_without_a_tick() {
    let mut rig = Rig::new();
    let answer = rig.sign(1, login(0, 0, 1), None);
    rig.click(Choice::Once);
    rig.world(|w| w.now = Duration::from_secs(101));
    rig.answer(None);
    assert_eq!(got(&answer), failure());
}

#[test]
fn a_lock_nobody_reported_is_seen_before_and_after_hello() {
    let mut rig = Rig::new();
    let answer = rig.sign(1, login(0, 0, 1), None);
    rig.world(|w| w.locked = true);
    rig.click(Choice::Once);
    assert!(rig.world(|w| w.asked.is_empty()), "Hello hangs on a locked screen");
    assert_eq!(got(&answer), failure());

    let mut rig = Rig::new();
    let answer = rig.sign(1, login(0, 0, 1), Some(tag(0, 1, WALL)));
    rig.click(Choice::Window(HOUR_LONG));
    rig.world(|w| w.locked = true);
    rig.answer(None);
    assert_eq!(got(&answer), failure());
    assert_eq!(rig.broker.retained(), 0);
}

#[test]
fn started_on_a_locked_screen_nothing_is_asked() {
    let fake = Fake::default();
    fake.0.lock().unwrap().locked = true;
    let mut rig = Rig::with(fake);
    let answer = rig.sign(1, login(0, 0, 1), None);
    assert_eq!(got(&answer), failure());
    assert_eq!(rig.world(|w| w.asked.len()), 0);
    assert!(rig.world(|w| w.shown.is_empty()));
    assert_eq!(rig.results(), ["locked"]);
    rig.world(|w| w.locked = false);
    rig.send(Msg::Unlock);
    rig.sign(2, login(0, 0, 2), None);
    assert_eq!(rig.world(|w| w.shown.len()), 1);
}

#[test]
fn resume_unlocks_only_if_the_screen_is_not_locked() {
    let mut rig = Rig::new();
    rig.send(Msg::Lock);
    rig.world(|w| w.locked = true);
    rig.send(Msg::Resume);
    let answer = rig.sign(1, login(0, 0, 1), None);
    assert_eq!(got(&answer), failure());
    rig.world(|w| w.locked = false);
    rig.send(Msg::Resume);
    rig.sign(2, login(0, 0, 2), None);
    assert_eq!(rig.world(|w| w.shown.len()), 1);
}

#[test]
fn a_late_or_repeated_hello_result_signs_nothing() {
    let mut rig = Rig::new();
    let first = rig.sign(1, login(0, 0, 1), None);
    rig.click(Choice::Once);
    rig.send(Msg::Gone { conn: 1 });
    got(&first);
    let second = rig.sign(2, login(0, 0, 2), None);
    rig.click(Choice::Once);
    // The first request's answer arrives while the second waits for its own.
    rig.answer(None);
    assert!(nothing(&second));
    rig.answer(None);
    assert!(signed(&got(&second), &login(0, 0, 2)));
    // The same answer delivered twice.
    for attempt in 0..4 {
        rig.send(Msg::Hello { attempt, result: Ok(vec![1; 32].into()) });
    }
    assert!(nothing(&second) && nothing(&first));
    assert_eq!(rig.results(), ["client gone", "signed once"]);
}

/// Four rows: key 0, key 1, key 0, key 0.
fn four(rig: &mut Rig) -> Vec<Receiver<Vec<u8>>> {
    [0, 1, 0, 0].iter().zip(1..).map(|(&k, n)| rig.sign(n.into(), login(k, k, n), Some(tag(n, n, WALL)))).collect()
}

#[test]
fn several_rows_wait_at_once_and_each_client_gets_its_own_answer() {
    let mut rig = Rig::new();
    let answers = four(&mut rig);
    assert_eq!(rig.world(|w| w.shown.iter().map(|v| v.key.clone()).collect::<Vec<_>>()), ["key 0", "key 1", "key 0", "key 0"]);
    rig.answer_rows(vec![rig.id(1)], Choice::Once);
    rig.answer(None);
    assert!(signed(&got(&answers[1]), &login(1, 1, 2)));
    assert!([0, 2, 3].iter().all(|&i| nothing(&answers[i])));
    rig.answer_rows(vec![rig.id(3)], Choice::Deny);
    assert_eq!(got(&answers[3]), failure());
    assert!(nothing(&answers[0]) && nothing(&answers[2]));
}

#[test]
fn ticked_rows_need_one_touch_per_key_and_keep_nothing() {
    let mut rig = Rig::new();
    let answers = four(&mut rig);
    rig.answer_rows(vec![rig.id(0), rig.id(1), rig.id(2)], Choice::Once);
    assert_eq!(rig.world(|w| w.asked.len()), 1, "one Hello prompt at a time");
    // This one comes after the click.
    let late = rig.sign(5, login(0, 0, 5), None);
    rig.answer(None);
    assert!(signed(&got(&answers[0]), &login(0, 0, 1)) && signed(&got(&answers[2]), &login(0, 0, 3)));
    assert!(nothing(&answers[1]) && nothing(&answers[3]) && nothing(&late));
    let asked: Vec<Vec<u8>> = rig.world(|w| w.asked.iter().map(|a| a.0.clone()).collect());
    assert_eq!(asked, [hello_message(&record(0).challenge), hello_message(&record(1).challenge)]);
    rig.answer(None);
    assert!(signed(&got(&answers[1]), &login(1, 1, 2)));
    assert!(nothing(&answers[3]) && nothing(&late));
    assert_eq!(rig.broker.retained(), 0);
    assert_eq!(rig.world(|w| (w.asked.len(), w.opened.len(), w.cancelled)), (2, 0, 0));
    assert_eq!(rig.results(), ["signed once", "signed once", "signed once"]);
    let all = [rig.id(0), rig.id(1), rig.id(2)];
    assert_eq!(rig.world(|w| w.approving.clone()), [all.to_vec(), vec![all[1]], vec![]]);
}

#[test]
fn hello_cancelled_refuses_that_key_and_asks_no_more() {
    let mut rig = Rig::new();
    let answers = four(&mut rig);
    rig.answer_rows(vec![rig.id(0), rig.id(1), rig.id(2)], Choice::Once);
    rig.answer(Some(Err(HelloError::Cancelled)));
    assert_eq!((got(&answers[0]), got(&answers[2])), (failure(), failure()));
    assert!(nothing(&answers[1]) && nothing(&answers[3]));
    assert_eq!(rig.world(|w| w.asked.len()), 1);
    assert_eq!(rig.world(|w| w.approving.last().cloned()), Some(vec![]));
    assert_eq!(rig.results(), ["Windows Hello not completed", "Windows Hello not completed"]);
    // The others can still be answered.
    rig.answer_rows(vec![rig.id(1)], Choice::Once);
    rig.answer(None);
    assert!(signed(&got(&answers[1]), &login(1, 1, 2)));
}

#[test]
fn denying_during_hello() {
    let mut rig = Rig::new();
    let answers = four(&mut rig);
    rig.answer_rows(vec![rig.id(0), rig.id(1), rig.id(2)], Choice::Once);
    rig.answer_rows(vec![rig.id(0)], Choice::Deny);
    assert_eq!(rig.world(|w| w.cancelled), 0, "key 0 is still needed for another row");
    // With its last row gone, the prompt for key 0 closes and key 1 is next.
    rig.answer_rows(vec![rig.id(2)], Choice::Deny);
    assert_eq!(rig.world(|w| (w.cancelled, w.asked.len())), (1, 2));
    // The touch for key 0 comes too late, and opens nothing for key 1.
    rig.answer(None);
    assert!(nothing(&answers[1]));
    rig.answer(None);
    assert!(signed(&got(&answers[1]), &login(1, 1, 2)));
    assert_eq!(rig.results(), ["denied", "denied", "signed once"]);
}

#[test]
fn deny_all_answers_everyone_and_closes_hello() {
    let mut rig = Rig::new();
    let answers = four(&mut rig);
    rig.answer_rows(vec![rig.id(0)], Choice::Window(HOUR_LONG));
    rig.answer_rows((0..4).map(|n| rig.id(n)).collect(), Choice::Deny);
    assert!(answers.iter().all(|a| got(a) == failure()));
    assert_eq!(rig.world(|w| (w.cancelled, w.asked.len())), (1, 1));
}

#[test]
fn a_second_click_waits_until_hello_is_done() {
    let mut rig = Rig::new();
    let answers = four(&mut rig);
    rig.answer_rows(vec![rig.id(0)], Choice::Once);
    rig.answer_rows(vec![rig.id(3)], Choice::Window(HOUR_LONG));
    rig.answer(None);
    assert!(nothing(&answers[3]) && !nothing(&answers[0]));
    assert_eq!(rig.world(|w| (w.asked.len(), w.opened.len())), (1, 0));
}

#[test]
fn a_window_is_never_opened_for_several_rows() {
    let mut rig = Rig::new();
    four(&mut rig);
    rig.answer_rows(vec![rig.id(0), rig.id(2)], Choice::Window(HOUR_LONG));
    assert!(rig.world(|w| w.asked.is_empty()));
}

#[test]
fn a_window_lets_the_same_session_through_in_other_rows() {
    let mut rig = Rig::new();
    let first = rig.sign(1, login(0, 0, 1), Some(tag(0, 1, WALL)));
    let same = rig.sign(2, login(0, 0, 2), Some(tag(0, 2, WALL)));
    let other = rig.sign(3, login(0, 0, 3), Some(tag(1, 3, WALL)));
    rig.answer_rows(vec![rig.id(0)], Choice::Window(HOUR_LONG));
    rig.answer(None);
    assert!(signed(&got(&first), &login(0, 0, 1)) && signed(&got(&same), &login(0, 0, 2)));
    assert!(nothing(&other));
    assert_eq!(rig.world(|w| w.closed.len()), 2);
    assert_eq!(rig.results(), ["signed, new window", "signed, open window"]);
}

#[test]
fn a_lock_between_two_keys_stops_the_second() {
    let mut rig = Rig::new();
    let answers = four(&mut rig);
    rig.answer_rows(vec![rig.id(0), rig.id(1)], Choice::Once);
    rig.world(|w| w.locked = true);
    rig.answer(None);
    assert!(answers.iter().all(|a| got(a) == failure()), "an unreported lock refuses every row");
    assert_eq!(rig.world(|w| w.asked.len()), 1);
}

#[test]
fn rows_that_time_out_during_hello() {
    let mut rig = Rig::new();
    let first = rig.sign(1, login(0, 0, 1), None);
    rig.world(|w| w.now = Duration::from_secs(50));
    let second = rig.sign(2, login(0, 0, 2), None);
    rig.answer_rows(vec![rig.id(0), rig.id(1)], Choice::Once);
    rig.world(|w| w.now = Duration::from_secs(100));
    rig.answer(None);
    assert_eq!(got(&first), failure());
    assert!(signed(&got(&second), &login(0, 0, 2)));
}

#[test]
fn a_row_says_when_it_ends() {
    let mut rig = Rig::new();
    rig.world(|w| w.now = Duration::from_secs(7));
    rig.sign(1, login(0, 0, 1), None);
    assert_eq!(rig.world(|w| w.shown[0].until), Duration::from_secs(107));
}

#[test]
fn a_waiting_client_that_leaves_is_forgotten() {
    let mut rig = Rig::new();
    let first = rig.sign(1, login(0, 0, 1), None);
    let second = rig.sign(2, login(0, 0, 2), None);
    rig.send(Msg::Gone { conn: 2 });
    assert_eq!(got(&second), failure());
    assert!(nothing(&first));
    assert_eq!(rig.world(|w| w.closed.clone()), [rig.id(1)]);
}

#[test]
fn more_rows_than_fit_are_refused_as_such() {
    let mut rig = Rig::new();
    let waiting: Vec<_> = (0..16).map(|n| rig.sign(n, login(0, 0, 1), None)).collect();
    assert_eq!(got(&rig.sign(16, login(0, 0, 1), None)), failure());
    assert!(waiting.iter().all(nothing));
    assert_eq!(rig.results(), ["too many waiting"]);
}

#[test]
fn quit_drops_every_key_and_answers_every_client() {
    let mut rig = Rig::new();
    rig.sign(1, login(0, 0, 1), Some(tag(0, 1, WALL)));
    rig.click(Choice::Window(HOUR_LONG));
    rig.answer(None);
    let a = rig.sign(2, login(1, 1, 2), None);
    let b = rig.sign(3, login(1, 1, 3), None);
    rig.send(Msg::Quit);
    assert_eq!((got(&a), got(&b)), (failure(), failure()));
    assert_eq!(rig.broker.retained(), 0);
    assert!(rig.broker.finished());
}

#[test]
fn an_unknown_key_is_refused_and_logged() {
    let mut rig = Rig::new();
    let answer = rig.sign(1, login(2, 0, 1), None);
    assert_eq!(got(&answer), failure());
    assert!(rig.world(|w| w.shown.is_empty()));
    assert_eq!(rig.results(), ["not allowed"]);
}

#[test]
fn a_timeout_noticed_by_another_request_is_logged_as_one() {
    let mut rig = Rig::new();
    let first = rig.sign(1, login(0, 0, 1), None);
    rig.world(|w| w.now = Duration::from_secs(101));
    rig.sign(2, login(0, 0, 2), None);
    assert_eq!(got(&first), failure());
    assert_eq!(rig.results(), ["no answer in time"]);
}

#[test]
fn a_replayed_proof_is_logged_as_no_session() {
    let mut rig = Rig::new();
    let used = tag(0, 1, WALL);
    rig.sign(1, login(0, 0, 1), Some(used.clone()));
    rig.click(Choice::Deny);
    rig.sign(2, login(0, 0, 2), Some(used));
    assert_eq!(rig.world(|w| w.shown[1].session.clone()), None);
    rig.click(Choice::Deny);
    assert_eq!(rig.world(|w| w.log[1].session.clone()), "none");
}

#[test]
fn a_lost_unlock_notice_does_not_block_later_requests() {
    let mut rig = Rig::new();
    rig.world(|w| w.locked = true);
    assert_eq!(got(&rig.sign(1, login(0, 0, 1), None)), failure());
    rig.world(|w| w.locked = false);
    let answer = rig.sign(2, login(0, 0, 2), None);
    assert!(nothing(&answer));
    assert_eq!(rig.world(|w| w.shown.len()), 1);
}

#[test]
fn going_to_sleep_refuses_until_the_pc_is_back() {
    let mut rig = Rig::new();
    rig.send(Msg::Suspend);
    // The screen is not locked yet, but nobody is meant to answer.
    assert_eq!(got(&rig.sign(1, login(0, 0, 1), None)), failure());
    rig.send(Msg::Resume);
    assert!(nothing(&rig.sign(2, login(0, 0, 2), None)));
}
