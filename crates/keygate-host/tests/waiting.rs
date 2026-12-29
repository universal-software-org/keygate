//! The rules of the prompt and the main window: which layout shows, what each button may act on, and when a click counts.
mod common;

use std::time::Duration;

use common::*;
use keygate_core::machine::{RequestId, WindowTime};
use keygate_host::broker::{Choice, RowView};
use keygate_host::main_window::Page;
use keygate_host::waiting::{DEAF, Layout, Waiting};

/// Real rows from the broker: `(key, server, with a session)`.
fn views(kinds: &[(u8, u8, bool)]) -> Vec<RowView> {
    let mut rig = Rig::new();
    let _answers: Vec<_> = kinds
        .iter()
        .enumerate()
        .map(|(n, &(k, h, session))| {
            let n = n as u8;
            let tag = session.then(|| tag(n % 2, n + 1, WALL));
            rig.sign(n.into(), login(k, h, n + 1), tag)
        })
        .collect();
    rig.world(|w| w.shown.clone())
}

fn good(n: usize) -> Vec<RowView> {
    views(&vec![(0, 0, true); n])
}

fn ms(v: u64) -> Duration {
    Duration::from_millis(v)
}

fn ids(views: &[RowView]) -> Vec<RequestId> {
    views.iter().map(|v| v.id).collect()
}

/// Only the first row, so the large layout.
fn one(views: &[RowView]) -> Waiting {
    shown(&views[..1])
}

/// A prompt that showed up at 0 with these rows, all in view since then.
fn shown(views: &[RowView]) -> Waiting {
    let mut w = Waiting::default();
    for v in views {
        w.arrive(v.clone(), ms(0));
    }
    w.seen(&ids(views), ms(0));
    w
}

fn approve(w: &mut Waiting, now: Duration) -> Option<Vec<RequestId>> {
    w.refresh(now);
    w.approve_ticked(now).map(|(rows, choice)| {
        assert_eq!(choice, Choice::Once, "never a window");
        rows
    })
}

fn ticked(w: &Waiting) -> Vec<bool> {
    w.rows().iter().map(|r| r.ticked).collect()
}

fn ids_of(w: &Waiting) -> Vec<RequestId> {
    w.rows().iter().map(|r| r.view.id).collect()
}

fn large(id: RequestId) -> Layout {
    Layout::One { id, back: false }
}

#[test]
fn one_request_is_shown_large_and_two_or_more_as_a_list() {
    let v = good(3);
    let mut w = Waiting::default();
    assert_eq!(w.layout(), Layout::Hidden);
    assert!(w.arrive(v[0].clone(), ms(0)), "present it");
    assert_eq!(w.layout(), large(v[0].id));
    assert!(!w.arrive(v[1].clone(), ms(10)), "not presented again");
    assert_eq!(w.layout(), Layout::List);
    w.remove(v[1].id, ms(20));
    assert_eq!(w.layout(), large(v[0].id));
    w.remove(v[0].id, ms(30));
    assert_eq!(w.layout(), Layout::Hidden);
    assert!(!w.visible() && !w.topmost());
}

#[test]
fn a_row_of_the_list_opens_large_and_goes_back() {
    let v = good(3);
    let mut w = shown(&v);
    w.open_row(v[1].id, ms(600));
    assert_eq!(w.layout(), Layout::One { id: v[1].id, back: true });
    w.back(ms(1100));
    assert_eq!(w.layout(), Layout::List);
    w.open_row(v[2].id, ms(1700));
    // The row on show goes: back to the list.
    w.remove(v[2].id, ms(1800));
    assert_eq!(w.layout(), Layout::List);
    w.open_row(v[0].id, ms(2400));
    // Only one is left: nothing to go back to.
    w.remove(v[1].id, ms(2500));
    assert_eq!(w.layout(), large(v[0].id));
}

#[test]
fn large_has_all_buttons_and_the_list_has_none_per_row() {
    let v = good(2);
    let mut w = shown(&v);
    let t = ms(600);
    for id in ids(&v) {
        assert_eq!(w.once(id, t), None);
        assert_eq!(w.window(id, HOUR_LONG, t), None);
        assert_eq!(w.time_of(id, t), None);
        assert_eq!(w.deny(id, t), None);
    }
    w.open_row(v[1].id, t);
    let t = ms(1200);
    assert_eq!(w.once(v[1].id, t), Some((vec![v[1].id], Choice::Once)));
    assert_eq!(w.window(v[1].id, HOUR_LONG, t), Some((vec![v[1].id], Choice::Window(HOUR_LONG))));
    assert_eq!(w.deny(v[1].id, t), Some((vec![v[1].id], Choice::Deny)));
    // A click counts only for the request that is drawn large.
    assert_eq!(w.once(v[0].id, t), None);
    assert_eq!(w.deny(v[0].id, t), None);
    // And the list's buttons are not there.
    assert_eq!(w.deny_all(t), None);
    assert_eq!(approve(&mut w, t), None);
    w.tick(v[1].id, t);
    assert_eq!(ticked(&w), [true, true]);
    w.open_row(v[0].id, t);
    assert_eq!(w.layout(), Layout::One { id: v[1].id, back: true });
}

#[test]
fn only_a_session_on_the_pinned_server_starts_ticked() {
    let v = views(&[(0, 0, true), (0, 0, false), (0, 1, true)]);
    let mut w = shown(&v);
    assert_eq!(ticked(&w), [true, false, false]);
    w.refresh(ms(600));
    assert_eq!(w.offered(), 1);
    assert_eq!(approve(&mut w, ms(600)), Some(vec![v[0].id]));
    // The user may tick the others.
    w.tick(v[1].id, ms(600));
    assert_eq!(w.refresh(ms(600)), 2);
    assert_eq!(approve(&mut w, ms(600)), Some(vec![v[0].id, v[1].id]));
}

#[test]
fn everything_is_ignored_for_500_ms_after_the_prompt_appears() {
    let v = good(1);
    let mut w = one(&v);
    let t = ms(499);
    assert_eq!(w.once(v[0].id, t), None);
    assert_eq!(w.window(v[0].id, HOUR_LONG, t), None);
    assert_eq!(w.time_of(v[0].id, t), None);
    assert_eq!(w.deny(v[0].id, t), None);
    assert_eq!(w.close(t), None);
    assert!(w.visible() && w.rows().len() == 1);
    assert_eq!(w.once(v[0].id, DEAF), Some((vec![v[0].id], Choice::Once)));
    assert_eq!(w.window(v[0].id, HOUR_LONG, DEAF), Some((vec![v[0].id], Choice::Window(HOUR_LONG))));
    assert_eq!(w.close(DEAF), Some((ids(&v), Choice::Deny)));
}

#[test]
fn the_list_ignores_everything_for_500_ms_too() {
    let v = good(2);
    let mut w = shown(&v);
    let t = ms(499);
    assert_eq!(approve(&mut w, t), None);
    assert_eq!(w.deny_all(t), None);
    w.tick(v[0].id, t);
    assert_eq!(ticked(&w), [true, true]);
    w.open_row(v[0].id, t);
    assert_eq!(w.layout(), Layout::List);
    assert_eq!(w.close(t), None);
    assert_eq!(w.deny_all(DEAF), Some((ids(&v), Choice::Deny)));
}

#[test]
fn a_window_choice_only_where_offered() {
    let v = views(&[(0, 0, false)]);
    let w = shown(&v);
    assert_eq!(w.window(v[0].id, HOUR_LONG, ms(600)), None);
}

#[test]
fn every_row_that_appears_makes_all_buttons_deaf() {
    let v = good(3);
    let mut w = shown(&v[..2]);
    w.open_row(v[0].id, ms(600));
    w.arrive(v[2].clone(), ms(2000));
    w.seen(&ids(&v), ms(2000));
    let t = ms(2499);
    assert_eq!(w.once(v[0].id, t), None, "the buttons of the row on show");
    assert_eq!(w.deny(v[0].id, t), None);
    w.back(t);
    assert_eq!(w.layout(), Layout::One { id: v[0].id, back: true });
    assert_eq!(w.close(t), None);
    assert!(w.once(v[0].id, ms(2500)).is_some());
    w.back(ms(2500));
    assert_eq!(w.layout(), Layout::List);
}

#[test]
fn the_new_row_is_left_out_of_allow_n_once_until_seen() {
    let v = good(3);
    let mut w = shown(&v[..2]);
    w.arrive(v[2].clone(), ms(1000));
    w.seen(&ids(&v), ms(1000));
    assert_eq!(approve(&mut w, ms(1200)), None, "deaf");
    assert_eq!(w.refresh(ms(1200)), 2);
    assert_eq!(approve(&mut w, ms(1500)), Some(ids(&v)));
}

#[test]
fn a_change_of_layout_is_deaf_for_a_moment() {
    let v = good(2);
    let mut w = shown(&v);
    w.open_row(v[0].id, ms(1000));
    assert_eq!(w.once(v[0].id, ms(1499)), None);
    assert_eq!(w.deny(v[0].id, ms(1499)), None);
    assert_eq!(w.close(ms(1499)), None);
    w.back(ms(1499));
    assert_eq!(w.layout(), Layout::One { id: v[0].id, back: true });
    w.back(ms(1500));
    assert_eq!(w.layout(), Layout::List);
    // Nothing the list's buttons or ticks do counts right after coming back.
    assert_eq!(w.deny_all(ms(1999)), None);
    assert_eq!(approve(&mut w, ms(1999)), None);
    w.tick(v[0].id, ms(1999));
    w.open_row(v[1].id, ms(1999));
    assert_eq!((ticked(&w), w.layout()), (vec![true, true], Layout::List));
    assert_eq!(w.deny_all(ms(2000)), Some((ids(&v), Choice::Deny)));
}

#[test]
fn a_click_right_after_a_row_vanished_is_ignored() {
    let v = good(3);
    let mut w = shown(&v);
    w.refresh(ms(600));
    w.remove(v[0].id, ms(2000));
    let t = ms(2400);
    assert_eq!(approve(&mut w, t), None);
    assert_eq!(w.deny_all(t), None);
    w.tick(v[1].id, t);
    w.open_row(v[1].id, t);
    assert_eq!((ticked(&w), w.layout()), (vec![true, true], Layout::List));
    assert_eq!(approve(&mut w, ms(2500)), Some(vec![v[1].id, v[2].id]));
    // A row that is not there does nothing, and does not make the others deaf.
    w.remove(v[0].id, ms(3000));
    assert!(w.deny_all(ms(3000)).is_some());
    // The list becomes the large layout, and a click for the list's place counts for neither.
    w.remove(v[1].id, ms(4000));
    assert_eq!(w.layout(), large(v[2].id));
    assert_eq!(w.once(v[2].id, ms(4499)), None);
    assert_eq!(w.once(v[1].id, ms(4500)), None);
    assert!(w.once(v[2].id, ms(4500)).is_some());
}

#[test]
fn a_row_that_was_just_unticked_is_not_allowed_whatever_the_button_still_says() {
    let v = good(2);
    let mut w = shown(&v);
    assert_eq!(w.refresh(ms(600)), 2);
    w.tick(v[0].id, ms(700));
    assert_eq!(w.offered(), 2, "the label is from before");
    assert_eq!(w.approve_ticked(ms(700)).unwrap().0, [v[1].id]);
}

#[test]
fn a_row_that_was_opened_does_not_come_back_large_after_it_was_the_only_one() {
    let v = good(3);
    let mut w = shown(&v[..2]);
    w.open_row(v[0].id, ms(600));
    w.remove(v[1].id, ms(2000));
    assert_eq!(w.layout(), large(v[0].id));
    w.arrive(v[2].clone(), ms(3000));
    assert_eq!(w.layout(), Layout::List);
}

#[test]
fn unseen_rows_are_not_approved_and_the_count_says_so() {
    let v = good(3);
    let mut w = Waiting::default();
    for view in &v {
        w.arrive(view.clone(), ms(0));
    }
    // The third is scrolled out.
    w.seen(&ids(&v[..2]), ms(0));
    assert_eq!(w.refresh(ms(600)), 2);
    assert_eq!(approve(&mut w, ms(600)), Some(ids(&v[..2])));
    // Scrolled to the end: counts only after 500 ms in view.
    w.seen(&ids(&v[1..]), ms(1000));
    assert_eq!(w.refresh(ms(1499)), 2, "the first was seen and stays counted");
    assert_eq!(approve(&mut w, ms(1500)), Some(ids(&v)));
}

#[test]
fn a_glimpse_does_not_count() {
    let v = good(2);
    let mut w = Waiting::default();
    w.arrive(v[0].clone(), ms(0));
    w.arrive(v[1].clone(), ms(0));
    w.seen(&ids(&v[..1]), ms(0));
    w.seen(&[], ms(400));
    w.seen(&ids(&v[..1]), ms(1000));
    assert_eq!(w.refresh(ms(1400)), 0);
    assert_eq!(w.refresh(ms(1500)), 1);
}

#[test]
fn a_click_approves_no_more_than_the_count_shown() {
    let v = good(2);
    let mut w = Waiting::default();
    for view in &v {
        w.arrive(view.clone(), ms(0));
    }
    w.seen(&ids(&v[..1]), ms(0));
    w.seen(&ids(&v), ms(1000));
    assert_eq!(w.refresh(ms(1200)), 1);
    // The second is old enough now, but the button still says 1.
    assert_eq!(w.approve_ticked(ms(1600)), Some((vec![v[0].id], Choice::Once)));
}

#[test]
fn ticks_survive_other_rows() {
    let v = good(4);
    let mut w = shown(&v[..3]);
    w.tick(v[1].id, ms(600));
    w.arrive(v[3].clone(), ms(700));
    w.remove(v[0].id, ms(800));
    assert_eq!(ids_of(&w), ids(&v[1..]), "new rows go to the bottom, the others keep their order");
    assert_eq!(ticked(&w), [false, true, true]);
}

#[test]
fn while_hello_is_up_only_denying_works() {
    let v = good(3);
    let mut w = shown(&v[..2]);
    assert!(w.topmost());
    w.open_row(v[1].id, ms(600));
    assert!(!w.approving(vec![v[0].id], ms(1200)));
    assert!(!w.topmost() && w.in_hello() && w.at_hello(v[0].id) && !w.at_hello(v[1].id));
    assert_eq!(w.once(v[1].id, ms(1300)), None);
    assert_eq!(w.window(v[1].id, HOUR_LONG, ms(1300)), None);
    assert_eq!(w.time_of(v[1].id, ms(1300)), None);
    assert_eq!(w.deny(v[1].id, ms(1300)), Some((vec![v[1].id], Choice::Deny)));
    w.back(ms(1300));
    assert_eq!(approve(&mut w, ms(2000)), None);
    assert_eq!(w.offered(), 0);
    assert_eq!(w.deny_all(ms(2000)), Some((ids(&v[..2]), Choice::Deny)));
    // A row that arrives now does not raise the prompt, and is not seen behind Hello's.
    assert!(!w.arrive(v[2].clone(), ms(2100)));
    w.seen(&ids(&v), ms(2100));
    assert!(!w.topmost());
    // Done: back in front, deaf again, and the new row has to be seen first.
    w.remove(v[0].id, ms(3000));
    assert!(w.approving(vec![], ms(4000)));
    assert!(w.topmost() && !w.in_hello());
    assert_eq!(w.deny_all(ms(4400)), None);
    w.seen(&ids(&v[1..]), ms(4000));
    assert_eq!(approve(&mut w, ms(4500)), Some(ids(&v[1..])));
}

#[test]
fn closing_denies_every_row_and_hides() {
    let v = good(3);
    let mut w = shown(&v[..2]);
    w.arrive(v[2].clone(), ms(1000));
    // Right after a row appeared, Esc and the X are as deaf as the buttons.
    assert_eq!(w.close(ms(1499)), None);
    assert_eq!(w.close(ms(1500)), Some((ids(&v), Choice::Deny)));
    assert!(!w.visible() && w.rows().is_empty());
    // The broker's closing of them then changes nothing, and the next request shows the prompt afresh.
    w.remove(v[0].id, ms(1502));
    assert!(w.arrive(v[0].clone(), ms(1503)));
    assert_eq!(w.layout(), large(v[0].id));
}

#[test]
fn closing_with_nothing_waiting_does_nothing() {
    let mut w = Waiting::default();
    assert_eq!(w.close(ms(1000)), None);
}

#[test]
fn a_prompt_brought_back_from_minimised_is_deaf_again() {
    let v = good(1);
    let mut w = shown(&v);
    w.reappeared(ms(5000));
    assert_eq!(w.once(v[0].id, ms(5400)), None);
    assert!(w.once(v[0].id, ms(5500)).is_some());
}

#[test]
fn buttons_that_moved_are_deaf_for_a_moment() {
    let v = good(1);
    let mut w = shown(&v);
    w.shifted(ms(1000));
    assert_eq!(w.once(v[0].id, ms(1499)), None);
    assert_eq!(w.once(v[0].id, ms(1500)), Some((vec![v[0].id], Choice::Once)));
}

#[test]
fn while_a_key_job_is_out_only_denying_works() {
    let v = good(2);
    let mut w = shown(&v);
    assert!(w.topmost());
    w.refresh(ms(600));
    assert!(!w.managing(true, ms(600)));
    assert!(w.blocked() && !w.in_hello());
    assert!(!w.topmost(), "never over Hello's prompt");
    assert_eq!(w.approve_ticked(ms(900)), None);
    assert_eq!(w.refresh(ms(900)), 0);
    assert!(w.deny_all(ms(900)).is_some());
    w.open_row(v[0].id, ms(900));
    assert_eq!(w.once(v[0].id, ms(1500)), None);
    assert_eq!(w.window(v[0].id, HOUR_LONG, ms(1500)), None);
    assert_eq!(w.deny(v[0].id, ms(1500)), Some((vec![v[0].id], Choice::Deny)));
    // Its end brings the prompt back, which is then deaf again.
    assert!(w.managing(false, ms(2000)));
    assert!(w.topmost());
    assert_eq!(w.once(v[0].id, ms(2499)), None);
    assert!(w.once(v[0].id, ms(2500)).is_some());
}

#[test]
fn a_key_job_with_nothing_waiting_brings_nothing_back() {
    let mut w = Waiting::default();
    assert!(!w.managing(true, ms(0)));
    assert!(!w.managing(false, ms(10)));
    assert!(!w.managing(false, ms(20)));
}

#[test]
fn any_time_can_be_picked_where_a_window_is_offered() {
    let v = views(&[(0, 0, true), (0, 0, false)]);
    let mut w = one(&v);
    assert_eq!(w.time_of(v[0].id, ms(499)), None);
    assert_eq!(w.time_of(v[0].id, DEAF), Some(HOUR_LONG));
    for time in WindowTime::ALL {
        assert_eq!(w.window(v[0].id, time, DEAF), Some((vec![v[0].id], Choice::Window(time))));
    }
    // A row arrived while the menu was open: the large layout went.
    w.arrive(v[1].clone(), ms(700));
    assert_eq!(w.window(v[0].id, HOUR_LONG, ms(9000)), None);
    w.open_row(v[1].id, ms(9000));
    assert_eq!(w.time_of(v[1].id, ms(9600)), None, "no session, so no time");
    w.back(ms(9600));
    w.managing(true, ms(9600));
    assert_eq!(w.time_of(v[0].id, ms(20_000)), None);
    w.remove(v[0].id, ms(20_000));
    assert_eq!(w.window(v[0].id, HOUR_LONG, ms(30_000)), None);
}

#[test]
fn while_the_vault_is_locked_rows_can_only_be_denied() {
    let v = good(2);
    let mut w = shown(&v);
    assert!(!w.locked());
    w.refresh(ms(600));
    assert_eq!(w.offered(), 2);
    w.set_locked(true, ms(1000));
    let t = ms(2000);
    assert!(w.locked() && w.rows().len() == 2 && w.topmost());
    assert_eq!((w.refresh(t), approve(&mut w, t)), (0, None));
    assert_eq!(w.deny_all(t), Some((ids(&v), Choice::Deny)));
    w.open_row(v[0].id, t);
    let t = ms(3000);
    assert_eq!(w.once(v[0].id, t), None);
    assert_eq!(w.window(v[0].id, HOUR_LONG, t), None);
    assert_eq!(w.time_of(v[0].id, t), None);
    assert_eq!(w.deny(v[0].id, t), Some((vec![v[0].id], Choice::Deny)));
    assert_eq!(w.close(t), Some((ids(&v), Choice::Deny)));
}

#[test]
fn unlocking_does_not_turn_a_click_into_an_approval() {
    let v = good(1);
    let mut w = shown(&v);
    w.set_locked(true, ms(1000));
    w.set_locked(false, ms(5000));
    // The buttons changed under the pointer.
    assert_eq!(w.once(v[0].id, ms(5499)), None);
    assert_eq!(w.once(v[0].id, ms(5500)), Some((vec![v[0].id], Choice::Once)));
    let v = good(2);
    let mut w = shown(&v);
    w.set_locked(true, ms(100));
    w.set_locked(false, ms(200));
    assert_eq!(approve(&mut w, ms(900)), None, "not looked at since it locked");
    // Said again, nothing moves.
    w.set_locked(false, ms(1000));
    assert!(w.deny_all(ms(1001)).is_some());
}

#[test]
fn locking_is_a_change_of_layout_for_denying_too() {
    let v = good(1);
    let mut w = shown(&v);
    w.set_locked(true, ms(1000));
    assert_eq!(w.deny(v[0].id, ms(1499)), None);
    assert!(w.deny(v[0].id, ms(1500)).is_some());
}

#[test]
fn the_prompts_unlock_button_waits_like_the_others() {
    let v = good(1);
    let mut w = Waiting::default();
    w.set_locked(true, ms(0));
    assert!(!w.may_unlock(ms(9000)), "no prompt");
    w.arrive(v[0].clone(), ms(10_000));
    assert!(!w.may_unlock(ms(10_499)));
    assert!(w.may_unlock(ms(10_500)));
    w.managing(true, ms(11_000));
    assert!(!w.may_unlock(ms(12_000)), "Hello is up");
    w.managing(false, ms(12_000));
    w.set_locked(false, ms(13_000));
    assert!(!w.may_unlock(ms(20_000)), "there is nothing to unlock");
}

#[test]
fn a_row_that_is_said_twice_is_listed_once() {
    let v = good(1);
    let mut w = shown(&v);
    assert!(!w.arrive(v[0].clone(), ms(1000)));
    assert_eq!(w.rows().len(), 1);
    // And it is not as new again.
    assert_eq!(w.once(v[0].id, ms(1100)), Some((vec![v[0].id], Choice::Once)));
}

#[test]
fn the_locked_main_window_is_only_the_locked_page() {
    let mut w = Waiting::default();
    w.main.open(ms(0));
    assert_eq!(
        (w.main.page(), w.main.pages()),
        (Page::Allowed, &[Page::Allowed, Page::History, Page::Keys, Page::Phone, Page::About][..])
    );
    for page in [Page::Allowed, Page::History, Page::Keys, Page::Phone] {
        w.set_locked(false, ms(100));
        w.main.select(page, ms(100));
        assert_eq!(w.main.page(), page);
        w.set_locked(true, ms(200));
        assert_eq!(w.main.page(), Page::Locked, "left open on {page:?}");
        w.main.select(page, ms(300));
        assert_eq!(w.main.page(), Page::Locked, "{page:?} while locked");
    }
    assert_eq!(w.main.pages(), [Page::Locked, Page::About]);
    w.main.select(Page::About, ms(350));
    assert_eq!(w.main.page(), Page::About);
    // Locking again always returns to Locked so a waiting unlock is never hidden.
    w.set_locked(false, ms(400));
    assert_eq!(w.main.page(), Page::About);
    w.set_locked(true, ms(450));
    assert_eq!(w.main.page(), Page::Locked);
    w.set_locked(false, ms(500));
    assert_eq!(w.main.page(), Page::Allowed);
}

#[test]
fn the_main_windows_buttons_wait_like_the_others() {
    let mut w = Waiting::default();
    assert!(!w.may_start(ms(0)) && !w.may_lock(ms(0)), "hidden");
    w.main.open(ms(0));
    assert!(!w.may_start(ms(499)) && !w.may_lock(ms(499)));
    assert!(w.may_start(DEAF) && w.may_lock(DEAF));
    // Another page puts other buttons under the pointer.
    w.main.select(Page::Keys, ms(1000));
    assert!(!w.may_start(ms(1499)) && !w.may_lock(ms(1499)));
    w.main.shifted(ms(2000));
    assert!(!w.may_start(ms(2499)));
    // Hello's prompt: nothing that starts another, but the vault can still be locked.
    // Locking and unlocking swap the buttons of the card.
    for (locked, at) in [(true, 2600), (false, 3200)] {
        w.set_locked(locked, ms(at));
        assert!(!w.may_start(ms(at + 499)) && w.may_start(ms(at + 500)));
    }
    w.managing(true, ms(3800));
    assert!(!w.may_start(ms(4400)) && w.may_lock(ms(4400)));
    w.main.close();
    assert!(!w.may_lock(ms(9000)));
    w.main.open(ms(10_000));
    assert!(!w.may_lock(ms(10_499)) && w.may_lock(ms(10_500)));
}

#[test]
fn a_waiting_row_is_denied_from_the_locked_main_window_after_500_ms() {
    let v = good(2);
    let mut w = Waiting::default();
    w.set_locked(true, ms(0));
    w.arrive(v[0].clone(), ms(0));
    assert_eq!(w.deny_listed(v[0].id, ms(9000)), None, "the main window is closed");
    w.main.open(ms(10_000));
    assert_eq!(w.deny_listed(v[0].id, ms(10_499)), None);
    assert_eq!(w.deny_listed(v[0].id, ms(10_500)), Some((vec![v[0].id], Choice::Deny)));
    // A row appearing, or one going, moves the others.
    w.arrive(v[1].clone(), ms(11_000));
    assert_eq!(w.deny_listed(v[0].id, ms(11_499)), None);
    assert!(w.deny_listed(v[0].id, ms(11_500)).is_some());
    w.remove(v[0].id, ms(12_000));
    assert_eq!(w.deny_listed(v[1].id, ms(12_499)), None);
    assert!(w.deny_listed(v[1].id, ms(12_500)).is_some());
    assert_eq!(w.deny_listed(v[0].id, ms(20_000)), None, "gone");
    // Unlocked, the rows are not on the main window.
    w.set_locked(false, ms(30_000));
    assert_eq!(w.deny_listed(v[1].id, ms(40_000)), None);
}

#[test]
fn a_request_leaves_the_main_window_where_it_is() {
    let v = good(1);
    let mut w = Waiting::default();
    w.main.open(ms(0));
    w.main.select(Page::Keys, ms(100));
    w.arrive(v[0].clone(), ms(5000));
    assert!(w.main.visible() && w.main.page() == Page::Keys);
    w.remove(v[0].id, ms(6000));
    assert!(w.main.visible() && !w.visible());
    // Nor does a request open one that is closed.
    let mut w = Waiting::default();
    w.arrive(v[0].clone(), ms(0));
    assert!(!w.main.visible());
}
