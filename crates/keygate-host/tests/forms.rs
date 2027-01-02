//! The forms for adding, changing and removing keys: fields, tickets, what each click and each news does.
mod common;

use std::path::{Path, PathBuf};
use std::time::Duration;

use keygate_core::machine::WindowTime;
use keygate_host::broker::{Did, ImportSource, Job, KeyView, KeysView, Msg, News, RemovedView, ScanView, ServerView};
use keygate_host::forms::*;
use keygate_host::import::{inspect_openssh, openssh_from_seed};
use keygate_host::waiting::DEAF;
use keygate_wire::ipc::Reach;
use zeroize::Zeroizing;

const HOME: &str = r"C:\Users\me";

fn server(name: &str, n: u8) -> ServerView {
    ServerView { name: name.into(), fingerprint: format!("SHA256:{name}"), key: vec![n; 4] }
}

fn view() -> KeysView {
    let key = |n: u8, name: &str, servers: Vec<ServerView>| KeyView {
        key: [n; 32],
        name: name.into(),
        fingerprint: format!("SHA256:k{n}"),
        public_line: format!("ssh-ed25519 AAAA{n} {name}"),
        servers,
        time: if n == 2 { WindowTime::Hours20 } else { WindowTime::Hour },
        end_on_lock: n == 2,
        shared: n == 2,
    };
    KeysView {
        // "gone" has left known_hosts; "tower" is there under another name.
        keys: vec![key(1, "first", vec![]), key(2, "second", vec![server("old-name", 1), server("gone", 9)])],
        removed: vec![RemovedView { file: "x.removed".into(), name: "third".into(), fingerprint: "SHA256:k3".into(), until: 0 }],
        servers: vec![server("tower", 1), server("faye", 2)],
    }
}

fn ms(v: u64) -> Duration {
    Duration::from_millis(v)
}

fn opened(what: Open) -> Forms {
    let mut f = Forms::default();
    assert!(f.open(what, &view(), HOME, ms(0)));
    f
}

fn sheet(f: &Forms) -> &Sheet {
    f.sheet().expect("a form is open")
}

fn job(msg: Option<Msg>) -> (u64, Job) {
    match msg {
        Some(Msg::Manage { ticket, job }) => (ticket, job),
        _ => panic!("no job"),
    }
}

fn done(did: Did, key: u8, file: Option<&str>) -> News {
    News::Done { did, key: [key; 32], file: file.map(PathBuf::from) }
}

/// A new key's form, sent and waiting for Hello.
fn sent() -> (Forms, u64) {
    let mut f = opened(Open::New);
    f.set_name("first");
    let (ticket, _) = job(f.submit(DEAF));
    assert!(f.news(ticket, News::Waiting, &view(), DEAF));
    (f, ticket)
}

#[test]
fn a_new_key_form_starts_empty() {
    let f = opened(Open::New);
    let s = sheet(&f);
    assert_eq!(s.kind, Kind::New);
    assert!(s.name.is_empty() && !s.end_on_lock && !s.backup);
    assert_eq!(
        s.servers.iter().map(|t| (t.server.name.as_str(), t.ticked)).collect::<Vec<_>>(),
        [("tower", false), ("faye", false)]
    );
    assert!(!f.hello() && f.editable());
}

#[test]
fn only_one_form_at_a_time_and_only_for_what_is_there() {
    let mut f = opened(Open::New);
    f.set_name("typed");
    assert!(!f.open(Open::Import, &view(), HOME, ms(9)));
    assert_eq!((sheet(&f).kind, sheet(&f).name.as_str()), (Kind::New, "typed"));
    for what in [Open::Edit([7; 32]), Open::Remove([7; 32]), Open::Restore("no".into())] {
        assert!(!Forms::default().open(what, &view(), HOME, ms(0)));
    }
}

#[test]
fn the_action_button_is_deaf_for_500_ms() {
    for what in [Open::New, Open::Remove([1; 32]), Open::Restore("x.removed".into())] {
        let mut f = opened(what);
        f.set_name("n");
        assert!(f.submit(ms(499)).is_none());
        assert!(!f.busy());
        assert!(f.submit(DEAF).is_some());
    }
}

#[test]
fn the_form_becomes_the_job_with_counting_tickets() {
    let mut f = opened(Open::New);
    f.set_name("laptop");
    f.tick(1, true);
    f.set_lock(true);
    let (ticket, got) = job(f.submit(DEAF));
    assert_eq!(ticket, 1);
    let form = keygate_host::broker::Form {
        name: "laptop".into(),
        time: WindowTime::Hour,
        end_on_lock: true,
        shared: false,
        servers: vec![vec![2; 4]],
    };
    assert_eq!(got, Job::New { form, backup: None });
    // Once sent, nothing is sent twice.
    assert!(f.busy() && !f.editable() && f.submit(ms(900)).is_none());
    assert_eq!(f.cancel(), Cancel::Send(1));
    f.news(1, News::Failed("no".into()), &view(), ms(900));
    assert_eq!(job(f.submit(ms(900))).0, 2);
}

#[test]
fn the_backup_path_follows_the_name_until_it_is_edited() {
    let mut f = opened(Open::New);
    f.set_backup(true);
    assert_eq!(sheet(&f).path, r"C:\Users\me\Downloads\key.key");
    f.set_name("my/key");
    assert_eq!(sheet(&f).path, r"C:\Users\me\Downloads\my-key.key");
    // The window writes back what it was told to show; that is not an edit.
    let shown = sheet(&f).path.clone();
    f.set_path(&shown);
    f.set_name("other");
    assert_eq!(sheet(&f).path, r"C:\Users\me\Downloads\other.key");
    f.set_path(r"D:\a.key");
    f.set_name("third");
    assert_eq!(sheet(&f).path, r"D:\a.key");
    let (_, got) = job(f.submit(DEAF));
    assert!(matches!(got, Job::New { backup: Some(p), .. } if p == std::path::Path::new(r"D:\a.key")));
}

#[test]
fn file_names_are_made_safe() {
    for (name, safe) in [
        ("plain name", "plain name"),
        (r#"a<b>c:d"e/f\g|h?i*j"#, "a-b-c-d-e-f-g-h-i-j"),
        ("tab\there", "tab-here"),
        ("  dots... . ", "dots"),
        ("...", "key"),
        ("", "key"),
        ("CON", "_CON"),
        ("nul", "_nul"),
        ("com1.old", "_com1.old"),
        ("LPT9 ", "_LPT9"),
        ("aux .x", "_aux .x"),
        ("console", "console"),
        ("COM10", "COM10"),
    ] {
        assert_eq!(file_name(name), safe, "{name:?}");
    }
    assert_eq!(file_name(&"x".repeat(300)).chars().count(), 60);
    assert_eq!(file_name(&format!("{}. .y", "x".repeat(58))), "x".repeat(58));
}

#[test]
fn a_pasted_path_loses_its_quotes() {
    for (typed, meant) in
        [(r#""C:\a b\key""#, r"C:\a b\key"), (r#"  "C:\k"  "#, r"C:\k"), (r"C:\k", r"C:\k"), (r#"""#, r#"""#), ("", "")]
    {
        assert_eq!(clean_path(typed), meant, "{typed:?}");
    }
}

#[test]
fn a_path_has_to_be_complete() {
    let mut f = opened(Open::Import);
    f.set_name("n");
    for path in ["", "key", r"Downloads\key", r"\key", "C:key"] {
        f.set_path(path);
        assert!(f.submit(DEAF).is_none(), "{path:?}");
        assert!(matches!(sheet(&f).note, Note::Error(_)), "{path:?}");
    }
    f.set_path(r#""\\nas\share\key""#);
    let (_, got) = job(f.submit(DEAF));
    assert!(
        matches!(got, Job::Import { source: ImportSource::File(file), .. } if file == std::path::Path::new(r"\\nas\share\key"))
    );
}

#[test]
fn editing_shows_the_keys_own_servers_ticked_by_host_key() {
    let mut f = opened(Open::Edit([2; 32]));
    let s = sheet(&f);
    assert_eq!((s.kind, s.name.as_str(), s.end_on_lock), (Kind::Edit, "second", true));
    let shown: Vec<_> = s.servers.iter().map(|t| (t.server.name.as_str(), t.ticked)).collect();
    assert_eq!(shown, [("tower", true), ("faye", false), ("gone", true)]);
    f.tick(1, true);
    let (_, got) = job(f.submit(DEAF));
    let Job::Edit { key, form } = got else { panic!() };
    assert_eq!(key, [2; 32]);
    assert_eq!(form.servers, [vec![1; 4], vec![2; 4], vec![9; 4]]);
}

#[test]
fn sharing_is_kept_on_edit_and_needs_a_ticked_server() {
    let mut f = opened(Open::Edit([2; 32]));
    assert!(sheet(&f).shared && sheet(&f).shareable());
    for at in [0, 2] {
        f.tick(at, false);
    }
    assert!(!sheet(&f).shareable());
    let Job::Edit { form, .. } = job(f.submit(DEAF)).1 else { panic!() };
    assert!(!form.shared && form.servers.is_empty());

    let mut f = opened(Open::Edit([1; 32]));
    assert!(!sheet(&f).shared && !sheet(&f).shareable());
    f.tick(0, true);
    f.set_shared(true);
    let Job::Edit { form, .. } = job(f.submit(DEAF)).1 else { panic!() };
    assert!(form.shared);
}

#[test]
fn remove_and_restore() {
    let mut f = opened(Open::Remove([1; 32]));
    assert_eq!(sheet(&f).name, "first");
    let (ticket, got) = job(f.submit(DEAF));
    assert_eq!(got, Job::Remove { key: [1; 32] });
    f.news(ticket, News::Waiting, &view(), DEAF);
    f.news(ticket, done(Did::Removed, 1, None), &view(), DEAF);
    assert!(f.sheet().is_none() && !f.hello());

    let mut f = opened(Open::Restore("x.removed".into()));
    assert_eq!(sheet(&f).name, "third");
    let (ticket, got) = job(f.submit(DEAF));
    assert_eq!(got, Job::Restore { file: "x.removed".into() });
    f.news(ticket, done(Did::Restored, 3, None), &view(), DEAF);
    assert!(f.sheet().is_none());
}

#[test]
fn while_hello_is_asked_only_cancel_works() {
    let (mut f, ticket) = sent();
    assert!(f.hello() && !f.editable());
    assert_eq!(sheet(&f).note, Note::Waiting);
    f.set_name("changed");
    f.set_lock(true);
    f.set_backup(true);
    f.tick(0, true);
    assert!(!f.browse());
    let s = sheet(&f);
    assert!(s.name == "first" && !s.end_on_lock && !s.backup && !s.servers[0].ticked);
    // Cancel, Esc and the X ask for the end and wait for it.
    assert_eq!(f.cancel(), Cancel::Send(ticket));
    assert!(f.sheet().is_some() && f.hello());
}

#[test]
fn a_failure_leaves_the_form_as_it_was() {
    let (mut f, ticket) = sent();
    f.news(ticket, News::Failed("Windows Hello was cancelled.".into()), &view(), ms(900));
    assert!(!f.hello() && f.editable());
    let s = sheet(&f);
    assert_eq!((s.kind, s.name.as_str()), (Kind::New, "first"));
    assert_eq!(s.note, Note::Error("Windows Hello was cancelled.".into()));
    assert_eq!(f.cancel(), Cancel::Closed);
    assert!(f.sheet().is_none());
}

#[test]
fn news_for_another_ticket_is_ignored() {
    let (mut f, ticket) = sent();
    assert!(!f.news(ticket + 1, done(Did::Created, 1, None), &view(), DEAF));
    assert!(!f.news(ticket - 1, News::Failed("x".into()), &view(), DEAF));
    assert_eq!((sheet(&f).kind, f.hello()), (Kind::New, true));
    assert!(!Forms::default().news(1, News::Waiting, &view(), DEAF));
}

#[test]
fn a_key_that_was_made_although_cancelled_shows_its_backup() {
    let (mut f, ticket) = sent();
    f.cancel();
    f.news(ticket, done(Did::Created, 1, Some(r"C:\b.key")), &view(), ms(1000));
    let s = sheet(&f);
    assert_eq!(s.kind, Kind::Result);
    let o = s.outcome.as_ref().unwrap();
    assert_eq!((o.did, o.public_line.as_str()), (Did::Created, "ssh-ed25519 AAAA1 first"));
    assert_eq!(o.file, Some(PathBuf::from(r"C:\b.key")));
    assert!(!f.hello() && !f.busy());
}

#[test]
fn the_file_is_deleted_from_the_result() {
    let (mut f, ticket) = sent();
    f.news(ticket, done(Did::Created, 1, Some(r"C:\b.key")), &view(), ms(1000));
    assert!(f.submit(ms(9000)).is_none(), "the result has no action");
    assert!(f.delete_file(ms(1499)).is_none(), "deaf when the page appears");
    // First click arms inline confirmation and restarts the 500 ms tap-delay guard.
    assert!(f.delete_file(ms(1500)).is_none());
    assert!(sheet(&f).outcome.as_ref().unwrap().confirm_delete);
    assert!(f.delete_file(ms(1999)).is_none(), "deaf after arming confirm");
    let Some(Msg::DeleteFile { ticket: second, key, file }) = f.delete_file(ms(2000)) else { panic!() };
    assert_eq!((second, key, file), (ticket + 1, [1; 32], PathBuf::from(r"C:\b.key")));
    assert!(f.delete_file(ms(2600)).is_none());
    f.news(second, News::Failed("Could not.".into()), &view(), ms(2600));
    assert_eq!(sheet(&f).note, Note::Error("Could not.".into()));
    assert!(!sheet(&f).outcome.as_ref().unwrap().confirm_delete);
    assert!(f.delete_file(ms(3100)).is_none());
    assert!(sheet(&f).outcome.as_ref().unwrap().confirm_delete);
    let Some(Msg::DeleteFile { ticket: third, .. }) = f.delete_file(ms(3600)) else { panic!() };
    f.news(third, done(Did::FileDeleted, 1, None), &view(), ms(3600));
    assert!(sheet(&f).outcome.as_ref().unwrap().deleted);
    assert_eq!(sheet(&f).note, Note::Deleted);
    assert!(f.delete_file(ms(9000)).is_none());
    assert_eq!(f.cancel(), Cancel::Closed);
}

#[test]
fn disable_phone_unlock_form_confirms_and_submits_job() {
    let mut f = Forms::default();
    f.lock(true);
    assert!(f.open(Open::DisablePhoneUnlock { name: "Pixel".into() }, &view(), HOME, ms(0)));
    assert_eq!(sheet(&f).kind, Kind::DisablePhoneUnlock);
    assert!(f.submit(ms(499)).is_none());
    let (_, got) = job(f.submit(DEAF));
    assert_eq!(got, Job::DisablePhoneUnlock);
}

#[test]
fn browsing_holds_the_inputs_and_fills_the_path() {
    let mut f = opened(Open::Import);
    f.set_name("n");
    assert!(f.browse());
    assert!(!f.editable() && !f.busy());
    assert!(!f.browse() && f.submit(DEAF).is_none());
    f.picked(None);
    assert!(f.editable() && sheet(&f).path.is_empty());
    f.browse();
    f.picked(Some(r"C:\k".into()));
    assert_eq!(sheet(&f).path, r"C:\k");
    f.browse();
    assert_eq!(f.cancel(), Cancel::Closed);
    f.picked(Some(r"C:\late".into()));
    assert!(f.sheet().is_none());
}

#[test]
fn copied_shows_for_two_seconds_on_the_one_key() {
    let mut c = Copied::default();
    assert!(!c.shows([1; 32], ms(0)));
    c.set([1; 32], ms(100));
    assert!(c.shows([1; 32], ms(2099)));
    assert!(!c.shows([2; 32], ms(200)));
    assert!(!c.shows([1; 32], ms(2100)));
}

#[test]
fn the_default_time_starts_at_an_hour_or_the_keys_own() {
    let mut f = opened(Open::New);
    assert_eq!(sheet(&f).time, WindowTime::Hour);
    f.set_name("a");
    f.set_time(WindowTime::Hours20);
    let (_, Job::New { form, .. }) = job(f.submit(DEAF)) else { panic!("not a new key") };
    assert_eq!(form.time, WindowTime::Hours20);
    // Not while the job is out.
    f.set_time(WindowTime::Hour);
    assert_eq!(sheet(&f).time, WindowTime::Hours20);
    assert_eq!(sheet(&opened(Open::Edit([2; 32]))).time, WindowTime::Hours20);
}

fn pair(offer: u64) -> Open {
    Open::Pair { offer, name: "Pixel".into(), code: "ABCD-EFGH-JKLM".into() }
}

#[test]
fn a_pairing_is_confirmed_like_any_job() {
    let mut f = opened(pair(3));
    assert_eq!(sheet(&f).kind, Kind::Pair);
    assert_eq!((sheet(&f).name.as_str(), sheet(&f).code.as_str()), ("Pixel", "ABCD-EFGH-JKLM"));
    assert!(f.submit(ms(499)).is_none(), "Confirm is deaf like the other buttons");
    let (ticket, job) = job(f.submit(DEAF));
    assert_eq!(job, Job::Pair { offer: 3 });
    assert!(f.news(ticket, News::Waiting, &view(), DEAF) && f.hello());
    assert!(f.news(ticket, News::Ok, &view(), DEAF));
    assert!(f.sheet().is_none());
}

#[test]
fn a_pairing_that_is_not_confirmed_is_refused() {
    let mut f = opened(pair(3));
    assert_eq!(f.cancel(), Cancel::Refuse(3));
    assert!(f.sheet().is_none());

    // While Hello is up, Cancel stops the job instead.
    let mut f = opened(pair(4));
    let (ticket, _) = job(f.submit(DEAF));
    assert_eq!(f.cancel(), Cancel::Send(ticket));
}

#[test]
fn a_pairing_that_ran_out_says_so_and_makes_room_for_the_next() {
    let mut f = opened(pair(3));
    assert!(!f.open(pair(4), &view(), HOME, DEAF));
    f.offer_gone();
    assert!(matches!(&sheet(&f).note, Note::Error(why) if why.contains("ended")));
    assert!(f.open(pair(4), &view(), HOME, DEAF));
    assert_eq!(sheet(&f).code, "ABCD-EFGH-JKLM");
    // Another form is not disturbed.
    let mut f = opened(Open::New);
    f.offer_gone();
    assert_eq!(sheet(&f).note, Note::None);
}

fn scan_view(qr: &str) -> ScanView {
    ScanView { qr: Some(qr.into()), reach: Some(Reach::Ready), ..ScanView::starting() }
}

#[test]
fn the_qr_code_shows_as_the_bridge_reports_and_closing_it_ends_the_pairing() {
    let mut f = opened(Open::Scan);
    assert_eq!((sheet(&f).kind, sheet(&f).scan.clone()), (Kind::Scan, ScanView::starting()));
    assert!(f.submit(DEAF).is_none(), "there is nothing to confirm");
    f.scan(Some(scan_view("code")));
    assert_eq!(sheet(&f).scan, scan_view("code"));
    assert_eq!(f.cancel(), Cancel::StopPairing);
    assert!(f.sheet().is_none());
}

#[test]
fn a_new_pairing_starts_unless_a_form_is_still_in_use() {
    assert!(Forms::default().room_to_pair());
    let mut f = opened(Open::Scan);
    assert!(!f.room_to_pair(), "a code is out");
    f.scan(None);
    assert!(f.room_to_pair(), "it ran out");
    let mut f = opened(pair(3));
    assert!(!f.room_to_pair());
    f.offer_gone();
    assert!(f.room_to_pair());
    assert!(!opened(Open::New).room_to_pair());
}

#[test]
fn a_code_that_no_longer_counts_is_taken_away_and_the_next_can_be_shown() {
    let mut f = opened(Open::Scan);
    f.scan(Some(scan_view("code")));
    f.scan(None);
    assert_eq!(sheet(&f).scan.qr, None);
    assert!(matches!(&sheet(&f).note, Note::Error(why) if why.contains("ended")));
    assert!(f.open(Open::Scan, &view(), HOME, DEAF));
    assert_eq!(sheet(&f).note, Note::None);
}

#[test]
fn the_confirmation_takes_the_qr_codes_place() {
    let mut f = opened(Open::Scan);
    f.scan(Some(scan_view("code")));
    assert!(f.open(pair(1), &view(), HOME, DEAF));
    assert_eq!(sheet(&f).kind, Kind::Pair);
    // The broker says that the code is gone only afterwards.
    f.scan(None);
    assert_eq!(sheet(&f).note, Note::None);
    // Any other form is in the way of both.
    let mut f = opened(Open::New);
    assert!(!f.open(Open::Scan, &view(), HOME, DEAF));
}

#[test]
fn removing_the_phone_asks_first_and_shows_what_could_not_be_done() {
    let mut f = opened(Open::Unpair { name: "Pixel".into() });
    assert_eq!((sheet(&f).kind, sheet(&f).name.as_str()), (Kind::Unpair, "Pixel"));
    let (ticket, job) = job(f.submit(DEAF));
    assert_eq!(job, Job::Unpair);
    assert!(f.news(ticket, News::Warning("The file stayed.".into()), &view(), DEAF));
    assert_eq!(sheet(&f).note, Note::Error("The file stayed.".into()));
    assert!(!f.busy());
    assert_eq!(f.cancel(), Cancel::Closed);
}

#[test]
fn a_locked_vault_closes_the_forms_about_keys_and_pairing_and_opens_none() {
    let edits =
        [Open::New, Open::Import, Open::Restore("x.removed".into()), Open::Edit([1; 32]), Open::Remove([1; 32]), Open::Scan];
    for open in edits {
        let mut f = opened(open.clone());
        f.lock(true);
        assert!(f.sheet().is_none(), "{open:?} stays");
        assert!(!f.open(open.clone(), &view(), HOME, ms(0)), "{open:?} opens");
        f.lock(false);
        assert!(f.open(open, &view(), HOME, ms(0)));
    }

    // Removing the phone works on a locked vault.
    let mut f = opened(Open::Unpair { name: "Pixel".into() });
    f.lock(true);
    assert_eq!(sheet(&f).kind, Kind::Unpair);
    let (ticket, _) = job(f.submit(DEAF));
    assert!(f.news(ticket, News::Warning("The file stayed.".into()), &view(), DEAF));
    assert_eq!(sheet(&f).note, Note::Error("The file stayed.".into()));
    f.cancel();
    assert!(f.open(Open::Unpair { name: "Pixel".into() }, &view(), HOME, ms(0)));
}

#[test]
fn a_form_whose_job_is_out_goes_at_the_brokers_word_and_what_was_done_stays_shown() {
    let (mut f, ticket) = sent();
    f.lock(true);
    assert!(f.busy(), "the broker has not said what became of it");
    f.news(ticket, News::Failed("The vault is locked.".into()), &view(), DEAF);
    assert!(f.sheet().is_none() || !f.busy());
    f.lock(true);
    assert!(f.sheet().is_none(), "a form about a key stayed");

    let (mut f, ticket) = sent();
    f.news(ticket, done(Did::Created, 1, None), &view(), DEAF);
    f.lock(true);
    assert!(f.sheet().is_some(), "the public line is public, and was just asked for");
}

#[test]
fn unix_home_uses_forward_slashes_and_accepts_unix_absolute_paths() {
    let mut f = Forms::default();
    assert!(f.open(Open::New, &view(), "/home/me", ms(0)));
    f.set_backup(true);
    assert_eq!(sheet(&f).path, "/home/me/Downloads/key.key");
    f.set_name("work");
    assert_eq!(sheet(&f).path, "/home/me/Downloads/work.key");
    let Some(Msg::Manage { job: Job::New { backup: Some(p), .. }, .. }) = f.submit(DEAF) else { panic!() };
    assert_eq!(p, std::path::Path::new("/home/me/Downloads/work.key"));

    let mut f = Forms::default();
    assert!(f.open(Open::Import, &view(), "/home/me", ms(0)));
    f.set_name("k");
    for bad in ["", "key", "Downloads/key", "/"] {
        f.set_path(bad);
        assert!(f.submit(DEAF).is_none(), "accepted {bad:?}");
    }
    f.set_path("/home/me/.ssh/id_ed25519");
    assert!(matches!(f.submit(DEAF), Some(Msg::Manage { job: Job::Import { .. }, .. })));
}

/// `ssh-keygen -N 'correct horse'`.
const LOCKED: &str = include_str!("common/locked.key");

fn pem(seed: u8, comment: &str) -> Zeroizing<String> {
    openssh_from_seed(&[seed; 32], comment).unwrap()
}

fn typed(text: &str) -> Zeroizing<String> {
    Zeroizing::new(text.to_owned())
}

/// A home folder with these files in `.ssh`.
fn home(name: &str, files: &[(&str, &str)]) -> PathBuf {
    let home = std::env::temp_dir().join(format!("keygate-forms-{name}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&home);
    std::fs::create_dir_all(home.join(".ssh")).unwrap();
    for (file, text) in files {
        std::fs::write(home.join(".ssh").join(file), text).unwrap();
    }
    home
}

fn importing(home: &Path) -> Forms {
    let mut f = Forms::default();
    assert!(f.open(Open::Import, &view(), home.to_str().unwrap(), ms(0)));
    f
}

fn note(f: &Forms) -> &str {
    match &sheet(f).note {
        Note::Error(why) => why,
        other => panic!("{other:?}"),
    }
}

#[test]
fn a_pasted_key_is_sent_once_and_the_result_says_where_it_came_from() {
    let mut f = opened(Open::Import);
    f.set_path(r"C:\keys\old");
    let key = pem(7, "work laptop");
    f.set_pasted(key.clone(), Some("history is on".into()));
    let s = sheet(&f);
    assert_eq!((s.name.as_str(), s.path.as_str(), s.encrypted), ("work laptop", "", false));
    assert_eq!(s.pasted_fingerprint, Some(inspect_openssh(&key).unwrap().fingerprint));
    assert!(!format!("{s:?}").contains(key.lines().nth(1).unwrap()), "the key shows in Debug");

    let (ticket, got) = job(f.submit(DEAF));
    let Job::Import { source: ImportSource::Pasted(sent), passphrase: None, .. } = got else { panic!("{got:?}") };
    assert_eq!(sent.0, key);

    f.news(ticket, done(Did::Imported, 1, None), &view(), DEAF);
    assert!(sheet(&f).pasted.is_none() && sheet(&f).pasted_fingerprint.is_none());
    let outcome = sheet(&f).outcome.as_ref().unwrap();
    assert!(outcome.imported_from_clipboard && outcome.file.is_none());
    assert_eq!(sheet(&f).clipboard_warning.as_deref(), Some("history is on"));
    assert!(f.delete_file(DEAF * 3).is_none());
}

#[test]
fn an_encrypted_key_needs_its_passphrase_which_goes_with_the_job() {
    let mut f = opened(Open::Import);
    f.set_pasted(typed(LOCKED), None);
    assert!(sheet(&f).encrypted && sheet(&f).name.is_empty());
    // Nothing is sent, so the paste is not lost, while something is missing.
    assert!(f.submit(DEAF).is_none());
    assert_eq!(note(&f), "Enter the key's passphrase.");
    f.set_passphrase(typed("correct horse"));
    assert!(f.submit(DEAF).is_none());
    assert_eq!(note(&f), "Give the key a name.");
    assert!(sheet(&f).pasted.is_some());
    assert!(!format!("{:?}", sheet(&f)).contains("correct horse"));

    f.set_name("locked");
    let (ticket, got) = job(f.submit(DEAF));
    let Job::Import { passphrase: Some(passphrase), .. } = got else { panic!("{got:?}") };
    assert_eq!(passphrase.0.as_str(), "correct horse");
    assert!(sheet(&f).passphrase.0.is_empty() && sheet(&f).pasted.is_some());

    f.news(ticket, News::Failed("The passphrase is wrong.".into()), &view(), DEAF);
    assert_eq!(note(&f), "The passphrase is wrong.");
    assert!(sheet(&f).pasted.is_some() && sheet(&f).encrypted);
}

#[test]
fn a_paste_that_cannot_be_imported_says_why_and_is_not_kept() {
    let had = pem(7, "had");
    let mut view = view();
    view.keys[0].key = inspect_openssh(&had).unwrap().public;
    let mut f = Forms::default();
    assert!(f.open(Open::Import, &view, HOME, ms(0)));
    let ecdsa = "-----BEGIN OPENSSH PRIVATE KEY-----\nnot one\n-----END OPENSSH PRIVATE KEY-----\n";
    for (text, why) in [
        (typed("hello"), "The clipboard has no OpenSSH private key."),
        (typed(ecdsa), "The clipboard has no OpenSSH private key."),
        (had, "Keygate already has this key."),
    ] {
        f.set_pasted(text, None);
        assert_eq!(note(&f), why);
        assert!(sheet(&f).pasted.is_none());
    }
}

#[test]
fn choosing_a_file_or_clearing_wipes_the_paste_and_the_passphrase() {
    let mut f = opened(Open::Import);
    let wiped = |f: &Forms| {
        let s = sheet(f);
        assert!(s.pasted.is_none() && s.pasted_fingerprint.is_none() && s.clipboard_warning.is_none());
        assert!(!s.encrypted && s.passphrase.0.is_empty());
    };
    let paste = |f: &mut Forms| {
        f.set_pasted(typed(LOCKED), Some("on".into()));
        f.set_passphrase(typed("pw"));
    };
    paste(&mut f);
    f.clear_pasted();
    wiped(&f);
    paste(&mut f);
    f.set_path(r"C:\keys\other");
    wiped(&f);
    paste(&mut f);
    assert!(f.browse());
    f.picked(Some(r"C:\keys\third".into()));
    wiped(&f);
}

#[test]
fn the_name_comes_from_the_comment_or_the_file_until_one_is_typed() {
    let home = home("name", &[("plain", &pem(7, "work laptop")), ("id_locked.key", LOCKED)]);
    let file = |name: &str| home.join(".ssh").join(name).to_str().unwrap().to_owned();
    let mut f = importing(&home);
    f.set_path(&file("plain"));
    assert_eq!((sheet(&f).name.as_str(), sheet(&f).encrypted), ("work laptop", false));
    // The window writes back what it was told to show; that is not typing.
    f.set_name("work laptop");
    f.set_path(&file("id_locked.key"));
    assert_eq!((sheet(&f).name.as_str(), sheet(&f).encrypted), ("id_locked", true));
    f.set_name("mine");
    f.set_path(&file("plain"));
    assert_eq!(sheet(&f).name, "mine");
    f.set_name("");
    assert!(f.browse());
    f.picked(Some(file("id_locked.key")));
    assert_eq!((sheet(&f).name.as_str(), sheet(&f).encrypted), ("id_locked", true));
    std::fs::remove_dir_all(home).unwrap();
}

#[test]
fn keys_in_the_ssh_folder_are_offered_and_another_can_follow() {
    let (first, second) = (pem(7, "first key"), pem(8, "second key"));
    let home = home("offer", &[("a", &first), ("b", &second)]);
    let mut f = importing(&home);
    assert_eq!(sheet(&f).ssh_keys.iter().map(|k| k.file_name.as_str()).collect::<Vec<_>>(), ["a", "b"]);
    f.pick_ssh(1);
    assert_eq!(sheet(&f).path, home.join(".ssh").join("b").to_str().unwrap());
    assert_eq!(sheet(&f).name, "second key");

    // Only after an import.
    f.import_another(&view(), &home);
    assert_eq!(sheet(&f).name, "second key");

    let (ticket, _) = job(f.submit(DEAF));
    let mut after = view();
    after.keys[0].key = inspect_openssh(&second).unwrap().public;
    f.news(ticket, done(Did::Imported, 1, Some("b")), &after, DEAF);
    assert!(!sheet(&f).outcome.as_ref().unwrap().imported_from_clipboard);
    f.import_another(&after, &home);
    let s = sheet(&f);
    assert_eq!((s.kind, s.name.as_str(), s.path.as_str()), (Kind::Import, "", ""));
    assert_eq!(s.ssh_keys.iter().map(|k| k.file_name.as_str()).collect::<Vec<_>>(), ["a"]);
    std::fs::remove_dir_all(home).unwrap();
}
