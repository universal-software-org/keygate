//! Adding, changing and removing keys while keygate runs.
mod common;

use std::fs;
use std::path::PathBuf;
use std::time::Duration;

use common::wire::{blob, signing_key};
use common::*;
use keygate_core::agent::{KeyId, failure, identities};
use keygate_core::machine::WindowTime;
use keygate_host::broker::*;
use keygate_host::files::{self, KEEP_REMOVED};
use keygate_host::import::{Secret, inspect_openssh, openssh_from_seed, seed_from_openssh};
use keygate_host::store::hello_message;
use keygate_host::text::NOT_SHARED;

/// Keys 0 and 1 in a folder of their own.
struct Keys {
    rig: Rig,
    top: PathBuf,
    dir: PathBuf,
    ticket: u64,
}

impl Drop for Keys {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.top);
    }
}

fn public(k: u8) -> [u8; 32] {
    user_key(k).verifying_key().to_bytes()
}

fn host(n: u8) -> Vec<u8> {
    blob(&signing_key(n))
}

fn form(name: &str, servers: &[u8]) -> Form {
    let servers = servers.iter().map(|&n| host(n)).collect();
    Form { name: name.into(), time: WindowTime::Hour, end_on_lock: false, shared: false, servers }
}

fn secret(text: &str) -> Secret {
    Secret(zeroize::Zeroizing::new(text.to_owned()))
}

fn import(form: Form, source: ImportSource, passphrase: Option<&str>) -> Job {
    Job::Import { form, source, passphrase: passphrase.map(secret) }
}

fn cancelled() -> Option<HelloResult> {
    Some(Err(HelloError::Cancelled))
}

impl Keys {
    fn new(name: &str) -> Keys {
        let top = std::env::temp_dir().join(format!("keygate-keys-{name}-{}", std::process::id()));
        let _ = fs::remove_dir_all(&top);
        let dir = top.join("store");
        (0..2).for_each(|k| files::save(&dir, &record(k)).unwrap());
        let mut keys = Keys { rig: Rig::new(), top, dir, ticket: 0 };
        keys.restart();
        keys
    }
    fn restart(&mut self) {
        let fake = Fake::default();
        fake.0.lock().unwrap().known_hosts = Some(known_host("tower,10.0.0.2", 21) + &known_host("faye", 22));
        self.rig = Rig::in_folder(fake, self.dir.clone(), files::load(&self.dir).unwrap().0).unlocked();
    }
    fn start(&mut self, job: Job) {
        self.ticket += 1;
        self.rig.send(Msg::Manage { ticket: self.ticket, job });
    }
    fn last(&self) -> News {
        let (ticket, news) = self.rig.world(|w| w.news.last().cloned()).expect("no news");
        assert_eq!(ticket, self.ticket);
        news
    }
    /// Starts the job, which must ask Hello, and approves it.
    fn done(&mut self, job: Job) -> (Did, [u8; 32], Option<PathBuf>) {
        self.start(job);
        assert_eq!(self.last(), News::Waiting);
        self.rig.answer(None);
        match self.last() {
            News::Done { did, key, file } => (did, key, file),
            other => panic!("{other:?}"),
        }
    }
    /// Starts the job, which must fail without asking Hello.
    fn refused(&mut self, job: Job) -> String {
        let asked = self.asked();
        self.start(job);
        assert_eq!(self.asked(), asked, "asked Hello for nothing");
        self.failed()
    }
    fn failed(&self) -> String {
        match self.last() {
            News::Failed(why) => why,
            other => panic!("{other:?}"),
        }
    }
    fn asked(&self) -> usize {
        self.rig.world(|w| w.asked.len())
    }
    fn view(&self) -> KeysView {
        self.rig.world(|w| w.keys.clone())
    }
    fn names(&self) -> Vec<String> {
        let mut names: Vec<_> = self.view().keys.into_iter().map(|k| k.name).collect();
        names.sort();
        names
    }
    /// What `ssh-add -l` would get.
    fn listed(&self) -> Vec<u8> {
        self.rig.broker.identities().lock().unwrap().clone()
    }
    fn files(&self) -> Vec<String> {
        let mut names: Vec<_> = fs::read_dir(&self.dir).unwrap().map(|e| e.unwrap().file_name().into_string().unwrap()).collect();
        names.sort();
        names
    }
    fn shared(&self, k: u8) -> bool {
        self.view().keys.iter().find(|v| v.key == public(k)).unwrap().shared
    }
    fn window(&mut self, k: u8) {
        let answer = self.rig.sign(1, login(k, k, 1), Some(tag(k, 1, WALL)));
        self.rig.click(Choice::Window(HOUR_LONG));
        self.rig.answer(None);
        assert!(signed(&answer.try_recv().unwrap(), &login(k, k, 1)));
    }
}

#[test]
fn the_view_shows_keys_and_known_servers() {
    let mut t = Keys::new("view");
    let view = t.view();
    assert_eq!(view.keys.len(), 2);
    let key = view.keys.iter().find(|k| k.name == "key 1").unwrap();
    assert!(key.public_line.starts_with("ssh-ed25519 AAAAC3") && key.public_line.ends_with(" key 1"));
    assert_eq!((key.key, key.end_on_lock, key.servers.len()), (public(1), false, 1));
    assert_eq!((key.servers[0].name.as_str(), &key.servers[0].key), ("server1, tower, 10.0.0.2", &host(21)));
    assert_eq!(view.servers.iter().map(|s| s.name.as_str()).collect::<Vec<_>>(), ["tower, 10.0.0.2", "faye"]);
    assert!(view.servers[1].fingerprint.starts_with("SHA256:") && view.removed.is_empty());
    // A server that ssh met since.
    t.rig.world(|w| w.known_hosts = Some(known_host("new", 23)));
    t.rig.send(Msg::Refresh);
    assert_eq!(t.view().servers.len(), 1);
}

#[test]
fn a_new_key_works_at_once_and_after_a_restart() {
    let mut t = Keys::new("new");
    let backup = t.top.join("backup");
    let (did, key, file) = t.done(Job::New { form: form("  tower\u{202e} key ", &[21]), backup: Some(backup.clone()) });
    assert_eq!((did, file.as_ref()), (Did::Created, Some(&backup)));
    assert_eq!(t.names(), ["key 0", "key 1", "tower key"]);
    let made = files::read(&files::key_path(&t.dir, &key)).unwrap();
    assert_eq!((made.settings.time, made.settings.pinned[0].name.as_str()), (WindowTime::Hour, "tower"));
    let seed = seed_from_openssh(&fs::read_to_string(&backup).unwrap()).unwrap();
    assert_eq!(ed25519_dalek::SigningKey::from_bytes(&seed).verifying_key().to_bytes(), key);
    let id = key_id(&key);
    assert!(t.listed().windows(id.blob().len()).any(|w| w == id.blob()));
    assert_eq!(t.rig.results(), ["key created"]);
    assert_eq!(t.rig.broker.retained(), 0);
    t.restart();
    assert_eq!(t.names(), ["key 0", "key 1", "tower key"]);

    // Its backup goes only while keygate's own file is in order, and only if it is that key.
    let delete = |key, file: &PathBuf| Msg::DeleteFile { ticket: 0, key, file: file.clone() };
    let own = files::key_path(&t.dir, &key);
    let bytes = fs::read(&own).unwrap();
    t.ticket = 0;
    t.rig.send(delete(public(0), &backup));
    t.failed();
    fs::remove_file(&own).unwrap();
    t.rig.send(delete(key, &backup));
    t.failed();
    assert!(backup.exists());
    fs::write(&own, bytes).unwrap();
    t.rig.send(delete(key, &backup));
    assert_eq!(t.last(), News::Done { did: Did::FileDeleted, key, file: None });
    assert!(!backup.exists() && own.exists());
}

#[test]
fn two_new_keys_differ() {
    let mut t = Keys::new("differ");
    let a = t.done(Job::New { form: form("a", &[]), backup: None });
    let b = t.done(Job::New { form: form("b", &[]), backup: None });
    assert!(a.1 != b.1 && a.2.is_none());
}

#[test]
fn a_new_key_that_fails_leaves_nothing() {
    let mut t = Keys::new("fails");
    let before = (t.files(), t.view(), t.listed());
    let backup = t.top.join("backup");
    let job = || Job::New { form: form("n", &[]), backup: Some(backup.clone()) };
    t.start(job());
    t.rig.answer(cancelled());
    assert_eq!(t.failed(), "Windows Hello was cancelled.");
    assert!(!backup.exists());

    fs::write(&backup, "mine").unwrap();
    t.refused(job());
    fs::remove_file(&backup).unwrap();
    // It appeared while Hello was asked.
    t.start(job());
    fs::write(&backup, "mine").unwrap();
    t.rig.answer(None);
    t.failed();
    assert_eq!(fs::read_to_string(&backup).unwrap(), "mine");
    assert_eq!((t.files(), t.view(), t.listed()), before);
    fs::remove_file(&backup).unwrap();

    // The key cannot be saved: no backup of a key that does not exist.
    t.start(job());
    fs::remove_dir_all(&t.dir).unwrap();
    fs::write(&t.dir, "in the way").unwrap();
    t.rig.answer(None);
    t.failed();
    assert!(!backup.exists());
    assert_eq!(t.names(), ["key 0", "key 1"]);
}

#[test]
fn an_imported_key_signs() {
    let mut t = Keys::new("import");
    let source = t.top.join("id_ed25519");
    fs::write(&source, openssh_from_seed(&user_key(2).to_bytes(), "old name").unwrap().as_bytes()).unwrap();
    let job = import(form("third", &[22]), ImportSource::File(source.clone()), None);
    assert_eq!(t.done(job.clone()), (Did::Imported, public(2), Some(source.clone())));
    assert!(source.exists(), "the original stays until the user says so");
    let answer = t.rig.sign(1, login(2, 2, 1), Some(tag(0, 1, WALL)));
    assert_eq!(t.rig.world(|w| w.shown[0].server.clone()), Server::Pinned("faye".into()));
    t.rig.click(Choice::Window(HOUR_LONG));
    t.rig.answer(None);
    assert!(signed(&answer.try_recv().unwrap(), &login(2, 2, 1)));

    assert_eq!(t.refused(job), "Keygate already has this key.");
    fs::write(&source, "text").unwrap();
    assert_eq!(t.refused(import(form("x", &[]), ImportSource::File(source), None)), "That is not an OpenSSH private key.");
    let missing = t.top.join("missing");
    t.refused(import(form("x", &[]), ImportSource::File(missing), None));
}

#[test]
fn an_edited_key_has_new_settings_and_no_window() {
    let mut t = Keys::new("edit");
    t.window(0);
    t.window(1);
    let waiting = t.rig.sign(2, login(0, 1, 1), None);
    let old = files::read(&files::key_path(&t.dir, &public(0))).unwrap();
    // Server 0 is no longer in known_hosts, but the key had it.
    let job = Job::Edit { key: public(0), form: Form { end_on_lock: true, ..form("KEY 0", &[20, 22]) } };
    assert_eq!(t.done(job), (Did::Changed, public(0), None));
    assert_eq!(waiting.try_recv().unwrap(), failure());
    assert_eq!((t.rig.broker.retained(), t.rig.world(|w| w.rows.len())), (1, 1));
    let new = files::read(&files::key_path(&t.dir, &public(0))).unwrap();
    assert_eq!((new.challenge, new.settings.end_on_lock), (old.challenge, true));
    assert_eq!(new.settings.pinned.iter().map(|p| p.name.as_str()).collect::<Vec<_>>(), ["server0", "faye"]);
    assert_eq!(t.names(), ["KEY 0", "key 1"]);
    assert_eq!(t.rig.results()[2..], ["key changed", "key changed"]);
    // The session's window is gone, so it is asked again.
    let answer = t.rig.sign(3, login(0, 0, 2), Some(tag(0, 2, WALL)));
    assert!(answer.try_recv().is_err());
}

#[test]
fn a_shared_keys_window_covers_another_session_and_needs_a_server() {
    let mut t = Keys::new("shared");
    let share = |servers: &[u8]| Job::Edit { key: public(0), form: Form { shared: true, ..form("key 0", servers) } };
    assert!(t.refused(share(&[])).contains(NOT_SHARED));
    assert_eq!(t.done(share(&[20])).0, Did::Changed);
    assert!(t.shared(0));
    t.window(0);
    assert!(t.rig.world(|w| w.shown.last().unwrap().shared));
    let other = t.rig.sign(2, login(0, 0, 2), Some(tag(1, 2, WALL)));
    assert!(signed(&other.try_recv().unwrap(), &login(0, 0, 2)));
    t.rig.send(Msg::Tick);
    let (rows, opened, result) = t.rig.world(|w| (w.rows.clone(), w.opened.len(), w.log.last().unwrap().result));
    assert_eq!((rows.len(), opened, result), (1, 1, "signed, shared window"));
    assert_eq!(rows[0].shared, Some(Uses { times: 2, sessions: 2 }));
    // Ending the sharing ends the window.
    t.done(Job::Edit { key: public(0), form: form("key 0", &[20]) });
    assert!(!t.shared(0));
    assert!(t.rig.sign(3, login(0, 0, 3), Some(tag(1, 3, WALL))).try_recv().is_err());
}

#[test]
fn the_default_time_can_be_changed_and_is_offered() {
    let mut t = Keys::new("default-time");
    for time in WindowTime::ALL {
        t.done(Job::Edit { key: public(0), form: Form { time, ..form("x", &[20]) } });
        t.restart();
        assert_eq!(t.view().keys.iter().find(|k| k.name == "x").unwrap().time, time);
        t.rig.sign(1, login(0, 0, 1), Some(tag(0, 1, WALL)));
        assert_eq!(t.rig.world(|w| w.shown.last().unwrap().window), Some(time));
        // Another time picked in the prompt counts, and leaves the key's own.
        t.rig.click(Choice::Window(WindowTime::Hours8));
        t.rig.answer(None);
        assert_eq!(t.rig.world(|w| w.rows[0].until), WindowTime::Hours8.duration());
        assert_eq!(files::read(&files::key_path(&t.dir, &public(0))).unwrap().settings.time, time);
    }
}

#[test]
fn a_removed_key_is_gone_until_it_is_restored() {
    let mut t = Keys::new("remove");
    t.window(0);
    let waiting = t.rig.sign(2, login(0, 1, 1), None);
    assert_eq!(t.done(Job::Remove { key: public(0) }), (Did::Removed, public(0), None));
    assert_eq!(waiting.try_recv().unwrap(), failure());
    assert_eq!((t.rig.broker.retained(), t.names()), (0, vec!["key 1".to_owned()]));
    assert_eq!(t.listed(), identities(&[(KeyId::new(blob(&user_key(1))), "key 1")]));
    let refused = t.rig.sign(3, login(0, 0, 2), Some(tag(0, 2, WALL)));
    assert_eq!(refused.try_recv().unwrap(), failure());
    let gone = t.view().removed;
    assert_eq!((gone.len(), gone[0].name.as_str(), gone[0].until), (1, "key 0", WALL + KEEP_REMOVED));
    t.restart();
    assert_eq!((t.names().len(), t.view().removed), (1, gone.clone()));

    let restore = Job::Restore { file: gone[0].file.clone() };
    t.start(restore.clone());
    t.rig.answer(cancelled());
    t.failed();
    t.start(restore.clone());
    t.rig.answer(Some(Ok(vec![1; 32].into())));
    t.failed();
    assert_eq!(t.names().len(), 1);
    // Not beside another key of that name.
    t.done(Job::Edit { key: public(1), form: form("Key 0", &[21]) });
    assert_eq!(t.refused(restore.clone()), "Another key has this name.");
    t.done(Job::Edit { key: public(1), form: form("key 1", &[21]) });
    assert_eq!(t.done(restore.clone()), (Did::Restored, public(0), None));
    assert_eq!((t.names().len(), t.view().removed.len()), (2, 0));
    t.refused(restore);
    t.refused(Job::Restore { file: "../store/x".into() });
    t.window(0);
}

#[test]
fn a_removed_key_is_deleted_after_30_days_and_nothing_else_is() {
    let mut t = Keys::new("purge");
    t.done(Job::Remove { key: public(0) });
    fs::write(t.dir.join("notes-1.removed"), "mine").unwrap();
    t.rig.world(|w| w.now = Duration::from_secs(KEEP_REMOVED - 1));
    t.rig.send(Msg::Refresh);
    // The key, the removed one, the note, the vault and the remembered time.
    assert_eq!((t.view().removed.len(), t.files().len()), (1, 5));
    t.rig.world(|w| w.now = Duration::from_secs(KEEP_REMOVED));
    t.rig.send(Msg::Refresh);
    assert!(t.view().removed.is_empty());
    assert_eq!(t.files().len(), 4);
    assert!(t.files().contains(&"notes-1.removed".to_owned()));
}

#[test]
fn a_key_that_no_longer_opens_can_be_removed_but_not_edited() {
    let mut t = Keys::new("broken");
    let wrong = || Some(Ok(vec![1; 32].into()));
    let before = t.files();
    t.start(Job::Edit { key: public(0), form: form("x", &[]) });
    t.rig.answer(wrong());
    t.failed();
    assert_eq!((t.names().len(), t.files()), (2, before));
    t.start(Job::Remove { key: public(0) });
    t.rig.answer(wrong());
    assert!(matches!(t.last(), News::Done { did: Did::Removed, .. }));
}

#[test]
fn names_and_servers_are_checked() {
    let mut t = Keys::new("names");
    for name in ["", " \t", "\u{202e}", "KEY 1", &"x".repeat(61)] {
        t.refused(Job::Edit { key: public(0), form: form(name, &[]) });
        t.refused(Job::New { form: form(name, &[]), backup: None });
    }
    t.refused(Job::New { form: form("x", &[23]), backup: None });
    // Server 0 belongs to key 0 only, and is not in known_hosts.
    t.refused(Job::Edit { key: public(1), form: form("x", &[20]) });
    t.refused(Job::Edit { key: [9; 32], form: form("x", &[]) });
    t.refused(Job::Remove { key: [9; 32] });
    t.done(Job::New { form: form(&"é".repeat(60), &[21, 21]), backup: None });
    assert!(t.view().keys.iter().any(|k| k.servers.len() == 1 && k.name.starts_with('é')));
}

#[test]
fn a_file_changed_by_something_else_is_not_overwritten() {
    let mut t = Keys::new("outside");
    let mut r = record(0);
    r.settings.comment = "from the command line".into();
    let signature = hello_signature(&hello_message(&r.challenge));
    files::seal(&t.dir, &user_key(0).to_bytes(), r.settings, r.challenge, &signature).unwrap();
    assert!(t.refused(Job::Edit { key: public(0), form: form("x", &[]) }).contains("start it again"));
}

#[test]
fn hello_for_a_key_signs_nothing_and_clicks_wait() {
    let mut t = Keys::new("apart");
    let answer = t.rig.sign(1, login(1, 1, 1), Some(tag(0, 1, WALL)));
    t.start(Job::Remove { key: public(0) });
    assert_eq!(t.asked(), 1);
    t.rig.click(Choice::Window(HOUR_LONG));
    assert_eq!(t.asked(), 1, "two Hello prompts at once");
    t.rig.answer(None);
    assert!(matches!(t.last(), News::Done { .. }));
    assert!(answer.try_recv().is_err(), "a request of another key was answered");
    // Now the click counts, and no job starts until it is over.
    t.rig.click(Choice::Window(HOUR_LONG));
    assert_eq!(t.asked(), 2);
    assert_eq!(t.refused(Job::Remove { key: public(1) }), "Windows Hello is busy with another approval. Try again after it.");
    t.rig.answer(None);
    assert!(signed(&answer.try_recv().unwrap(), &login(1, 1, 1)));
    // With a job out, its own requests can still be denied, and open windows still sign.
    t.start(Job::Edit { key: public(1), form: form("x", &[21]) });
    let open = t.rig.sign(2, login(1, 1, 2), Some(tag(0, 2, WALL)));
    assert!(signed(&open.try_recv().unwrap(), &login(1, 1, 2)));
    let denied = t.rig.sign(3, login(1, 1, 3), None);
    t.rig.click(Choice::Deny);
    assert_eq!(denied.try_recv().unwrap(), failure());
    // A second job does not disturb the first.
    t.refused(Job::Remove { key: public(1) });
    t.ticket -= 1;
    t.rig.answer(None);
    assert!(matches!(t.last(), News::Done { did: Did::Changed, .. }));
}

/// Something stops the job while Hello is up; the approval that comes afterwards must do nothing.
fn stopped(name: &str, stop: impl FnOnce(&mut Keys), why: &str) {
    let mut t = Keys::new(name);
    let before = (t.files(), t.listed());
    t.start(Job::Remove { key: public(0) });
    stop(&mut t);
    assert_eq!(t.failed(), why);
    assert_eq!(t.rig.world(|w| w.cancelled), 1, "Hello prompt left open");
    let news = t.rig.world(|w| w.news.len());
    t.rig.answer(None);
    assert_eq!(t.rig.world(|w| w.news.len()), news);
    assert_eq!((t.files(), t.listed()), before);
}

#[test]
fn what_stops_a_job() {
    stopped("lock", |t| t.rig.send(Msg::Lock), "The screen was locked.");
    stopped("sleep", |t| t.rig.send(Msg::Suspend), "The screen was locked.");
    stopped("cancel", |t| t.rig.send(Msg::CancelJob { ticket: t.ticket }), "Cancelled.");
    let time_out = |t: &mut Keys| {
        assert_eq!(t.rig.broker.wait(), Some(Duration::from_secs(60)));
        t.rig.world(|w| w.now = Duration::from_secs(60));
        t.rig.send(Msg::Tick);
    };
    stopped("time", time_out, "No answer from Windows Hello in time.");
    stopped("quit", |t| t.rig.send(Msg::Quit), "Keygate quit");
}

#[test]
fn a_touch_after_the_vaults_time_changes_nothing() {
    let mut t = Keys::new("late-touch");
    let end = Duration::from_secs(20 * 3600);
    t.rig.world(|w| w.now = end - Duration::from_secs(5));
    let before = (t.files(), t.listed());
    t.start(Job::Remove { key: public(0) });
    // Nothing else tells keygate that the time is over: the touch comes first.
    t.rig.world(|w| w.now = end);
    t.rig.answer(None);
    assert_eq!(t.failed(), "The vault is locked. Unlock first.");
    assert_eq!((t.files(), t.listed()), before);
}

#[test]
fn a_lock_nobody_reported_stops_a_job() {
    let mut t = Keys::new("unreported");
    t.start(Job::Remove { key: public(0) });
    t.rig.world(|w| w.locked = true);
    t.rig.answer(None);
    assert_eq!((t.failed().as_str(), t.names().len()), ("The screen was locked.", 2));
    t.refused(Job::Remove { key: public(0) });
    // And an unlock nobody reported does not keep the user out.
    t.rig.world(|w| w.locked = false);
    t.done(Job::Remove { key: public(0) });
    // Another ticket stops nothing.
    t.start(Job::Remove { key: public(1) });
    t.rig.send(Msg::CancelJob { ticket: 99 });
    assert_eq!(t.last(), News::Waiting);
}

#[test]
fn known_hosts_is_read_again_when_it_changes() {
    let file = std::env::temp_dir().join(format!("keygate-watch-{}", std::process::id()));
    let _ = fs::remove_file(&file);
    let mut read = files::watch(file.clone());
    assert_eq!(read(), None);
    fs::write(&file, "one").unwrap();
    assert_eq!((read().as_deref(), read()), (Some("one"), None));
    fs::write(&file, "three").unwrap();
    assert_eq!(read().as_deref(), Some("three"));
    fs::remove_file(&file).unwrap();
    assert_eq!(read(), None);
}

/// `ssh-keygen -N 'correct horse'`.
const LOCKED: &str = include_str!("common/locked.key");

#[test]
fn an_encrypted_key_is_imported_with_its_passphrase_and_its_file_deleted_without_it() {
    let mut t = Keys::new("locked");
    let source = t.top.join("id_ed25519");
    fs::write(&source, LOCKED).unwrap();
    let job = |pw| import(form("locked", &[]), ImportSource::File(source.clone()), pw);
    assert_eq!(t.refused(job(None)), "The key has a passphrase. Enter it.");
    assert_eq!(t.refused(job(Some("wrong"))), "The passphrase is wrong.");
    let key = inspect_openssh(LOCKED).unwrap().public;
    assert_eq!(t.done(job(Some("correct horse"))), (Did::Imported, key, Some(source.clone())));

    t.rig.send(Msg::DeleteFile { ticket: t.ticket, key, file: source.clone() });
    assert_eq!(t.last(), News::Done { did: Did::FileDeleted, key, file: None });
    assert!(!source.exists());
}

#[test]
fn a_pasted_key_is_imported_with_no_file_and_never_shown_in_debug() {
    let mut t = Keys::new("pasted");
    let pem = openssh_from_seed(&[7; 32], "pasted").unwrap();
    let key = inspect_openssh(&pem).unwrap().public;
    let job = import(form("clip", &[]), ImportSource::Pasted(secret(&pem)), Some("hunter2"));
    let shown = format!("{job:?}");
    let body = pem.lines().nth(1).unwrap();
    assert!(!shown.contains(body) && !shown.contains("hunter2"), "{shown}");
    assert_eq!(t.done(job), (Did::Imported, key, None));
}
