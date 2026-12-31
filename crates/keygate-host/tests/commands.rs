mod common;

use std::cell::Cell;
use std::fs;
use std::path::PathBuf;
use std::time::Duration;

use base64ct::{Base64, Encoding};
use common::*;
use keygate_core::machine::WindowTime;
use keygate_host::broker::{Hello, HelloDone, HelloError, HelloRequest, LogEntry};
use keygate_host::cli::{Changes, ImportArgs};
use keygate_host::commands::*;
use keygate_host::files::*;

/// The keys below were made with `ssh-keygen` for this test and are used nowhere.
const ED: &str = "-----BEGIN OPENSSH PRIVATE KEY-----
b3BlbnNzaC1rZXktdjEAAAAABG5vbmUAAAAEbm9uZQAAAAAAAAABAAAAMwAAAAtzc2gtZW
QyNTUxOQAAACBrTwvhAPNRB9dBGyEH68JGOavwqd4Gi+6smusi4D2YWgAAAJBXV/n7V1f5
+wAAAAtzc2gtZWQyNTUxOQAAACBrTwvhAPNRB9dBGyEH68JGOavwqd4Gi+6smusi4D2YWg
AAAEAnswku7bz0cv7Q7TYbjDd0/seEJ8XCpFRfrzHSxhU7hGtPC+EA81EH10EbIQfrwkY5
q/Cp3gaL7qya6yLgPZhaAAAAB2ZpeHR1cmUBAgMEBQY=
-----END OPENSSH PRIVATE KEY-----
";
const PUBLIC: &str = "AAAAC3NzaC1lZDI1NTE5AAAAIGtPC+EA81EH10EbIQfrwkY5q/Cp3gaL7qya6yLgPZha";
const ENCRYPTED: &str = "-----BEGIN OPENSSH PRIVATE KEY-----
b3BlbnNzaC1rZXktdjEAAAAACmFlczI1Ni1jdHIAAAAGYmNyeXB0AAAAGAAAABC2A+7pj7
JhjPMEiv2HOkEEAAAAAQAAAAEAAAAzAAAAC3NzaC1lZDI1NTE5AAAAIJn9fKq3Nr9Zaimm
U9O4ONRSKzan1/ciei9LSWUWVp6DAAAAkOIpjQaoGZxBt45/y4avizMRMZIHE8/V41cs2X
ets56gFgncZyD9w12QvGATfLFo2/5nfb5Qu73BCQkZPvuEqC+SKPescWDJrsqTwVdPp2Q0
bme8sS6tjNiMafMzSNxqPM0lEjF3FVXR4GhUktHyCPta3B05wDDRYCkKLeDIhJxxjGrWDK
79R7vEUC/DgpS5vQ==
-----END OPENSSH PRIVATE KEY-----
";
#[allow(dead_code)]
const ECDSA: &str = "-----BEGIN OPENSSH PRIVATE KEY-----
b3BlbnNzaC1rZXktdjEAAAAABG5vbmUAAAAEbm9uZQAAAAAAAAABAAAAaAAAABNlY2RzYS
1zaGEyLW5pc3RwMjU2AAAACG5pc3RwMjU2AAAAQQRFZumHpV2fNVqfVr3mKcz5BOurclXb
P2u5teT3ohACYLdsm5t+eu27phn7gPkC1FdUXNOS7sbuUq7EtxNcL9rRAAAAoKM3XA6jN1
wOAAAAE2VjZHNhLXNoYTItbmlzdHAyNTYAAAAIbmlzdHAyNTYAAABBBEVm6YelXZ81Wp9W
veYpzPkE66tyVds/a7m15PeiEAJgt2ybm3567bumGfuA+QLUV1Rc05Luxu5SrsS3E1wv2t
EAAAAhAIqlyjGRDF+WiJxj7Wtv9a4atdlmoZvIFKnrG+Yg1K/aAAAAB2ZpeHR1cmU=
-----END OPENSSH PRIVATE KEY-----
";

/// Answers at once, as if the user approved, refused or walked away.
struct Instant {
    answer: Cell<Option<bool>>,
    asked: Cell<usize>,
    cancelled: std::sync::Arc<std::sync::atomic::AtomicUsize>,
}

struct Request(std::sync::Arc<std::sync::atomic::AtomicUsize>, #[allow(dead_code)] Option<HelloDone>);

impl HelloRequest for Request {
    fn cancel(&self) {
        self.0.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
    }
}

impl Hello for Instant {
    fn sign(&self, message: Vec<u8>, done: HelloDone) -> Box<dyn HelloRequest> {
        self.asked.set(self.asked.get() + 1);
        let kept = match self.answer.get() {
            Some(true) => {
                done(Ok(hello_signature(&message).into()));
                None
            }
            Some(false) => {
                done(Err(HelloError::Cancelled));
                None
            }
            None => Some(done),
        };
        Box::new(Request(self.cancelled.clone(), kept))
    }
}

struct Setup {
    dir: PathBuf,
    hello: Instant,
    locked: Cell<bool>,
    yes: Cell<bool>,
    shown: std::cell::RefCell<String>,
    known_hosts: String,
}

impl Setup {
    fn new(name: &str) -> Setup {
        let dir = std::env::temp_dir().join(format!("keygate-{name}-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        let host = |n| Base64::encode_string(&common::wire::blob(&common::wire::signing_key(n)));
        Setup {
            dir,
            hello: Instant { answer: Cell::new(Some(true)), asked: Cell::new(0), cancelled: Default::default() },
            locked: Cell::new(false),
            yes: Cell::new(true),
            shown: Default::default(),
            known_hosts: format!("tower ssh-ed25519 {}\ngithub.com ssh-ed25519 {}\n", host(20), host(21)),
        }
    }
    fn run<T>(&self, f: impl FnOnce(&Outside<Instant>) -> T) -> T {
        let confirm = |text: &str| {
            *self.shown.borrow_mut() = text.into();
            self.yes.get()
        };
        f(&Outside {
            dir: &self.dir,
            known_hosts: &self.known_hosts,
            hello: &self.hello,
            locked: &|| self.locked.get(),
            confirm: &confirm,
            create_credential: &|| Ok(()),
            wait: Duration::from_millis(50),
        })
    }
    fn import(&self, args: &ImportArgs) -> Result<String, String> {
        self.run(|o| import(o, String::from(ED).into(), args))
    }
    fn only_record(&self) -> keygate_host::store::Record {
        let (mut records, bad) = load(&self.dir).unwrap();
        assert!(bad.is_empty() && records.len() == 1, "{bad:?} {}", records.len());
        records.remove(0)
    }
    fn unlocks(&self) -> bool {
        let r = self.only_record();
        r.unlock(&hello_signature(&keygate_host::store::hello_message(&r.challenge))).is_ok()
    }
}

impl Drop for Setup {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.dir);
    }
}

fn args() -> ImportArgs {
    ImportArgs {
        comment: "me@pc".into(),
        time: WindowTime::Hour,
        hosts: vec!["tower".into()],
        end_on_lock: false,
        replace: false,
    }
}

#[test]
fn import_shows_the_host_and_writes_a_key_that_opens() {
    let s = Setup::new("import");
    s.import(&args()).unwrap();
    assert!(s.shown.borrow().contains("tower") && s.shown.borrow().contains("SHA256:"));
    let r = s.only_record();
    assert_eq!(r.settings.pinned.len(), 1);
    assert_eq!(r.settings.pinned[0].key, common::wire::blob(&common::wire::signing_key(20)));
    assert!(s.unlocks());
    assert!(Base64::decode_vec(PUBLIC).unwrap().ends_with(&r.public));
    assert_eq!(fs::read_dir(&s.dir).unwrap().count(), 1, "a temporary file was left");
    let listed = s.run(|o| list(o.dir)).unwrap();
    assert!(listed.contains("me@pc") && listed.contains("time 1 hour") && listed.contains("tower"), "{listed}");
}

#[test]
fn import_writes_nothing_unless_everything_holds() {
    let s = Setup::new("refuse");
    let none = |s: &Setup| !s.dir.exists() || fs::read_dir(&s.dir).unwrap().count() == 0;
    let unknown = ImportArgs { hosts: vec!["nas".into()], ..args() };
    assert!(s.import(&unknown).unwrap_err().contains("nas"));
    s.yes.set(false);
    assert!(s.import(&args()).is_err());
    s.yes.set(true);
    s.locked.set(true);
    assert!(s.import(&args()).is_err());
    assert_eq!(s.hello.asked.get(), 0);
    s.locked.set(false);
    assert!(s.run(|o| import(o, String::from(ENCRYPTED).into(), &args())).is_err());
    s.hello.answer.set(Some(false));
    assert!(s.import(&args()).is_err());
    assert!(none(&s));
}

#[test]
fn a_hello_prompt_nobody_answers_is_closed() {
    let s = Setup::new("wait");
    s.hello.answer.set(None);
    assert!(s.import(&args()).is_err());
    assert_eq!(s.hello.cancelled.load(std::sync::atomic::Ordering::SeqCst), 1);
}

#[test]
fn a_lock_closes_the_hello_prompt_of_a_command() {
    let s = Setup::new("lockwait");
    s.hello.answer.set(None);
    let looks = Cell::new(0);
    // Unlocked when asked, locked a moment later.
    let locked = || {
        looks.set(looks.get() + 1);
        looks.get() > 3
    };
    let started = std::time::Instant::now();
    let error = s.run(|o| {
        let o = Outside { locked: &locked, wait: Duration::from_secs(30), ..*o };
        import(&o, String::from(ED).into(), &args()).unwrap_err()
    });
    assert!(error.contains("locked"), "{error}");
    assert!(started.elapsed() < Duration::from_secs(10));
    assert_eq!(s.hello.cancelled.load(std::sync::atomic::Ordering::SeqCst), 1);
}

#[test]
fn import_does_not_overwrite_unless_asked() {
    let s = Setup::new("twice");
    s.import(&args()).unwrap();
    let again = ImportArgs { comment: "new".into(), ..args() };
    assert!(s.import(&again).unwrap_err().contains("already"));
    assert_eq!(s.only_record().settings.comment, "me@pc");
    s.import(&ImportArgs { replace: true, ..again }).unwrap();
    assert_eq!(s.only_record().settings.comment, "new");
}

#[test]
fn policy_needs_hello_and_re_encrypts() {
    let s = Setup::new("policy");
    s.import(&args()).unwrap();
    let before = s.only_record();
    let changes = Changes { time: Some(WindowTime::Hours20), hosts: Some(vec!["github.com".into()]), ..Changes::default() };
    s.hello.answer.set(Some(false));
    assert!(s.run(|o| policy(o, "me@pc", &changes)).is_err());
    assert_eq!(s.only_record(), before);
    s.hello.answer.set(Some(true));
    let asked = s.hello.asked.get();
    s.run(|o| policy(o, "me@pc", &changes)).unwrap();
    assert_eq!(s.hello.asked.get(), asked + 1);
    let after = s.only_record();
    assert_eq!(after.settings.time, WindowTime::Hours20);
    assert_eq!(after.settings.comment, "me@pc");
    assert_eq!(after.settings.pinned[0].name, "github.com");
    assert!(s.unlocks());
    // By fingerprint too, and an unknown name is an error.
    let print = s.run(|o| list(o.dir)).unwrap().split_whitespace().find(|w| w.starts_with("SHA256:")).unwrap().to_owned();
    s.run(|o| policy(o, &print, &Changes { end_on_lock: Some(true), ..Changes::default() })).unwrap();
    assert!(s.only_record().settings.end_on_lock);
    assert!(s.run(|o| policy(o, "nobody", &changes)).is_err());
}

#[test]
fn only_a_key_with_a_server_can_be_shared() {
    let s = Setup::new("shared");
    s.import(&args()).unwrap();
    let share = Changes { shared: Some(true), ..Changes::default() };
    s.run(|o| policy(o, "me@pc", &share)).unwrap();
    assert!(s.only_record().settings.shared && s.unlocks());
    assert!(s.run(|o| list(o.dir)).unwrap().contains("shared: a time allowed covers every session"));
    let before = s.only_record();
    assert!(s.run(|o| policy(o, "me@pc", &Changes { hosts: Some(vec![]), ..Changes::default() })).is_err());
    assert_eq!(s.only_record(), before);
    s.run(|o| policy(o, "me@pc", &Changes { hosts: Some(vec![]), shared: Some(false), ..Changes::default() })).unwrap();
    assert!(!s.only_record().settings.shared);
    assert!(s.run(|o| policy(o, "me@pc", &share)).is_err());
}

#[test]
fn policy_does_not_launder_an_edited_file() {
    let s = Setup::new("edited");
    s.import(&args()).unwrap();
    let mut r = s.only_record();
    r.settings.time = WindowTime::Hours20;
    save(&s.dir, &r).unwrap();
    let changes = Changes { comment: Some("x".into()), ..Changes::default() };
    assert!(s.run(|o| policy(o, "me@pc", &changes)).is_err());
    assert_eq!(s.only_record(), r);
}

#[test]
fn a_damaged_file_is_named_and_the_rest_load() {
    let s = Setup::new("damaged");
    s.import(&args()).unwrap();
    fs::write(s.dir.join("junk.key"), b"junk").unwrap();
    fs::write(s.dir.join("huge.key"), vec![0; 1 << 20]).unwrap();
    let (records, bad) = load(&s.dir).unwrap();
    assert_eq!((records.len(), bad.len()), (1, 2));
}

#[test]
fn the_log_has_one_line_each_and_stays_small() {
    let s = Setup::new("log");
    let entry = LogEntry { key: "k".repeat(1000), server: "tower".into(), session: "t [00]".into(), result: "denied" };
    for _ in 0..45_000 {
        append_log(&s.dir, "2026-12-24T00:00:00Z", &entry).unwrap();
    }
    let size = |name: &str| fs::metadata(s.dir.join(name)).map_or(0, |m| m.len());
    assert!(size("log.txt") <= MAX_LOG && size("log.old.txt") <= MAX_LOG && size("log.old.txt") > 0);
    let text = fs::read_to_string(s.dir.join("log.txt")).unwrap();
    let line = text.lines().next().unwrap();
    assert!(line.starts_with("2026-12-24T00:00:00Z\t") && line.ends_with("\ttower\tt [00]\tdenied"), "{line}");
}
