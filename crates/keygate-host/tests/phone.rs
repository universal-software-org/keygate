//! The vault and the paired phone, with a fake Hello, a fake phone link and real files in a temporary folder.

mod common;

use std::path::{Path, PathBuf};
use std::sync::mpsc::Receiver;
use std::time::Duration;

use aes_gcm::aead::{Aead, KeyInit, Payload};
use aes_gcm::{Aes256Gcm, Nonce};
use common::*;
use hkdf::Hkdf;
use keygate_core::agent::{Connection, Incoming, failure};
use keygate_core::approval;
use keygate_core::machine::{RequestId, VaultTime, WindowTime};
use keygate_core::proof;
use keygate_host::broker::*;
use keygate_host::files;
use keygate_host::pairing::{self, Attempt};
use keygate_host::store::{self, Record};
use keygate_host::vault::{self, Entry, Vault};
use keygate_wire::ipc::Reach;
use keygate_wire::qr::Qr;
use p256::ecdsa::signature::Signer;
use sha2::Sha256;
use zeroize::Zeroizing;

const SECOND: Duration = Duration::from_secs(1);
const HOUR: Duration = Duration::from_secs(3600);
const HELLO_LONG: Duration = Duration::from_secs(60);

fn public(k: u8) -> [u8; 32] {
    user_key(k).verifying_key().to_bytes()
}

fn hash_of(dir: &Path, k: u8) -> [u8; 32] {
    vault::file_hash(&std::fs::read(files::key_path(dir, &public(k))).unwrap())
}

/// Keys 0 and 1 in files.
fn folder(name: &str) -> (PathBuf, Vec<Record>) {
    let dir = temp(name);
    let records = vec![record(0), record(1)];
    records.iter().for_each(|r| files::save(&dir, r).unwrap());
    (dir, records)
}

/// A vault of these keys as their files are now.
fn vault_of(dir: &Path, keys: &[u8]) -> Vault {
    let entries: Vec<_> = keys
        .iter()
        .map(|&k| (Entry { public: public(k), file_hash: hash_of(dir, k) }, Zeroizing::new(user_key(k).to_bytes())))
        .collect();
    let challenge = [9; 32];
    Vault::seal(Some(paired_phone()), challenge, &entries, &hello_signature(&vault::hello_message(&challenge))).unwrap()
}

/// A rig with no phone.
fn unpaired(name: &str) -> (Rig, PathBuf) {
    let (dir, records) = folder(name);
    (Rig::in_folder(Fake::default(), dir.clone(), records), dir)
}

/// A rig with a paired phone and a vault of both keys, locked.
fn paired(name: &str) -> (Rig, PathBuf) {
    let (dir, records) = folder(name);
    files::save_vault(&dir, &vault_of(&dir, &[0, 1])).unwrap();
    (Rig::in_folder(Fake::default(), dir.clone(), records), dir)
}

/// A paired rig whose vault is open.
fn unlocked(name: &str) -> (Rig, PathBuf) {
    let (mut rig, dir) = paired(name);
    rig.press_unlock();
    rig.answer(None);
    assert!(open(&rig));
    (rig, dir)
}

trait Phone {
    fn manage(&mut self, job: Job);
    fn press_unlock(&mut self);
    fn lock(&mut self);
    fn after(&mut self, time: Duration);
}

impl Phone for Rig {
    fn manage(&mut self, job: Job) {
        self.send(Msg::Manage { ticket: 0, job });
    }
    fn press_unlock(&mut self) {
        self.manage(unlock_job());
    }
    fn lock(&mut self) {
        self.world(|w| w.locked = true);
        self.send(Msg::Lock);
    }
    fn after(&mut self, time: Duration) {
        self.world(|w| w.now += time);
        self.send(Msg::Tick);
    }
}

fn open(rig: &Rig) -> bool {
    unlocked_until(rig).is_some()
}

fn unlock_job() -> Job {
    Job::Unlock { time: VaultTime::Hours20 }
}

fn vault_view(rig: &Rig) -> VaultView {
    rig.world(|w| w.vault.clone()).expect("the desktop was told nothing")
}

fn unlocked_until(rig: &Rig) -> Option<Duration> {
    vault_view(rig).unlocked_until
}

fn phone_view(rig: &Rig) -> Option<PhoneView> {
    vault_view(rig).phone
}

fn asked(rig: &Rig) -> usize {
    rig.world(|w| w.asked.len())
}

fn last_news(rig: &Rig) -> News {
    rig.world(|w| w.news.last().unwrap().1.clone())
}

fn got(answer: &Receiver<Vec<u8>>) -> Vec<u8> {
    answer.try_recv().expect("no reply yet")
}

fn nothing(answer: &Receiver<Vec<u8>>) -> bool {
    answer.try_recv().is_err()
}

/// The vault file, opened as its own Hello signature opens it.
fn read(dir: &Path) -> Option<(Vault, Vec<[u8; 32]>)> {
    let vault = files::load_vault(dir).unwrap()?;
    let seeds = vault.open(&hello_signature(&vault::hello_message(&vault.challenge))).unwrap();
    let publics = vault.entries.iter().zip(seeds).map(|(e, _)| e.public).collect();
    Some((vault, publics))
}

/// What the phone does with the latest ask: checks the login itself, and signs `choice` with key number `signer`.
fn approval_of(ask: &PhoneAsk, wall: u64, choice: Option<WindowTime>, signer: u8) -> Vec<u8> {
    let mut connection = Connection::new();
    if let Some(bind) = &ask.bind {
        connection.handle(bind);
    }
    let Incoming::Sign(request) = connection.handle(&ask.sign) else { panic!("not a sign request") };
    assert!(request.is_login());
    let session = ask.proof.as_ref().map(|tag| *proof::verify(tag, wall).unwrap().session().as_bytes());
    let signed = approval::Request {
        pairing: ask.pairing,
        nonce: ask.nonce,
        data: request.data(),
        key: request.key(),
        server: request.server(),
        session,
        shared: ask.shared,
    }
    .signed_bytes(choice);
    let signature: p256::ecdsa::DerSignature = phone_key(signer).sign(&signed);
    signature.as_bytes().to_vec()
}

fn last_ask(rig: &Rig) -> PhoneAsk {
    rig.world(|w| w.asks.last().unwrap().clone())
}

/// The paired phone approves the latest request.
fn approve(rig: &mut Rig, choice: Option<WindowTime>) -> RequestId {
    let ask = last_ask(rig);
    let signature = approval_of(&ask, rig.fake.wall(), choice, 5);
    rig.send(Msg::Phone(FromPhone::Approve { row: ask.id, choice, signature }));
    ask.id
}

#[test]
fn with_no_phone_the_vault_still_has_to_be_unlocked() {
    let (mut rig, _) = unpaired("no-phone");
    assert_eq!((phone_view(&rig), unlocked_until(&rig), rig.world(|w| w.paired.clone())), (None, None, vec![None]));
    assert_eq!(vault_view(&rig).time, VaultTime::Hours20);
    rig.lock();
    let answer = rig.sign_login(1, 0, 0, 1, Some(tag(0, 1, WALL)));
    assert_eq!(got(&answer), failure());
    assert_eq!(rig.results(), ["locked"]);
    rig.world(|w| w.locked = false);
    // Also whatever a phone says.
    rig.send(Msg::Unlock);
    let waiting = rig.sign_login(2, 0, 0, 2, None);
    let id = rig.id(0);
    rig.send(Msg::Phone(FromPhone::Deny { row: id }));
    rig.click(Choice::Once);
    assert!(nothing(&waiting));
    assert_eq!(asked(&rig), 0);
    assert!(rig.world(|w| w.asks.is_empty() && w.missing.is_empty() && w.unlock_asked == 0));
    assert_eq!(rig.world(|w| w.shown.len()), 1);
}

fn attempt() -> Attempt {
    Attempt {
        secret: vec![1; 32],
        fingerprint: vec![2; 32],
        address: "100.64.0.1:4000".into(),
        approval: point(5).to_vec(),
        connection: point(6).to_vec(),
        name: "Pixel".into(),
        unlock: None,
    }
}

/// What a bridge says once it listens for the phone.
fn listening(reach: Reach) -> Msg {
    let address = "100.64.0.1:4000".into();
    Msg::Phone(FromPhone::Listening { fingerprint: [2; 32], address, reach, transports: Vec::new(), hints: Vec::new() })
}

/// The user clicks "Pair a phone" and the QR code comes up.
fn start_pairing(rig: &mut Rig) {
    rig.send(Msg::StartPairing);
    rig.send(listening(Reach::Ready));
}

/// What a phone that scanned the latest QR code sends.
fn scanned(rig: &Rig) -> Attempt {
    let secret = rig.world(|w| w.secrets.last().map_or_else(|| vec![0; 32], |s| s.0.to_vec()));
    Attempt { secret, ..attempt() }
}

fn offer(rig: &mut Rig) -> PairView {
    start_pairing(rig);
    let attempt = scanned(rig);
    rig.send(Msg::Phone(FromPhone::Pair(attempt)));
    rig.world(|w| w.offers.last().cloned().flatten()).expect("no offer")
}

#[test]
fn pairing_shows_the_code_and_takes_one_touch_of_the_vaults() {
    let (mut rig, dir) = unpaired("pair");
    rig.unlock(VaultTime::Hours20);
    let before = read(&dir).unwrap();
    let asked_before = asked(&rig);
    let offer = offer(&mut rig);
    assert_eq!((offer.name.as_str(), offer.code.clone()), ("Pixel", pairing::code(&scanned(&rig))));
    assert_eq!(asked(&rig), asked_before, "Hello before the user confirmed");

    rig.manage(Job::Pair { offer: offer.offer });
    assert_eq!(last_news(&rig), News::Waiting);
    assert_eq!(rig.world(|w| w.asked.last().unwrap().0.clone()), vault::hello_message(&before.0.challenge));
    assert_eq!(read(&dir).unwrap(), before, "written before the touch");
    rig.answer(None);
    assert_eq!(last_news(&rig), News::Ok);
    assert_eq!(asked(&rig), asked_before + 1);

    let (vault, keys) = read(&dir).unwrap();
    assert_eq!((keys, vault.entries.clone(), vault.challenge), (before.1, before.0.entries, before.0.challenge));
    let phone = vault.phone.clone().unwrap();
    assert_eq!((phone.approval, phone.connection, phone.name.as_str()), (point(5), point(6), "Pixel"));
    assert_ne!(phone.pairing, [0; 16]);
    assert_eq!(rig.world(|w| w.paired.last().cloned().flatten()), Some(phone));
    assert_eq!(phone_view(&rig).map(|p| (p.name, p.missing)), Some(("Pixel".into(), 0)));
    assert!(rig.results().contains(&"phone paired"));
    // The vault was unlocked and stays so, and the phone can approve what comes now.
    let answer = rig.sign_login(1, 0, 0, 1, None);
    approve(&mut rig, None);
    assert!(signed(&got(&answer), &login(0, 0, 1)));
}

#[test]
fn the_first_unlock_without_a_file_makes_one_with_one_touch_per_key_and_then_the_vaults() {
    let (mut rig, dir) = unpaired("first");
    assert!(read(&dir).is_none());
    rig.press_unlock();
    rig.answer(None);
    rig.answer(None);
    assert!(read(&dir).is_none(), "written before the vault's touch");
    assert!(!open(&rig));
    rig.answer(None);
    assert_eq!(last_news(&rig), News::Ok);
    let (vault, keys) = read(&dir).unwrap();
    let messages: Vec<Vec<u8>> = rig.world(|w| w.asked.iter().map(|a| a.0.clone()).collect());
    let expected = [
        store::hello_message(&record(0).challenge),
        store::hello_message(&record(1).challenge),
        vault::hello_message(&vault.challenge),
    ];
    assert_eq!(messages.len(), 3);
    assert!(expected.iter().all(|m| messages.contains(m)) && messages[2] == expected[2]);
    assert_eq!(rig.world(|w| w.may_create), 1, "only the new vault's touch may make a credential");
    assert_eq!((vault.phone, keys.len(), vault.challenge == [0; 32]), (None, 2, false));
    assert!(vault.entries.iter().all(|e| [0, 1].iter().any(|&k| e.public == public(k) && e.file_hash == hash_of(&dir, k))));
    assert!(open(&rig));
    assert!(rig.results().contains(&"vault unlocked"));

    // The next one takes one touch, and the key files are never written.
    rig.send(Msg::LockVault);
    let files: Vec<_> = [0, 1].map(|k| hash_of(&dir, k)).into();
    rig.press_unlock();
    rig.answer(None);
    assert_eq!((asked(&rig), rig.broker.vault_keys()), (4, 2));
    assert_eq!(files, [0, 1].map(|k| hash_of(&dir, k)));
}

#[test]
fn a_cancelled_key_touch_leaves_that_key_out_and_goes_on() {
    let (mut rig, dir) = unpaired("first-skip");
    rig.press_unlock();
    rig.answer(Some(Err(HelloError::Cancelled)));
    rig.answer(None);
    rig.answer(None);
    assert_eq!(last_news(&rig), News::Ok);
    assert_eq!(read(&dir).unwrap().1.len(), 1);
}

#[test]
fn nothing_is_written_unless_the_user_confirms_in_time() {
    let (mut rig, dir) = unpaired("pair-cancel");
    rig.unlock(VaultTime::Hours20);
    let before = std::fs::read(files::vault_path(&dir)).unwrap();
    let nothing_happened = |rig: &Rig| {
        assert_eq!(std::fs::read(files::vault_path(&dir)).unwrap(), before);
        assert!(phone_view(rig).is_none() && rig.world(|w| w.paired.iter().all(Option::is_none)));
    };
    // Cancel.
    let view = offer(&mut rig);
    rig.send(Msg::RefusePairing { offer: view.offer });
    let touches = asked(&rig);
    rig.manage(Job::Pair { offer: view.offer });
    assert!(matches!(last_news(&rig), News::Failed(_)));
    assert_eq!(asked(&rig), touches);
    nothing_happened(&rig);

    // Two minutes.
    let view = offer(&mut rig);
    assert_eq!(rig.broker.wait(), Some(Duration::from_secs(120)));
    rig.after(Duration::from_secs(120));
    assert_eq!(rig.world(|w| w.offers.last().cloned()), Some(None));
    rig.manage(Job::Pair { offer: view.offer });
    assert!(matches!(last_news(&rig), News::Failed(_)));
    nothing_happened(&rig);

    // The screen locks while the code is shown.
    let view = offer(&mut rig);
    rig.lock();
    assert_eq!(rig.world(|w| w.offers.last().cloned()), Some(None));
    rig.world(|w| w.locked = false);
    rig.send(Msg::Unlock);
    let touches = asked(&rig);
    rig.manage(Job::Pair { offer: view.offer });
    assert_eq!(asked(&rig), touches);
    nothing_happened(&rig);

    // The vault locks while the code is shown.
    let view = offer(&mut rig);
    rig.send(Msg::LockVault);
    assert_eq!(rig.world(|w| w.offers.last().cloned()), Some(None));
    rig.unlock(VaultTime::Hours20);
    let touches = asked(&rig);
    rig.manage(Job::Pair { offer: view.offer });
    assert_eq!(asked(&rig), touches);

    // The vault was unlocked again, which writes nothing.
    nothing_happened(&rig);

    // The touch is cancelled.
    let view = offer(&mut rig);
    rig.manage(Job::Pair { offer: view.offer });
    rig.answer(Some(Err(HelloError::Cancelled)));
    assert!(matches!(last_news(&rig), News::Failed(_)));
    nothing_happened(&rig);

    // Lock, sleep, Cancel and "Lock now" while Hello is up.
    for interrupt in [Msg::Lock, Msg::Suspend, Msg::CancelJob { ticket: 0 }, Msg::LockVault] {
        rig.unlock(VaultTime::Hours20);
        let view = offer(&mut rig);
        rig.manage(Job::Pair { offer: view.offer });
        let cancelled = rig.world(|w| w.cancelled);
        if !matches!(interrupt, Msg::CancelJob { .. } | Msg::LockVault) {
            rig.world(|w| w.locked = true);
        }
        rig.send(interrupt);
        assert_eq!(rig.world(|w| w.cancelled), cancelled + 1);
        assert!(matches!(last_news(&rig), News::Failed(_)));
        // The answer that comes anyway changes nothing.
        rig.answer(None);
        nothing_happened(&rig);
        rig.world(|w| {
            w.locked = false;
            w.asked.clear();
        });
        rig.send(Msg::Unlock);
    }

    // The vault cannot be written.
    rig.unlock(VaultTime::Hours20);
    let view = offer(&mut rig);
    rig.manage(Job::Pair { offer: view.offer });
    // The file can be read, and its new copy cannot be written: a folder is where the temporary file would go.
    std::fs::create_dir(files::vault_path(&dir).with_extension(format!("tmp{}", std::process::id()))).unwrap();
    rig.answer(None);
    assert!(matches!(last_news(&rig), News::Failed(why) if why.contains("Could not write")));
    assert!(phone_view(&rig).is_none());
    // Nor was the machine told: nothing goes to a phone.
    let _answer = rig.sign_login(1, 0, 0, 1, None);
    assert!(rig.world(|w| w.asks.is_empty()));
}

#[test]
fn pairing_needs_the_unlocked_vault() {
    let (mut rig, _) = unpaired("pair-vault");
    start_pairing(&mut rig);
    assert!(rig.world(|w| w.secrets.is_empty() && w.scans.is_empty()));
    rig.send(Msg::Phone(FromPhone::Pair(attempt())));
    assert!(rig.world(|w| w.offers.is_empty()));
    // The time runs out while the code is shown.
    rig.unlock(VaultTime::Hour);
    rig.after(HOUR - SECOND);
    start_pairing(&mut rig);
    assert_eq!(rig.world(|w| w.secrets.len()), 1);
    rig.after(SECOND);
    assert_eq!((scan(&rig), rig.world(|w| w.ended)), (None, 1));
}

#[test]
fn nothing_is_offered_while_the_screen_is_locked() {
    let (mut rig, _) = unpaired("pair-locked");
    rig.unlock(VaultTime::Hours20);
    // Without a notification, and with one.
    start_pairing(&mut rig);
    let attempt = scanned(&rig);
    rig.world(|w| w.locked = true);
    rig.send(Msg::Phone(FromPhone::Pair(attempt.clone())));
    rig.lock();
    rig.send(Msg::Phone(FromPhone::Pair(attempt)));
    assert!(rig.world(|w| w.offers.is_empty()));
}

#[test]
fn a_lock_that_was_not_reported_still_keeps_the_phone_from_opening_a_window() {
    // Key 0 ends its windows on lock.
    let (dir, _) = folder("unseen-lock");
    let mut strict = record(0);
    strict.settings.end_on_lock = true;
    files::save(&dir, &strict).unwrap();
    let records = vec![Record::decode(&std::fs::read(files::key_path(&dir, &public(0))).unwrap()).unwrap()];
    files::save_vault(&dir, &vault_of(&dir, &[0])).unwrap();
    let mut rig = Rig::in_folder(Fake::default(), dir, records);
    rig.unlock(VaultTime::Hours20);
    assert_eq!(rig.broker.vault_keys(), 1);
    let _answer = rig.sign_login(1, 0, 0, 1, Some(tag(0, 1, WALL)));
    assert_eq!(last_ask(&rig).window, Some(HOUR_LONG));
    rig.world(|w| w.locked = true);
    approve(&mut rig, Some(HOUR_LONG));
    assert_eq!(rig.broker.retained(), 0);
    assert!(rig.world(|w| w.opened.is_empty()));
}

#[test]
fn only_one_phone_is_paired_and_only_with_real_keys() {
    let (mut rig, _) = unpaired("pair-bad");
    rig.unlock(VaultTime::Hours20);
    let bad: [fn(&mut Attempt); 3] = [|a| a.approval = vec![4; 65], |a| a.connection = vec![4; 65], |a| a.approval = vec![]];
    for change in bad {
        start_pairing(&mut rig);
        let mut attempt = scanned(&rig);
        change(&mut attempt);
        rig.send(Msg::Phone(FromPhone::Pair(attempt)));
    }
    assert!(rig.world(|w| w.offers.is_empty()));
    // A name cannot disguise itself in the prompt, and is not endless.
    start_pairing(&mut rig);
    let attempt_now = scanned(&rig);
    rig.send(Msg::Phone(FromPhone::Pair(Attempt { name: format!("a\u{202e}b{}", "c".repeat(100)), ..attempt_now })));
    let name = rig.world(|w| w.offers.last().cloned().flatten()).unwrap().name;
    assert!(name.starts_with("abccc") && name.chars().count() == 40, "{name}");

    let (mut rig, _) = paired("pair-twice");
    rig.unlock(VaultTime::Hours20);
    start_pairing(&mut rig);
    assert!(rig.world(|w| w.secrets.is_empty() && w.scans.is_empty()), "a pairing started beside a paired phone");
    let attempt_now = scanned(&rig);
    rig.send(Msg::Phone(FromPhone::Pair(Attempt { approval: point(7).to_vec(), ..attempt_now })));
    assert!(rig.world(|w| w.offers.is_empty()));
}

#[test]
fn a_paired_phone_is_known_at_start_with_the_vault_locked() {
    let (rig, _) = paired("start");
    let view = vault_view(&rig);
    assert_eq!((view.phone.unwrap().name.as_str(), view.unlocked_until, view.problem), ("Pixel", None, None));
    assert_eq!(rig.world(|w| w.paired.clone()), [Some(paired_phone())]);
    assert_eq!(rig.broker.vault_keys(), 0);
}

#[test]
fn unlocking_takes_one_touch_and_keeps_the_offered_keys_for_twenty_hours() {
    let (mut rig, dir) = paired("unlock");
    let before = std::fs::read(files::vault_path(&dir)).unwrap();
    rig.press_unlock();
    assert_eq!(last_news(&rig), News::Waiting);
    assert_eq!(rig.world(|w| w.asked[0].0.clone()), vault::hello_message(&[9; 32]));
    // The touch comes a while after the click: the 20 hours count from the touch.
    rig.world(|w| w.now += HELLO_LONG - SECOND);
    rig.answer(None);
    assert_eq!(rig.world(|w| w.may_create), 0, "a new credential would not open the old vault");
    assert_eq!(last_news(&rig), News::Ok);
    assert_eq!(asked(&rig), 1);
    assert_eq!((rig.broker.vault_keys(), rig.broker.retained()), (2, 0));
    let until = rig.world(|w| w.vault.clone().unwrap().unlocked_until);
    assert_eq!(until, Some(HELLO_LONG - SECOND + 20 * HOUR));
    // Nothing changed, so nothing was written.
    assert_eq!(std::fs::read(files::vault_path(&dir)).unwrap(), before);
    assert!(rig.results().contains(&"vault unlocked"));

    // Locking the screen and sleeping keep it.
    rig.lock();
    rig.send(Msg::Suspend);
    rig.send(Msg::Resume);
    rig.after(20 * HOUR - SECOND);
    assert_eq!(rig.broker.vault_keys(), 2);
    assert!(rig.world(|w| w.notices.is_empty()));
    rig.after(SECOND);
    assert_eq!(rig.broker.vault_keys(), 0);
    assert!(!open(&rig));
    assert_eq!(rig.world(|w| w.notices.clone()), [Notice::VaultClosed]);
    assert!(rig.results().contains(&"vault locked"));
}

#[test]
fn a_changed_or_new_key_is_refreshed_first_and_the_vaults_touch_comes_last() {
    let (dir, records) = folder("refresh");
    // Made from another file of key 1, and without key 0.
    let mut old = vault_of(&dir, &[1]);
    let challenge = old.challenge;
    let entry = Entry { public: public(1), file_hash: [0; 32] };
    let keys = [(entry, Zeroizing::new(user_key(1).to_bytes()))];
    old = Vault::seal(old.phone, challenge, &keys, &hello_signature(&vault::hello_message(&challenge))).unwrap();
    files::save_vault(&dir, &old).unwrap();
    let mut rig = Rig::in_folder(Fake::default(), dir.clone(), records);
    rig.press_unlock();
    for _ in 0..2 {
        let message = rig.world(|w| w.asked.last().unwrap().0.clone());
        assert_ne!(message, vault::hello_message(&challenge), "the vault's touch before the keys");
        rig.answer(None);
    }
    assert_eq!(rig.world(|w| w.asked.last().unwrap().0.clone()), vault::hello_message(&challenge));
    // The 20 hours have not started.
    assert!(!open(&rig));
    rig.answer(None);
    assert_eq!(rig.broker.vault_keys(), 2);
    let (vault, keys) = read(&dir).unwrap();
    assert_eq!(keys.len(), 2);
    assert!(vault.entries.iter().all(|e| e.file_hash == hash_of(&dir, 0) || e.file_hash == hash_of(&dir, 1)));
    assert_eq!(vault.challenge, challenge);

    // The next time, one touch.
    rig.send(Msg::LockVault);
    rig.press_unlock();
    rig.answer(None);
    assert_eq!((asked(&rig), rig.broker.vault_keys()), (4, 2));
}

#[test]
fn a_cancelled_touch_for_a_key_leaves_it_out_of_the_vault() {
    let (dir, records) = folder("refresh-skip");
    files::save_vault(&dir, &vault_of(&dir, &[])).unwrap();
    let mut rig = Rig::in_folder(Fake::default(), dir.clone(), records);
    rig.press_unlock();
    rig.answer(Some(Err(HelloError::Cancelled)));
    rig.answer(None);
    rig.answer(None);
    assert_eq!(rig.broker.vault_keys(), 1);
    assert_eq!(rig.world(|w| w.vault.clone().unwrap().phone.unwrap().missing), 1);
    assert_eq!(read(&dir).unwrap().1.len(), 1);

    // And a wrong signature for a key does the same.
    rig.send(Msg::LockVault);
    rig.press_unlock();
    rig.answer(Some(Ok(Zeroizing::new(vec![0; 32]))));
    rig.answer(None);
    assert_eq!(rig.broker.vault_keys(), 1);
}

#[test]
fn a_cancelled_touch_for_a_changed_key_does_not_keep_the_old_copy() {
    let (mut rig, dir) = unlocked("stale-skip");
    let form = Form { name: "renamed".into(), time: WindowTime::Hour, end_on_lock: false, shared: false, servers: vec![] };
    rig.manage(Job::Edit { key: public(0), form });
    rig.answer(None);
    rig.send(Msg::LockVault);
    rig.press_unlock();
    rig.answer(Some(Err(HelloError::Cancelled)));
    rig.answer(None);
    assert_eq!(rig.broker.vault_keys(), 1);
    assert_eq!(read(&dir).unwrap().1, [public(1)]);
}

#[test]
fn nothing_opens_without_the_vaults_own_touch() {
    let (mut rig, dir) = paired("unlock-fails");
    let good = std::fs::read(files::vault_path(&dir)).unwrap();
    let fails = |rig: &mut Rig, result: Option<HelloResult>| {
        rig.press_unlock();
        rig.answer(result);
        assert!(matches!(last_news(rig), News::Failed(_)), "{:?}", last_news(rig));
        assert_eq!(rig.broker.vault_keys(), 0);
        assert!(!open(rig));
        assert!(rig.world(|w| w.vault.clone().unwrap().problem.is_some()));
    };
    fails(&mut rig, Some(Err(HelloError::Cancelled)));
    fails(&mut rig, Some(Err(HelloError::Failed)));
    fails(&mut rig, Some(Ok(Zeroizing::new(vec![1; 32]))));

    // A changed byte.
    let mut changed = good.clone();
    *changed.last_mut().unwrap() ^= 1;
    std::fs::write(files::vault_path(&dir), &changed).unwrap();
    fails(&mut rig, None);

    // Another phone's vault, itself in order, put there since keygate started.
    let phone = vault::PairedPhone { connection: point(8), ..paired_phone() };
    // With both keys as they are, so that no key needs a touch of its own.
    let keys: Vec<_> =
        [0, 1].map(|k| (Entry { public: public(k), file_hash: hash_of(&dir, k) }, Zeroizing::new(user_key(k).to_bytes()))).into();
    let challenge = [4; 32];
    let swapped = Vault::seal(Some(phone), challenge, &keys, &hello_signature(&vault::hello_message(&challenge))).unwrap();
    files::save_vault(&dir, &swapped).unwrap();
    fails(&mut rig, None);
    assert!(rig.world(|w| w.vault.clone().unwrap().problem.unwrap().contains("another phone")));

    // Not a vault at all: no touch is asked for.
    std::fs::write(files::vault_path(&dir), b"nonsense").unwrap();
    let before = asked(&rig);
    rig.press_unlock();
    assert_eq!(asked(&rig), before);
    assert!(matches!(last_news(&rig), News::Failed(_)));

    // The good one opens again, and the problem is gone.
    std::fs::write(files::vault_path(&dir), &good).unwrap();
    rig.press_unlock();
    rig.answer(None);
    assert!(open(&rig));
    assert_eq!(rig.world(|w| w.vault.clone().unwrap().problem), None);
}

#[test]
fn a_key_file_that_changed_is_not_offered_and_one_changed_during_the_job_neither() {
    let (mut rig, dir) = paired("changed-outside");
    // Not the file keygate read: changed outside it, say by `keygate policy`.
    let mut other = record(1);
    other.settings.time = WindowTime::Hours8;
    files::save(&dir, &other).unwrap();
    rig.press_unlock();
    rig.answer(None);
    assert_eq!((asked(&rig), rig.broker.vault_keys()), (1, 1));

    // Changed between the click and the touch.
    let (mut rig, dir) = paired("changed-meanwhile");
    rig.press_unlock();
    std::fs::remove_file(files::key_path(&dir, &public(0))).unwrap();
    rig.answer(None);
    assert_eq!(rig.broker.vault_keys(), 1);
}

#[test]
fn a_quit_or_clock_fault_forgets_every_key() {
    let (mut rig, _) = unlocked("quit");
    rig.send(Msg::Quit);
    assert_eq!((rig.broker.vault_keys(), rig.broker.retained()), (0, 0));
    assert!(rig.world(|w| w.notices.is_empty()));

    // With a request waiting at the PC, the phone is not asked to unlock a keygate that is going away.
    let (mut rig, _) = unlocked("quit-waiting");
    let _answer = rig.sign_login(1, 0, 0, 1, None);
    rig.send(Msg::Quit);
    assert_eq!(rig.world(|w| w.unlock_asked), 0);

    // While a job waits for Hello.
    let (mut rig, _) = paired("quit-job");
    rig.press_unlock();
    rig.send(Msg::Quit);
    assert_eq!(rig.world(|w| w.cancelled), 1);
    rig.answer(None);
    assert_eq!(rig.broker.vault_keys(), 0);

    // The monotonic clock goes back.
    let (mut rig, _) = unlocked("clock");
    rig.after(HOUR);
    rig.world(|w| w.now -= SECOND);
    rig.send(Msg::Tick);
    assert_eq!(rig.broker.vault_keys(), 0);
    assert!(!open(&rig));
}

#[test]
fn lock_now_ends_the_vault_and_the_windows_and_leaves_rows_on_the_pc() {
    let (mut rig, _) = unlocked("lock-now");
    // A window from the PC, then a waiting request.
    let first = rig.sign_login(1, 0, 0, 1, Some(tag(0, 1, WALL)));
    rig.click(Choice::Window(WindowTime::Hour));
    rig.answer(None);
    got(&first);
    let second = rig.sign_login(2, 1, 1, 2, Some(tag(1, 2, WALL)));
    let id = last_ask(&rig).id;
    assert!(nothing(&second));

    rig.send(Msg::LockVault);
    assert!(nothing(&second), "it waits at the PC for the unlock");
    assert_eq!((rig.broker.vault_keys(), rig.broker.retained()), (0, 0));
    assert!(!open(&rig));
    assert!(rig.world(|w| w.rows.is_empty() && w.notices.is_empty()));
    assert_eq!(rig.world(|w| (w.phone_closed.last().copied(), w.unlock_asked)), (Some(id), 1));
    assert!(!rig.world(|w| w.closed.contains(&id)));
    assert!(rig.results().contains(&"vault locked"));
}

#[test]
fn the_phone_hears_when_nothing_waits_for_the_unlock_any_more() {
    let (mut rig, _) = paired("unlock-over");
    let told = |rig: &Rig| rig.world(|w| (w.unlock_asked, w.unlock_over));
    rig.after(SECOND);
    assert_eq!(told(&rig), (0, 0), "nobody was asked");
    let _first = rig.sign_login(1, 0, 0, 1, None);
    let _second = rig.sign_login(2, 0, 0, 2, None);
    let ids = rig.world(|w| w.shown.iter().map(|r| r.id).collect::<Vec<_>>());
    rig.send(Msg::Click { rows: vec![ids[0]], choice: Choice::Deny });
    assert_eq!(told(&rig).1, 0, "one still waits");
    rig.send(Msg::Click { rows: vec![ids[1]], choice: Choice::Deny });
    assert_eq!(told(&rig).1, 1);
    rig.after(SECOND);
    assert_eq!(told(&rig).1, 1, "said once");
    // The next one that runs out.
    let _third = rig.sign_login(3, 0, 0, 3, None);
    rig.after(Duration::from_secs(100));
    assert_eq!(told(&rig).1, 2);
    // Unlocking says it by itself, and what is answered after it was not waiting for that.
    let _fourth = rig.sign_login(4, 0, 0, 4, None);
    rig.press_unlock();
    rig.answer(None);
    rig.click(Choice::Deny);
    rig.send(Msg::LockVault);
    assert_eq!(told(&rig).1, 2);
}

#[test]
fn a_request_while_the_vault_is_locked_waits_to_be_unlocked_and_unlocking_approves_nothing() {
    let (mut rig, _) = paired("waits");
    let request = login(0, 0, 1);
    let answer = rig.sign_login(1, 0, 0, 1, Some(tag(0, 1, WALL)));
    assert!(nothing(&answer));
    assert_eq!(rig.world(|w| (w.shown.len(), w.asks.len(), w.unlock_asked, w.missing.len())), (1, 0, 1, 0));
    assert_eq!(rig.world(|w| w.shown[0].until), Duration::from_secs(100));
    // No click counts, also not the one that is pressed for the vault.
    rig.click(Choice::Once);
    assert_eq!(asked(&rig), 0);
    rig.after(Duration::from_secs(30));
    rig.press_unlock();
    rig.answer(None);
    assert!(nothing(&answer), "unlocking approved it");
    assert_eq!(asked(&rig), 1);
    // Now it is on the phone too, with the time it had left.
    let ask = last_ask(&rig);
    assert_eq!((ask.id, ask.until, rig.world(|w| w.shown.len())), (rig.id(0), Duration::from_secs(100), 1));
    rig.click(Choice::Once);
    rig.answer(None);
    assert!(signed(&got(&answer), &request));
    assert_eq!(rig.results().last(), Some(&"signed once"));
    assert!(rig.results().contains(&"vault unlocked"));
}

#[test]
fn nothing_is_approved_while_a_job_waits_and_no_job_starts_while_a_click_does() {
    let (mut rig, _) = unlocked("busy");
    let first = rig.sign_login(1, 0, 0, 1, None);
    let second = rig.sign_login(2, 1, 1, 2, None);

    rig.press_unlock();
    let before = asked(&rig);
    rig.click(Choice::Once);
    approve(&mut rig, None);
    assert_eq!(asked(&rig), before);
    assert!(nothing(&first) && nothing(&second));
    rig.answer(None);
    // Afterwards the phone's approval counts.
    approve(&mut rig, None);
    assert!(signed(&got(&second), &login(1, 1, 2)));

    let id = rig.id(0);
    rig.answer_rows(vec![id], Choice::Once);
    rig.press_unlock();
    assert!(matches!(last_news(&rig), News::Failed(_)));
    rig.manage(Job::Unpair);
    assert!(matches!(last_news(&rig), News::Failed(_)));
    assert_eq!(asked(&rig), before + 1);
}

#[test]
fn a_request_goes_to_the_pc_and_the_phone_and_the_first_answer_counts() {
    let (mut rig, _) = unlocked("both");
    // Approved on the phone while the PC has not been touched.
    let first = rig.sign_login(1, 0, 0, 1, Some(tag(0, 1, WALL)));
    let ask = last_ask(&rig);
    assert_eq!(rig.world(|w| (w.shown.len(), w.asks.len())), (1, 1));
    assert_eq!(rig.id(0), ask.id);
    approve(&mut rig, None);
    assert!(signed(&got(&first), &login(0, 0, 1)));
    assert_eq!(rig.world(|w| w.closed.clone()), [ask.id]);
    assert!(rig.world(|w| w.log.last().unwrap().session.starts_with("session 0 [")));

    // Approved on the PC.
    let second = rig.sign_login(2, 0, 0, 2, None);
    let id = last_ask(&rig).id;
    rig.click(Choice::Once);
    rig.answer(None);
    assert!(signed(&got(&second), &login(0, 0, 2)));
    assert_eq!(rig.world(|w| w.phone_signed.last().copied()), Some((id, true)));

    // Denied on the phone, and on the PC.
    let third = rig.sign_login(3, 0, 0, 3, None);
    let id = last_ask(&rig).id;
    rig.send(Msg::Phone(FromPhone::Deny { row: id }));
    assert_eq!(got(&third), failure());
    assert_eq!(rig.results().last(), Some(&"denied from the phone"));
    assert_eq!(rig.world(|w| w.closed.last().copied()), Some(id));
    let fourth = rig.sign_login(4, 0, 0, 4, None);
    let id = last_ask(&rig).id;
    rig.click(Choice::Deny);
    assert_eq!(got(&fourth), failure());
    assert_eq!(rig.world(|w| w.phone_signed.last().copied()), Some((id, false)));
}

#[test]
fn the_phones_approval_closes_the_prompt_of_that_row_and_a_touch_that_comes_anyway_signs_nothing() {
    let (mut rig, _) = unlocked("cancel-hello");
    let before = asked(&rig);
    let first = rig.sign_login(1, 0, 0, 1, Some(tag(0, 1, WALL)));
    rig.click(Choice::Window(WindowTime::Hours8));
    assert_eq!(asked(&rig) - before, 1);
    approve(&mut rig, None);
    assert!(signed(&got(&first), &login(0, 0, 1)));
    assert_eq!(rig.world(|w| w.cancelled), 1, "Hello prompt left open");
    rig.answer(None);
    assert_eq!((rig.broker.retained(), rig.world(|w| w.opened.len())), (0, 0));
    assert_eq!(rig.results(), ["vault unlocked", "signed once, from the phone"]);

    // Two keys in one click: the phone takes one, and the other goes on.
    let one = rig.sign_login(2, 0, 0, 2, None);
    let first_ask = last_ask(&rig);
    let two = rig.sign_login(3, 1, 1, 3, None);
    let rows = vec![first_ask.id, last_ask(&rig).id];
    rig.answer_rows(rows, Choice::Once);
    assert_eq!(asked(&rig) - before, 2);
    let signature = approval_of(&first_ask, rig.fake.wall(), None, 5);
    rig.send(Msg::Phone(FromPhone::Approve { row: first_ask.id, choice: None, signature }));
    assert!(signed(&got(&one), &login(0, 0, 2)));
    assert_eq!((rig.world(|w| w.cancelled), asked(&rig) - before), (2, 3), "the second key's prompt");
    // The touch for the first comes late, then the one for the second.
    rig.answer(None);
    assert!(nothing(&two));
    rig.answer(None);
    assert!(signed(&got(&two), &login(1, 1, 3)));
}

#[test]
fn a_locked_pc_asks_the_phone_which_is_given_what_it_needs_to_check() {
    let (mut rig, _) = unlocked("ask");
    let before = asked(&rig);
    rig.lock();
    let request = login(0, 0, 1);
    let answer = rig.sign_login(1, 0, 0, 1, Some(tag(0, 1, WALL)));
    assert!(nothing(&answer));
    let ask = last_ask(&rig);
    assert_eq!((ask.pairing, ask.command.as_str(), ask.window), ([3; 16], "ssh.exe host", Some(HOUR_LONG)));
    assert_eq!(ask.proof.as_deref(), Some(tag(0, 1, WALL).as_str()));
    assert_eq!(ask.until, rig.fake.now() + Duration::from_secs(100));
    assert!(rig.world(|w| w.shown.is_empty()), "no row on a locked screen");
    assert_eq!(asked(&rig), before);

    approve(&mut rig, None);
    assert!(signed(&got(&answer), &request));
    assert_eq!(rig.broker.retained(), 0);
    assert_eq!(rig.world(|w| (w.closed.clone(), w.phone_closed.clone())), (vec![ask.id], vec![ask.id]));
    assert_eq!(rig.results().last(), Some(&"signed once, from the phone"));
    assert!(rig.world(|w| w.log.last().unwrap().session.starts_with("session 0 [")));
}

#[test]
fn unlocking_the_screen_brings_the_phones_rows_to_the_pc_and_locking_takes_them_off() {
    let (mut rig, _) = unlocked("screen");
    rig.lock();
    let answer = rig.sign_login(1, 0, 0, 1, None);
    let id = last_ask(&rig).id;
    rig.after(Duration::from_secs(40));
    rig.world(|w| w.locked = false);
    rig.send(Msg::Unlock);
    let shown = rig.world(|w| w.shown.clone());
    assert_eq!((shown.len(), shown[0].id, shown[0].until), (1, id, Duration::from_secs(100)));
    // Off the PC again, and still waiting on the phone.
    rig.lock();
    assert_eq!(rig.world(|w| (w.closed.clone(), w.phone_closed.len())), (vec![id], 0));
    assert!(nothing(&answer));
    rig.world(|w| w.locked = false);
    rig.send(Msg::Unlock);
    assert_eq!(rig.world(|w| w.shown.len()), 2);
    rig.click(Choice::Once);
    rig.answer(None);
    assert!(signed(&got(&answer), &login(0, 0, 1)));
}

#[test]
fn a_proof_that_keygate_did_not_take_is_not_sent_to_the_phone() {
    let (mut rig, _) = unlocked("proof-twice");
    rig.lock();
    let _first = rig.sign_login(1, 0, 0, 1, Some(tag(0, 1, WALL)));
    assert!(last_ask(&rig).proof.is_some());
    // The same proof again, one that is too old and one that is none: the phone would sign for a session the row has not.
    for (n, bad) in [tag(0, 1, WALL), tag(0, 2, WALL - 3600), "kg1.x.y".into()].into_iter().enumerate() {
        let answer = rig.sign_login(2 + n as u64, 1, 1, 2 + n as u8, Some(bad));
        assert_eq!((last_ask(&rig).proof, last_ask(&rig).window), (None, None));
        approve(&mut rig, None);
        assert!(signed(&got(&answer), &login(1, 1, 2 + n as u8)));
    }
}

#[test]
fn a_window_from_the_phone_ends_when_the_vaults_time_is_up() {
    let (mut rig, _) = unlocked("window");
    rig.lock();
    rig.after(19 * HOUR + HOUR / 2);
    let now = rig.fake.wall();
    let answer = rig.sign_login(1, 0, 0, 1, Some(tag(0, 1, now)));
    approve(&mut rig, Some(WindowTime::Hour));
    assert!(signed(&got(&answer), &login(0, 0, 1)));
    assert_eq!(rig.broker.retained(), 1);
    assert_eq!(rig.results().last(), Some(&"signed, new window, from the phone"));

    rig.after(HOUR / 2);
    assert_eq!(rig.broker.vault_keys(), 0);
    assert_eq!(rig.broker.retained(), 0, "a window outlived the vault");
    let answer = rig.sign_login(2, 0, 0, 2, Some(tag(0, 2, rig.fake.wall())));
    assert_eq!(got(&answer), failure());
    assert_eq!(rig.results().last(), Some(&"refused: vault locked"));
}

#[test]
fn forged_altered_late_or_repeated_approvals_sign_nothing() {
    let (mut rig, _) = unlocked("forged");
    rig.lock();
    let first = rig.sign_login(1, 0, 0, 1, Some(tag(0, 1, WALL)));
    let one = last_ask(&rig);
    let second = rig.sign_login(2, 1, 1, 2, Some(tag(1, 2, WALL)));
    let two = last_ask(&rig);
    let wall = rig.fake.wall();
    let send = |rig: &mut Rig, row, choice, signature| {
        rig.send(Msg::Phone(FromPhone::Approve { row, choice, signature }));
    };
    let good = approval_of(&one, wall, None, 5);
    // Another key, a changed signature, another choice, another row, another nonce or pairing.
    send(&mut rig, one.id, None, approval_of(&one, wall, None, 7));
    send(&mut rig, one.id, None, approval_of(&one, wall, None, 6));
    let mut changed = good.clone();
    *changed.last_mut().unwrap() ^= 1;
    send(&mut rig, one.id, None, changed);
    send(&mut rig, one.id, None, vec![0; 64]);
    send(&mut rig, one.id, Some(WindowTime::Hours20), good.clone());
    send(&mut rig, one.id, Some(WindowTime::Hour), good.clone());
    send(&mut rig, two.id, None, good.clone());
    send(&mut rig, one.id, None, approval_of(&PhoneAsk { nonce: two.nonce, ..one.clone() }, wall, None, 5));
    send(&mut rig, one.id, None, approval_of(&PhoneAsk { pairing: [4; 16], ..one.clone() }, wall, None, 5));
    assert!(nothing(&first) && nothing(&second));
    assert_eq!(rig.broker.retained(), 0);

    // The good one counts once.
    send(&mut rig, one.id, None, good.clone());
    assert!(signed(&got(&first), &login(0, 0, 1)));
    let logged = rig.results().len();
    send(&mut rig, one.id, None, good);
    assert_eq!(rig.results().len(), logged);

    // Too late.
    let late = approval_of(&two, wall, None, 5);
    rig.world(|w| w.now += Duration::from_secs(100));
    send(&mut rig, two.id, None, late);
    assert_eq!(got(&second), failure());
    assert_eq!(rig.results().last(), Some(&"no answer in time"));
}

#[test]
fn a_key_changed_after_the_unlock_does_not_sign_for_the_phone() {
    let (mut rig, dir) = unlocked("changed-later");
    rig.lock();
    let answer = rig.sign_login(1, 0, 0, 1, None);
    let mut other = record(0);
    other.settings.time = WindowTime::Hours8;
    files::save(&dir, &other).unwrap();
    approve(&mut rig, None);
    // Refused immediately rather than hanging unapprovable on the phone.
    assert_eq!(got(&answer), failure());
    assert_eq!(rig.broker.vault_keys(), 1);
    assert_eq!(rig.world(|w| w.missing.last().copied()), Some((public(0), false)));
    // Subsequent requests for that key while locked are refused immediately as NotInVault.
    let second = rig.sign_login(2, 0, 0, 2, None);
    assert_eq!(got(&second), failure());
    assert_eq!(rig.world(|w| w.asks.len()), 1, "not sent to the phone again");
}

#[test]
fn managing_a_key_takes_it_out_of_the_vault_until_the_next_touch() {
    let (mut rig, dir) = unlocked("manage");
    let form = Form { name: "renamed".into(), time: WindowTime::Hour, end_on_lock: false, shared: false, servers: vec![] };
    rig.manage(Job::Edit { key: public(0), form });
    rig.answer(None);
    assert_eq!(rig.broker.vault_keys(), 1);
    assert_eq!(rig.world(|w| w.vault.clone().unwrap().phone.unwrap().missing), 1);
    // The PC can use it at once, the phone not.
    let answer = rig.sign_login(1, 0, 0, 1, None);
    assert_eq!(rig.world(|w| (w.shown.len(), w.asks.len())), (1, 0));
    rig.click(Choice::Once);
    rig.answer(None);
    assert!(signed(&got(&answer), &login(0, 0, 1)));
    rig.lock();
    let answer = rig.sign_login(2, 0, 0, 2, None);
    assert_eq!(got(&answer), failure());
    assert_eq!(rig.results().last(), Some(&"refused: key not in the vault"));
    assert_eq!(rig.world(|w| w.missing.clone()), [(public(0), false)]);
    assert!(matches!(rig.world(|w| w.notices.last().cloned()), Some(Notice::NotInVault(name)) if name == "renamed"));
    rig.world(|w| w.locked = false);
    rig.send(Msg::Unlock);

    // Refresh: the changed key's touch, then the vault's.
    let before = asked(&rig);
    rig.press_unlock();
    rig.answer(None);
    rig.answer(None);
    assert_eq!((asked(&rig) - before, rig.broker.vault_keys()), (2, 2));
    assert!(read(&dir).unwrap().0.entries.iter().any(|e| e.file_hash == hash_of(&dir, 0)));

    // A removed key leaves the vault file at the next write.
    rig.manage(Job::Remove { key: public(1) });
    rig.answer(None);
    assert_eq!(rig.broker.vault_keys(), 1);
    rig.press_unlock();
    rig.answer(None);
    assert_eq!(read(&dir).unwrap().1, [public(0)]);
}

#[test]
fn keys_cannot_be_changed_while_the_vault_is_locked() {
    let (mut rig, dir) = paired("manage-locked");
    let before = hash_of(&dir, 0);
    let form = Form { name: "renamed".into(), time: WindowTime::Hour, end_on_lock: false, shared: false, servers: vec![] };
    let jobs = [
        Job::Edit { key: public(0), form: form.clone() },
        Job::Remove { key: public(0) },
        Job::New { form: form.clone(), backup: None },
        Job::Restore { file: "x".into() },
    ];
    for job in jobs {
        rig.manage(job);
        assert!(matches!(last_news(&rig), News::Failed(why) if why.contains("Unlock first")), "{:?}", last_news(&rig));
    }
    assert_eq!((asked(&rig), hash_of(&dir, 0)), (0, before));

    // Nor after it locks while Hello is up.
    for by_time in [false, true] {
        rig.unlock(VaultTime::Hour);
        rig.world(|w| w.asked.clear());
        rig.manage(Job::Edit { key: public(0), form: form.clone() });
        let cancelled = rig.world(|w| w.cancelled);
        match by_time {
            true => rig.after(HOUR),
            false => rig.send(Msg::LockVault),
        }
        assert_eq!(rig.world(|w| w.cancelled), cancelled + 1);
        assert!(matches!(last_news(&rig), News::Failed(_)));
        rig.answer(None);
        assert_eq!(hash_of(&dir, 0), before);
    }
}

#[test]
fn a_request_while_the_vault_and_the_screen_are_locked_is_refused_and_both_are_told() {
    let (mut rig, _) = paired("closed");
    rig.lock();
    let answer = rig.sign_login(1, 0, 0, 1, None);
    assert_eq!(got(&answer), failure());
    assert_eq!(rig.results(), ["refused: vault locked"]);
    assert_eq!(rig.world(|w| w.missing.clone()), [(public(0), true)]);
    assert_eq!(rig.world(|w| w.notices.clone()), [Notice::RefusedLocked("key 0".into())]);
    assert!(rig.world(|w| w.asks.is_empty() && w.shown.is_empty() && w.unlock_asked == 0));
}

#[test]
fn removing_the_phone_takes_a_touch_and_leaves_the_vault_as_it_is() {
    let (mut rig, dir) = unlocked("unpair");
    let first = rig.sign_login(1, 0, 0, 1, Some(tag(0, 1, WALL)));
    approve(&mut rig, Some(HOUR_LONG));
    got(&first);
    let waiting = rig.sign_login(2, 1, 1, 2, None);
    let id = last_ask(&rig).id;
    let entries = read(&dir).unwrap().0.entries;

    rig.manage(Job::Unpair);
    rig.answer(Some(Err(HelloError::Cancelled)));
    assert!(read(&dir).unwrap().0.phone.is_some() && nothing(&waiting));

    rig.manage(Job::Unpair);
    assert_eq!(rig.world(|w| w.asked.last().unwrap().0.clone()), vault::hello_message(&[9; 32]));
    rig.answer(None);
    assert_eq!(last_news(&rig), News::Ok);
    let (vault, keys) = read(&dir).unwrap();
    assert_eq!((vault.phone, vault.entries, keys.len()), (None, entries, 2));
    assert!(open(&rig));
    assert_eq!((rig.broker.vault_keys(), rig.broker.retained()), (2, 0), "the windows end, the vault stays");
    assert!(nothing(&waiting), "it goes on waiting at the PC");
    assert_eq!(rig.world(|w| (phone_closed(w, id), w.paired.last().cloned().flatten())), (true, None));
    assert_eq!(phone_view(&rig), None);
    assert!(rig.world(|w| w.notices.is_empty()));
    assert!(rig.results().contains(&"phone removed"));
    // Its approvals count for nothing.
    let ask = last_ask(&rig);
    let signature = approval_of(&ask, rig.fake.wall(), None, 5);
    rig.send(Msg::Phone(FromPhone::Approve { row: ask.id, choice: None, signature }));
    assert!(nothing(&waiting));

    let rig = Rig::in_folder(Fake::default(), dir, vec![record(0)]);
    assert!(phone_view(&rig).is_none());
}

#[test]
fn removing_the_phone_also_works_on_a_locked_vault_which_stays_locked() {
    let (mut rig, dir) = paired("unpair-locked");
    let entries = read(&dir).unwrap().0.entries;
    let waiting = rig.sign_login(1, 0, 0, 1, None);
    rig.manage(Job::Unpair);
    rig.answer(None);
    assert_eq!(last_news(&rig), News::Ok);
    assert!(!open(&rig) && nothing(&waiting));
    assert_eq!((rig.broker.vault_keys(), rig.broker.retained()), (0, 0));
    let (vault, keys) = read(&dir).unwrap();
    assert_eq!((vault.phone, vault.entries, keys.len()), (None, entries, 2));
    // One touch unlocks it, as before.
    rig.press_unlock();
    rig.answer(None);
    assert_eq!((asked(&rig), rig.broker.vault_keys()), (2, 2));
}

#[test]
fn removing_the_phone_deletes_a_vault_file_that_cannot_be_read() {
    let (mut rig, dir) = paired("unpair-damaged");
    std::fs::write(files::vault_path(&dir), b"nonsense").unwrap();
    rig.manage(Job::Unpair);
    rig.answer(None);
    assert_eq!(last_news(&rig), News::Ok);
    assert!(!files::vault_path(&dir).exists() && phone_view(&rig).is_none());
}

#[test]
fn a_phone_known_from_a_file_that_is_gone_is_not_written_into_a_new_one() {
    // A file that nothing has authenticated, put there before keygate started: it names an agent's phone.
    let (dir, records) = folder("planted");
    files::save_vault(&dir, &vault_of(&dir, &[])).unwrap();
    let mut rig = Rig::in_folder(Fake::default(), dir.clone(), records);
    std::fs::remove_file(files::vault_path(&dir)).unwrap();
    rig.press_unlock();
    assert!(matches!(last_news(&rig), News::Failed(_)));
    assert_eq!(asked(&rig), 0);
    assert!(!files::vault_path(&dir).exists() && !open(&rig));
}

#[test]
fn a_vault_that_keygate_did_not_start_with_is_not_opened() {
    let (mut rig, dir) = unpaired("swapped-in");
    // Put there since keygate started, and itself in order: it names a phone.
    files::save_vault(&dir, &vault_of(&dir, &[0, 1])).unwrap();
    rig.press_unlock();
    rig.answer(None);
    assert!(matches!(last_news(&rig), News::Failed(why) if why.contains("Quit Keygate")));
    assert!(!open(&rig) && phone_view(&rig).is_none());
}

#[test]
fn a_damaged_vault_is_refused_also_without_a_phone() {
    let (mut rig, dir) = unpaired("damaged-alone");
    std::fs::write(files::vault_path(&dir), b"nonsense").unwrap();
    rig.press_unlock();
    assert!(matches!(last_news(&rig), News::Failed(why) if why.contains("vault.bin")));
    assert_eq!(asked(&rig), 0);
    assert_eq!(std::fs::read(files::vault_path(&dir)).unwrap(), b"nonsense");
}
#[cfg(unix)]
#[test]
fn a_vault_that_cannot_be_deleted_is_reported_and_stays_removed() {
    use std::os::unix::fs::PermissionsExt;
    let (mut rig, dir) = paired("unpair-stuck");
    let mode = |m| std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(m)).unwrap();
    rig.manage(Job::Unpair);
    mode(0o500);
    rig.answer(None);
    mode(0o700);
    assert!(matches!(last_news(&rig), News::Warning(why) if why.contains("could not be deleted")));
    assert!(phone_view(&rig).is_none());
    let rig = Rig::in_folder(Fake::default(), dir.clone(), vec![record(0)]);
    assert!(phone_view(&rig).is_none());
}

#[test]
fn the_morning_notice_comes_once_at_the_first_unlock_of_the_day() {
    const DAY: u64 = 86_400;
    // With no phone as with one.
    let (mut rig, _) = unpaired("morning");
    // The wall clock of the fake starts at `WALL`; `at(d, h)` sets this PC's clock to hour `h` of day `d` after that.
    let at = |rig: &mut Rig, day: u64, hour: u64| {
        let now = rig.fake.wall();
        let target = (now / DAY + day) * DAY + hour * 3600;
        rig.world(|w| w.zone = target.checked_sub(now).unwrap());
        rig.lock();
        rig.world(|w| w.locked = false);
        rig.send(Msg::Unlock);
    };
    let notices = |rig: &Rig| rig.world(|w| w.notices.len());
    at(&mut rig, 1, 3);
    assert_eq!(notices(&rig), 0, "still the night before");
    at(&mut rig, 1, 8);
    assert_eq!(rig.world(|w| w.notices.clone()), [Notice::Morning]);
    at(&mut rig, 1, 9);
    assert_eq!(notices(&rig), 1, "once a day");
    at(&mut rig, 2, 13);
    at(&mut rig, 2, 14);
    assert_eq!(notices(&rig), 1, "the first unlock of that day was not in the morning");

    // Unlocked for all of the day: nothing to say, then or later that day.
    rig.unlock(VaultTime::Hours20);
    at(&mut rig, 3, 8);
    rig.send(Msg::LockVault);
    at(&mut rig, 3, 9);
    assert_eq!(notices(&rig), 1);

    // Unlocked the afternoon before, so it locks during this day.
    at(&mut rig, 4, 14);
    rig.unlock(VaultTime::Hours20);
    rig.world(|w| w.now += 18 * HOUR);
    rig.lock();
    rig.world(|w| w.locked = false);
    rig.send(Msg::Unlock);
    assert_eq!(rig.world(|w| w.notices.last().cloned()), Some(Notice::ClosesToday));
    assert_eq!(notices(&rig), 2);
}

#[test]
fn refresh_starts_the_time_anew_and_ends_nothing() {
    let (mut rig, _) = unlocked("again");
    let first = rig.sign_login(1, 0, 0, 1, Some(tag(0, 1, WALL)));
    rig.click(Choice::Window(WindowTime::Hours8));
    rig.answer(None);
    got(&first);
    rig.after(5 * HOUR);
    let waiting = rig.sign_login(2, 1, 1, 2, None);
    let asks = rig.world(|w| w.asks.len());
    let before = asked(&rig);
    rig.press_unlock();
    rig.answer(None);
    assert_eq!((last_news(&rig), asked(&rig) - before), (News::Ok, 1));
    let until = unlocked_until(&rig);
    assert_eq!(until, Some(rig.fake.now() + 20 * HOUR));
    assert_eq!((rig.broker.vault_keys(), rig.broker.retained()), (2, 1));
    assert!(nothing(&waiting) && rig.world(|w| w.notices.is_empty()));
    assert_eq!(rig.world(|w| (w.asks.len(), w.opened.len())), (asks, 1));
    approve(&mut rig, None);
    assert!(signed(&got(&waiting), &login(1, 1, 2)));

    // A cancelled touch leaves it as it was.
    rig.after(HOUR);
    rig.press_unlock();
    rig.answer(Some(Err(HelloError::Cancelled)));
    assert_eq!(unlocked_until(&rig), until);
    assert_eq!(rig.broker.vault_keys(), 2);
}

#[test]
fn the_picked_time_is_how_long_it_stays_unlocked_and_is_remembered() {
    let (mut rig, dir) = paired("picked");
    rig.unlock(VaultTime::Hours4);
    assert_eq!(unlocked_until(&rig), Some(4 * HOUR));
    assert_eq!(vault_view(&rig).time, VaultTime::Hours4);
    assert_eq!(files::load_time(&dir), VaultTime::Hours4);
    rig.after(4 * HOUR - SECOND);
    assert!(open(&rig));
    rig.after(SECOND);
    assert!(!open(&rig));
    assert_eq!(rig.broker.vault_keys(), 0);
    // A touch that does not come changes nothing.
    rig.manage(Job::Unlock { time: VaultTime::Hour });
    rig.answer(Some(Err(HelloError::Cancelled)));
    assert_eq!((vault_view(&rig).time, files::load_time(&dir)), (VaultTime::Hours4, VaultTime::Hours4));
    let rig = Rig::in_folder(Fake::default(), dir.clone(), vec![record(0)]);
    assert_eq!(vault_view(&rig).time, VaultTime::Hours4);
    assert!(!open(&rig), "locked at every start");
}

#[test]
fn a_version_1_vault_is_written_as_version_2_at_the_next_unlock_and_no_key_file_changes() {
    let (mut rig, dir) = paired("v1");
    // Version 1 as `docs/VAULT.md` had it, with the key files as they are.
    let v2 = read(&dir).unwrap().0;
    drop(rig);
    std::fs::write(files::vault_path(&dir), version_1(&dir)).unwrap();
    let records = vec![record_of(&dir, 0), record_of(&dir, 1)];
    let before = [0, 1].map(|k| std::fs::read(files::key_path(&dir, &public(k))).unwrap());
    rig = Rig::in_folder(Fake::default(), dir.clone(), records);
    assert_eq!(phone_view(&rig).map(|p| p.name), Some("Pixel".into()));
    assert_eq!(std::fs::read(files::vault_path(&dir)).unwrap()[13], 1, "written without a touch");
    rig.press_unlock();
    rig.answer(None);
    assert_eq!((last_news(&rig), asked(&rig), rig.broker.vault_keys()), (News::Ok, 1, 2));
    let (vault, keys) = read(&dir).unwrap();
    assert_eq!(std::fs::read(files::vault_path(&dir)).unwrap()[13], 3);
    assert_eq!((vault.phone, vault.entries, keys.len()), (v2.phone, v2.entries, 2));
    assert_eq!(before, [0, 1].map(|k| std::fs::read(files::key_path(&dir, &public(k))).unwrap()));
    // The phone approves with it.
    let answer = rig.sign_login(1, 0, 0, 1, None);
    approve(&mut rig, None);
    assert!(signed(&got(&answer), &login(0, 0, 1)));
}

#[test]
fn the_log_holds_no_codes_secrets_or_command_lines() {
    let (mut rig, _) = unpaired("log");
    rig.unlock(VaultTime::Hours20);
    let view = offer(&mut rig);
    rig.manage(Job::Pair { offer: view.offer });
    rig.answer(None);
    rig.press_unlock();
    rig.answer(None);
    rig.lock();
    let _answer = rig.sign_login(1, 0, 0, 1, Some(tag(0, 1, WALL)));
    approve(&mut rig, None);
    rig.send(Msg::LockVault);
    let log = rig.world(|w| w.log.iter().map(|e| format!("{e:?}")).collect::<String>());
    for secret in [view.code.as_str(), &view.code.replace('-', ""), "kg1.", "ssh.exe", "100.64"] {
        assert!(!log.contains(secret), "{secret} in the log");
    }
}

#[test]
fn an_unlock_that_is_interrupted_opens_nothing() {
    let (dir, records) = folder("interrupted");
    // No copy yet, so there are key touches to interrupt before the vault's.
    files::save_vault(&dir, &vault_of(&dir, &[])).unwrap();
    let before = std::fs::read(files::vault_path(&dir)).unwrap();
    let mut rig = Rig::in_folder(Fake::default(), dir.clone(), records);
    type Interrupt = fn(&mut Rig);
    let interrupts: [Interrupt; 7] = [
        |r| r.lock(),
        |r| r.send(Msg::Suspend),
        |r| r.send(Msg::LockVault),
        |r| r.send(Msg::CancelJob { ticket: 0 }),
        |r| r.after(HELLO_LONG),
        // No notification: the answer finds the screen locked.
        |r| r.world(|w| w.locked = true),
        // Nor a tick: the answer itself comes too late.
        |r| r.world(|w| w.now += HELLO_LONG),
    ];
    for (n, interrupt) in interrupts.iter().enumerate() {
        rig.press_unlock();
        rig.answer(None);
        interrupt(&mut rig);
        rig.answer(None);
        assert!(matches!(last_news(&rig), News::Failed(_)), "interrupt {n}: {:?}", last_news(&rig));
        assert_eq!(rig.broker.vault_keys(), 0, "interrupt {n}");
        assert!(!open(&rig));
        // No further touch is asked for.
        assert_eq!(asked(&rig), 2, "interrupt {n}");
        assert_eq!(std::fs::read(files::vault_path(&dir)).unwrap(), before);
        // Not a problem to report if the user asked for it.
        assert_eq!(rig.world(|w| w.vault.clone().unwrap().problem.is_none()), n == 2, "interrupt {n}");
        rig.world(|w| {
            w.locked = false;
            w.asked.clear();
        });
        rig.send(Msg::Unlock);
    }
}

#[cfg(unix)]
#[test]
fn a_vault_that_cannot_be_written_opens_nothing() {
    use std::os::unix::fs::PermissionsExt;
    let (dir, records) = folder("unwritable");
    files::save_vault(&dir, &vault_of(&dir, &[0])).unwrap();
    let mut rig = Rig::in_folder(Fake::default(), dir.clone(), records);
    let mode = |m| std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(m)).unwrap();
    rig.press_unlock();
    rig.answer(None);
    mode(0o500);
    rig.answer(None);
    mode(0o700);
    assert!(matches!(last_news(&rig), News::Failed(why) if why.contains("write")));
    assert_eq!(rig.broker.vault_keys(), 0);
    assert!(!open(&rig));
}

#[test]
fn a_key_changed_while_the_first_vault_is_made_is_not_copied() {
    let (mut rig, dir) = unpaired("first-changed");
    rig.press_unlock();
    rig.answer(None);
    rig.answer(None);
    std::fs::remove_file(files::key_path(&dir, &public(0))).unwrap();
    rig.answer(None);
    assert_eq!(last_news(&rig), News::Ok);
    assert_eq!(read(&dir).unwrap().1, [public(1)]);
}

fn scan(rig: &Rig) -> Option<ScanView> {
    rig.world(|w| w.scans.last().cloned().flatten())
}

#[test]
fn a_pairing_gives_the_bridge_a_new_secret_and_shows_the_qr_code_once_it_listens() {
    let (mut rig, _) = unpaired("scan");
    rig.unlock(VaultTime::Hours20);
    rig.send(Msg::StartPairing);
    let (secret, until) = rig.world(|w| w.secrets[0]);
    assert_eq!(until, rig.fake.now() + Duration::from_secs(120));
    assert_eq!(scan(&rig), Some(ScanView::starting()));
    // A second click starts nothing new.
    rig.send(Msg::StartPairing);
    assert_eq!(rig.world(|w| w.secrets.len()), 1);

    for reach in [Reach::NeedsSetup, Reach::PortTaken, Reach::ManualInvalid] {
        rig.send(listening(reach));
        assert_eq!(scan(&rig), Some(ScanView { reach: Some(reach), ..ScanView::starting() }));
    }
    // What is not an address makes no code.
    let address = "tower:1|x".into();
    rig.send(Msg::Phone(FromPhone::Listening {
        fingerprint: [2; 32],
        address,
        reach: Reach::Ready,
        transports: Vec::new(),
        hints: Vec::new(),
    }));
    assert_eq!(scan(&rig).unwrap().qr, None);

    rig.send(listening(Reach::Ready));
    let qr = Qr { endpoints: vec![keygate_wire::qr::Endpoint::parse("100.64.0.1:4000").unwrap()], fingerprint: [2; 32], secret };
    assert_eq!(scan(&rig), Some(ScanView { qr: Some(qr.text()), reach: Some(Reach::Ready), ..ScanView::starting() }));

    // A mid-pairing endpoint change restarts pairing with a fresh secret so the phone and PC cannot hash different addresses.
    rig.send(Msg::Phone(FromPhone::Listening {
        fingerprint: [2; 32],
        address: "192.168.1.99:4000".into(),
        reach: Reach::Ready,
        transports: Vec::new(),
        hints: Vec::new(),
    }));
    assert_eq!(rig.world(|w| w.secrets.len()), 2);
    assert_ne!(rig.world(|w| w.secrets[1].0), secret);

    rig.send(Msg::CancelPairing);
    assert_eq!((scan(&rig), rig.world(|w| w.ended)), (None, 1));
    let (mut other, _) = unpaired("scan-2");
    other.unlock(VaultTime::Hours20);
    other.send(Msg::StartPairing);
    assert_ne!(other.world(|w| w.secrets[0].0), secret);
    assert_ne!(secret, [0; 32]);
}

#[test]
fn manual_endpoint_override_persists_and_clears_with_fresh_secret() {
    let (mut rig, dir) = unpaired("scan-manual");
    rig.unlock(VaultTime::Hours20);
    rig.send(Msg::StartPairing);
    rig.send(listening(Reach::Ready));
    let qr_before = scan(&rig).unwrap().qr;
    assert!(qr_before.is_some());
    assert_eq!(rig.world(|w| w.secrets.len()), 1);

    // Invalid input shows an error while preserving the working QR code and does not touch endpoints.txt.
    rig.send(Msg::SetManualEndpoint("bad host name".into()));
    let after_err = scan(&rig).unwrap();
    assert!(after_err.manual_error.is_some());
    assert_eq!(after_err.qr, qr_before);
    assert!(!dir.join("endpoints.txt").exists());
    assert_eq!(rig.world(|w| w.secrets.len()), 1);

    // Bare IP defaults to port 7390, writes endpoints.txt, and restarts pairing with a new secret.
    rig.send(Msg::SetManualEndpoint("192.168.1.42".into()));
    assert_eq!(std::fs::read_to_string(dir.join("endpoints.txt")).unwrap(), "192.168.1.42:7390\n");
    assert_eq!(rig.world(|w| w.secrets.len()), 2);

    // "Use automatic" backs up endpoints.txt to endpoints.txt.bak and restarts pairing again.
    rig.send(Msg::ClearManualEndpoint);
    assert!(!dir.join("endpoints.txt").exists());
    assert_eq!(std::fs::read_to_string(dir.join("endpoints.txt.bak")).unwrap(), "192.168.1.42:7390\n");
    assert_eq!(rig.world(|w| w.secrets.len()), 3);

    // Step 1 ApplyConnectMode persists bridge-mode.txt and starts pairing for VpnOnly / Custom.
    rig.send(Msg::ApplyConnectMode { mode: keygate_wire::ipc::ConnectMode::VpnOnly, custom: None });
    assert_eq!(std::fs::read_to_string(dir.join("bridge-mode.txt")).unwrap(), "vpn\n");
    assert_eq!(rig.world(|w| w.secrets.len()), 4);
}

#[test]
fn only_a_phone_that_scanned_the_code_that_is_shown_is_offered() {
    let (mut rig, _) = unpaired("scan-bad");
    rig.unlock(VaultTime::Hours20);
    let offered = |rig: &Rig| rig.world(|w| w.offers.iter().flatten().count());
    // No pairing was started.
    rig.send(Msg::Phone(FromPhone::Pair(attempt())));
    // No code is shown yet.
    rig.send(Msg::StartPairing);
    let early = scanned(&rig);
    rig.send(Msg::Phone(FromPhone::Pair(early)));
    rig.send(listening(Reach::Ready));
    let good = scanned(&rig);
    let wrong: [fn(&mut Attempt); 5] = [
        |a| a.secret[31] ^= 1,
        |a| a.secret.truncate(31),
        |a| a.secret.clear(),
        |a| a.fingerprint[0] ^= 1,
        |a| a.address = "100.64.0.2:4000".into(),
    ];
    for change in wrong {
        let mut attempt = good.clone();
        change(&mut attempt);
        rig.send(Msg::Phone(FromPhone::Pair(attempt)));
    }
    assert_eq!(offered(&rig), 0);
    rig.send(Msg::Phone(FromPhone::Pair(good.clone())));
    assert_eq!(offered(&rig), 1);
    // The secret is used up, also after the offer is gone.
    let view = rig.world(|w| w.offers.last().cloned().flatten()).unwrap();
    rig.send(Msg::RefusePairing { offer: view.offer });
    rig.send(Msg::Phone(FromPhone::Pair(good)));
    assert_eq!(offered(&rig), 1);
}

#[test]
fn a_phone_with_unusable_keys_uses_up_the_code_and_the_window_says_so() {
    let (mut rig, _) = unpaired("scan-bad-key");
    rig.unlock(VaultTime::Hours20);
    for change in [|a: &mut Attempt| a.approval = vec![4; 65], |a: &mut Attempt| a.connection.truncate(64)] {
        start_pairing(&mut rig);
        let mut attempt = scanned(&rig);
        change(&mut attempt);
        rig.send(Msg::Phone(FromPhone::Pair(attempt)));
        assert_eq!((rig.world(|w| w.offers.len()), scan(&rig)), (0, None));
    }
}

#[test]
fn the_secret_counts_for_two_minutes_and_not_on_a_locked_screen() {
    let (mut rig, _) = unpaired("scan-late");
    rig.unlock(VaultTime::Hours20);
    start_pairing(&mut rig);
    assert_eq!(rig.broker.wait(), Some(Duration::from_secs(120)));
    let attempt = scanned(&rig);
    rig.world(|w| w.now += Duration::from_secs(120));
    // Before any tick.
    rig.send(Msg::Phone(FromPhone::Pair(attempt)));
    assert_eq!((rig.world(|w| w.offers.len()), scan(&rig), rig.world(|w| w.ended)), (0, None, 1));

    start_pairing(&mut rig);
    rig.after(Duration::from_secs(120));
    assert_eq!((scan(&rig), rig.world(|w| w.ended)), (None, 2));

    start_pairing(&mut rig);
    rig.lock();
    assert_eq!((scan(&rig), rig.world(|w| w.ended)), (None, 3));
    rig.send(Msg::StartPairing);
    assert_eq!(rig.world(|w| w.secrets.len()), 3, "none starts on a locked screen");
}

#[test]
fn the_bridge_is_told_when_a_pairing_ends_however_it_does() {
    let (mut rig, _) = unpaired("scan-ends");
    rig.unlock(VaultTime::Hours20);
    let ended = |rig: &Rig| rig.world(|w| w.ended);
    let view = offer(&mut rig);
    assert_eq!((ended(&rig), scan(&rig)), (0, None), "the phone waits for Confirm");
    rig.send(Msg::RefusePairing { offer: view.offer });
    assert_eq!(ended(&rig), 1);
    offer(&mut rig);
    rig.after(Duration::from_secs(120));
    assert_eq!(ended(&rig), 2);
    let view = offer(&mut rig);
    rig.manage(Job::Pair { offer: view.offer });
    assert_eq!(ended(&rig), 2, "the touch is still going");
    rig.answer(Some(Err(HelloError::Cancelled)));
    assert_eq!(ended(&rig), 3);
    let view = offer(&mut rig);
    rig.manage(Job::Pair { offer: view.offer });
    rig.answer(None);
    // The phone is named before the end, so that the bridge can tell it that it was confirmed.
    assert_eq!((ended(&rig), rig.world(|w| w.paired.last().cloned().flatten().is_some())), (4, true));
    start_pairing(&mut rig);
    assert_eq!(ended(&rig), 4);
}

#[test]
fn the_phone_is_told_what_became_of_its_approval() {
    let (mut rig, dir) = unlocked("told");
    rig.lock();
    let first = rig.sign_login(1, 0, 0, 1, None);
    let id = last_ask(&rig).id;
    let not_accepted = |rig: &Rig| rig.world(|w| w.not_accepted.len());
    // A wrong signature, and a choice this request may not have.
    rig.send(Msg::Phone(FromPhone::Approve { row: id, choice: None, signature: vec![1; 70] }));
    approve(&mut rig, Some(HOUR_LONG));
    assert_eq!((not_accepted(&rig), nothing(&first)), (2, true));
    approve(&mut rig, None);
    got(&first);
    assert_eq!(rig.world(|w| w.phone_signed.last().copied()), Some((id, true)));
    assert_eq!(not_accepted(&rig), 2);
    // A row that is gone says nothing more.
    approve(&mut rig, None);
    assert_eq!(not_accepted(&rig), 2);

    // Denied, and refused by time.
    let _second = rig.sign_login(2, 0, 0, 2, None);
    let id = last_ask(&rig).id;
    rig.send(Msg::Phone(FromPhone::Deny { row: id }));
    assert_eq!(rig.world(|w| w.phone_signed.last().copied()), Some((id, false)));
    let _third = rig.sign_login(3, 0, 0, 3, None);
    let id = last_ask(&rig).id;
    rig.after(Duration::from_secs(100));
    assert_eq!(rig.world(|w| w.phone_signed.last().copied()), Some((id, false)));

    // While a job waits for Hello at the PC.
    rig.world(|w| w.locked = false);
    rig.send(Msg::Unlock);
    let _fourth = rig.sign_login(4, 0, 0, 4, None);
    rig.press_unlock();
    approve(&mut rig, None);
    assert_eq!(not_accepted(&rig), 3);
    rig.send(Msg::CancelJob { ticket: 0 });

    // For a key whose file changed after the unlock.
    let mut other = record(0);
    other.settings.time = WindowTime::Hours8;
    files::save(&dir, &other).unwrap();
    approve(&mut rig, None);
    assert_eq!(not_accepted(&rig), 4);
}

#[test]
fn the_link_is_given_the_keys_and_the_vaults_state() {
    let (mut rig, _) = paired("link-state");
    let keys = rig.world(|w| w.link_keys.clone());
    assert_eq!(keys.iter().map(|k| k.name.as_str()).collect::<Vec<_>>().len(), 2);
    assert_eq!(keys, rig.world(|w| w.keys.keys.clone()));
    assert_eq!(rig.world(|w| w.link_vault), Some((None, 0)));
    rig.press_unlock();
    rig.answer(None);
    assert_eq!(rig.world(|w| w.link_vault), Some((Some(rig.fake.now() + 20 * HOUR), 0)));
    let form = Form { name: "renamed".into(), time: WindowTime::Hour, end_on_lock: false, shared: false, servers: vec![] };
    rig.manage(Job::Edit { key: public(0), form });
    rig.answer(None);
    assert!(rig.world(|w| w.link_keys.iter().any(|k| k.name == "renamed")));
    assert_eq!(rig.world(|w| w.link_vault.map(|v| v.1)), Some(1));
    rig.send(Msg::LockVault);
    assert_eq!(rig.world(|w| w.link_vault), Some((None, 0)));
}

#[test]
fn the_window_hears_that_pushes_are_not_set_up() {
    let (mut rig, _) = paired("push-state");
    let notifications = |rig: &Rig| rig.world(|w| w.vault.clone().unwrap().phone.unwrap().notifications);
    assert!(notifications(&rig), "not before the bridge says so");
    rig.send(Msg::Phone(FromPhone::Push(false)));
    assert!(!notifications(&rig));
    rig.send(Msg::Phone(FromPhone::Push(true)));
    assert!(notifications(&rig));
}

fn phone_closed(world: &World, id: RequestId) -> bool {
    world.phone_closed.contains(&id)
}

fn record_of(dir: &Path, k: u8) -> Record {
    Record::decode(&std::fs::read(files::key_path(dir, &public(k))).unwrap()).unwrap()
}

/// The vault of both keys with the paired phone, as version 1 wrote it: no byte that says whether there is a phone.
fn version_1(dir: &Path) -> Vec<u8> {
    let phone = paired_phone();
    let (challenge, nonce) = ([9; 32], [1; 12]);
    let mut out = b"keygate-vault\x01".to_vec();
    out.extend(challenge);
    out.extend(nonce);
    out.extend(phone.pairing);
    out.extend(phone.approval);
    out.extend(phone.connection);
    out.extend((phone.name.len() as u32).to_be_bytes());
    out.extend(phone.name.as_bytes());
    out.extend(2u32.to_be_bytes());
    let mut seeds = vec![];
    for k in [0, 1] {
        out.extend(public(k));
        out.extend(hash_of(dir, k));
        seeds.extend(user_key(k).to_bytes());
    }
    let mut key = [0; 32];
    let signature = hello_signature(&vault::hello_message(&challenge));
    Hkdf::<Sha256>::new(Some(&challenge), &signature).expand(b"keygate-vault-key-v1", &mut key).unwrap();
    let cipher = Aes256Gcm::new_from_slice(&key).unwrap();
    let sealed = cipher.encrypt(Nonce::from_slice(&nonce), Payload { msg: &seeds, aad: &out }).unwrap();
    out.extend(sealed);
    out
}

#[test]
fn without_a_phone_a_waiting_request_asks_no_phone_and_runs_out() {
    let (mut rig, _) = unpaired("waits-alone");
    let answer = rig.sign_login(1, 0, 0, 1, None);
    assert_eq!(rig.world(|w| (w.shown.len(), w.asks.len(), w.unlock_asked)), (1, 0, 0));
    rig.after(Duration::from_secs(100));
    assert_eq!(got(&answer), failure());
    assert_eq!(rig.results(), ["no answer in time"]);
}

#[test]
fn the_vault_cannot_lock_between_the_check_and_the_change_of_a_key() {
    let (mut rig, _) = unpaired("edit-late");
    rig.unlock(VaultTime::Hour);
    rig.after(HOUR - SECOND);
    rig.manage(Job::Remove { key: public(0) });
    // The vault's time is up while the file is being moved, before the machine is told.
    rig.world(|w| w.log_takes = 2 * SECOND);
    rig.answer(None);
    assert!(matches!(last_news(&rig), News::Done { .. }), "{:?}", last_news(&rig));
    let answer = rig.sign_login(1, 0, 0, 1, None);
    assert_eq!(got(&answer), failure());
    assert_eq!(rig.results().last(), Some(&"not allowed"), "the machine still knows the removed key");
}

#[test]
fn a_row_that_waits_for_the_vault_is_refused_when_the_screen_locks_and_the_phone_hears_why() {
    let (mut rig, _) = paired("closed-later");
    let answer = rig.sign_login(1, 0, 0, 1, None);
    rig.lock();
    assert_eq!(got(&answer), failure());
    assert_eq!(rig.results(), ["refused: vault locked"]);
    assert_eq!(rig.world(|w| w.missing.clone()), [(public(0), true)]);
}

#[test]
fn an_oversized_phone_request_is_refused_immediately_while_locked() {
    let (mut rig, _) = unlocked("oversized-phone");
    rig.lock();
    let (reply, answer) = std::sync::mpsc::channel();
    let req = login(0, 0, 1);
    let raw = keygate_host::broker::Raw { bind: None, sign: vec![0; keygate_wire::ipc::MAX_REQUEST + 1] };
    rig.send(Msg::Sign { conn: 1, request: req, raw, tag: None, command: "ssh host".into(), reply });
    assert_eq!(got(&answer), failure());
    assert_eq!(rig.results().last(), Some(&"request too large for phone"));
}
