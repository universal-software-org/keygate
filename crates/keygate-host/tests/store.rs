use ed25519_dalek::SigningKey;
use keygate_core::machine::WindowTime;
use keygate_host::store::*;

const SEED: [u8; 32] = [3; 32];
const SIG: &[u8] = &[9; 256];

fn settings() -> Settings {
    Settings {
        comment: "me@pc".into(),
        time: WindowTime::Hour,
        end_on_lock: false,
        shared: false,
        pinned: vec![Pinned { name: "tower".into(), key: vec![1, 2, 3, 4] }],
    }
}

fn record() -> Record {
    Record::seal(&SEED, settings(), [5; 32], SIG).unwrap()
}

#[test]
fn round_trip() {
    let r = Record::decode(&record().encode()).unwrap();
    assert_eq!(r.settings, settings());
    assert_eq!(r.public, SigningKey::from_bytes(&SEED).verifying_key().to_bytes());
    assert_eq!(r.challenge, [5; 32]);
    assert_eq!(*r.unlock(SIG).unwrap(), SEED);
}

/// Right in every other way, so that only the size can be what refuses it.
#[test]
fn a_file_is_read_up_to_the_largest_size() {
    let bytes = record().encode();
    // Magic, version and public key; then the comment and its length.
    let at = 11 + 1 + 32;
    let rest = &bytes[at + 4 + settings().comment.len()..];
    let sized = |size: usize| {
        let comment = size - at - 4 - rest.len();
        [&bytes[..at], &(comment as u32).to_be_bytes(), &vec![b'x'; comment], rest].concat()
    };
    assert!(Record::decode(&sized(MAX_FILE)).is_ok());
    assert_eq!(Record::decode(&sized(MAX_FILE + 1)), Err(StoreError::Format));
}

#[test]
fn the_seed_is_not_in_the_file() {
    let bytes = record().encode();
    assert!(!bytes.windows(8).any(|w| w == &SEED[..8]));
}

#[test]
fn another_signature_fails() {
    assert_eq!(record().unlock(&[8; 256]).unwrap_err(), StoreError::Decrypt);
}

#[test]
fn a_changed_byte_anywhere_never_decrypts() {
    let good = record().encode();
    for at in 0..good.len() {
        for bit in [1u8, 0x80] {
            let mut bad = good.clone();
            bad[at] ^= bit;
            if let Ok(r) = Record::decode(&bad) {
                assert!(r.unlock(SIG).is_err(), "byte {at} bit {bit} still decrypts");
            }
        }
    }
    for len in 0..good.len() {
        assert_eq!(Record::decode(&good[..len]), Err(StoreError::Format), "cut at {len}");
    }
    assert_eq!(Record::decode(&[good.as_slice(), &[0]].concat()), Err(StoreError::Format));
}

#[test]
fn policy_tampering_fails() {
    let changes: [fn(&mut Settings); 7] = [
        |s| s.time = WindowTime::Hours20,
        |s| s.shared = true,
        |s| s.end_on_lock = true,
        |s| s.comment = "other".into(),
        |s| s.pinned[0].key = vec![9, 9, 9, 9],
        |s| s.pinned[0].name = "github".into(),
        |s| s.pinned.push(Pinned { name: "evil".into(), key: vec![6] }),
    ];
    for (n, change) in changes.iter().enumerate() {
        let mut r = record();
        change(&mut r.settings);
        let r = Record::decode(&r.encode()).unwrap();
        assert_eq!(r.unlock(SIG).unwrap_err(), StoreError::Decrypt, "change {n}");
    }
}

#[test]
fn a_public_key_that_is_not_the_seeds_fails() {
    let mut r = record();
    r.public = SigningKey::from_bytes(&[4; 32]).verifying_key().to_bytes();
    assert!(r.unlock(SIG).is_err());
}

#[test]
fn challenges_are_random_and_domain_separated() {
    assert_ne!(new_challenge().unwrap(), new_challenge().unwrap());
    let m = hello_message(&[5; 32]);
    assert!(m.starts_with(b"keygate-"));
    assert!(m.ends_with(&[5; 32]));
}

#[test]
fn every_time_is_kept_and_old_files_still_mean_the_same() {
    // A key file has the comment's length and text after magic, version and public key, and then this byte.
    let at = 11 + 1 + 32 + 4 + settings().comment.len();
    let bytes = WindowTime::ALL.map(|time| {
        let record = Record::seal(&SEED, Settings { time, ..settings() }, [1; 32], SIG).unwrap();
        let read = Record::decode(&record.encode()).unwrap();
        assert_eq!(read.settings.time, time);
        assert!(read.unlock(SIG).is_ok());
        record.encode()[at]
    });
    // 0 was a write key with 1 hour, 1 a read-only key with 20 hours.
    assert_eq!(bytes, [2, 0, 3, 4, 1]);
}

#[test]
fn a_shared_key_is_kept_and_only_it_needs_the_newer_file() {
    let shared = Record::seal(&SEED, Settings { shared: true, ..settings() }, [5; 32], SIG).unwrap();
    let read = Record::decode(&shared.encode()).unwrap();
    assert!(read.settings.shared);
    assert_eq!(*read.unlock(SIG).unwrap(), SEED);
    // The byte after the magic is the version: an older keygate refuses the file rather than read the key as not shared.
    assert_eq!((record().encode()[11], shared.encode()[11]), (3, 4));
}
