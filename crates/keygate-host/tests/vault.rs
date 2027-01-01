//! The vault file of `docs/VAULT.md`, the remembered unlock time and the pairing code.

mod common;

use common::*;
use keygate_core::machine::VaultTime;
use keygate_host::files;
use keygate_host::pairing::{self, Attempt};
use keygate_host::vault::*;
use zeroize::Zeroizing;

fn keys() -> Vec<(Entry, Zeroizing<[u8; 32]>)> {
    (0..2)
        .map(|k| {
            let public = user_key(k).verifying_key().to_bytes();
            (Entry { public, file_hash: [k + 1; 32] }, Zeroizing::new(user_key(k).to_bytes()))
        })
        .collect()
}

fn signature(challenge: &[u8; 32]) -> Vec<u8> {
    hello_signature(&hello_message(challenge))
}

fn sealed() -> Vault {
    Vault::seal(Some(paired_phone()), [7; 32], &keys(), &signature(&[7; 32])).unwrap()
}

#[test]
fn what_was_sealed_comes_back() {
    let vault = sealed();
    let read = Vault::decode(&vault.encode()).unwrap();
    assert_eq!(read, vault);
    assert_eq!((read.phone.as_ref(), read.challenge), (Some(&paired_phone()), [7; 32]));
    assert_eq!(read.entries, keys().into_iter().map(|k| k.0).collect::<Vec<_>>());
    let seeds = read.open(&signature(&read.challenge)).unwrap();
    assert_eq!(seeds, keys().into_iter().map(|k| k.1).collect::<Vec<_>>());
}

/// Written by the release before this one, which knew version 1 only: the phone of the tests, challenge `09`, keys 0 and 1
/// with file hashes of `01` and `02`.
const VERSION_1: &str = "\
     6b6579676174652d7661756c74010909090909090909090909090909090909090909090909090909090909090909ce1a187a\
     c51ac50b15e2f2cc030303030303030303030303030303030407810ea974cea5773e63b897f37e3be9a09e7a5fe9b971a44d\
     1065ac2a3a9311637e47a4f99464a0fdce44a88ec7d703a9183c1d06552d9e2d6b76069481c57704b0514c4c13540f2397f5\
     4719f3332e7ef38e42ad9dc08b71e660ce16b9e88d094e7f3adc888e944d45d5e4594e3fbe289180bb1cd7fc55d1b5c7cb50\
     1c09ca5000000005506978656c0000000243a72e714401762df66b68c26dfbdf2682aaec9f2474eca4613e424a0fbafd3c01\
     0101010101010101010101010101010101010101010101010101010101010166be7e332c7a453332bd9d0a7f7db055f5c5ef\
     1a06ada66d98b39fb6810c473a020202020202020202020202020202020202020202020202020202020202020247f07e3058\
     e835d62ae04f7cf9af48539875b89d4072a60548405e5cc9cd912b03b81a804c1bf73333df988cda439aca17f4a32d660d3f\
     0964d7fad0cee0e327d17bc0fd1913eca6cafcae5d9d7125bf";

fn from_hex(text: &str) -> Vec<u8> {
    (0..text.len()).step_by(2).map(|i| u8::from_str_radix(&text[i..i + 2], 16).unwrap()).collect()
}

#[test]
fn a_version_1_file_is_still_read_with_its_phone() {
    let bytes = from_hex(VERSION_1);
    let vault = Vault::decode(&bytes).unwrap();
    assert!(vault.outdated());
    assert_eq!((vault.phone.as_ref(), vault.challenge), (Some(&paired_phone()), [9; 32]));
    assert_eq!(vault.entries, keys().into_iter().map(|k| k.0).collect::<Vec<_>>());
    let seeds = vault.open(&signature(&[9; 32])).unwrap();
    assert_eq!(seeds, keys().into_iter().map(|k| k.1).collect::<Vec<_>>());
    // As read, byte for byte; what is sealed now is version 3.
    assert_eq!(vault.encode(), bytes);
    assert!(!sealed().outdated());
    assert_eq!((bytes[13], sealed().encode()[13]), (1, 3));
}

#[test]
fn every_changed_byte_of_a_version_1_file_is_refused() {
    let bytes = from_hex(VERSION_1);
    for at in 0..bytes.len() {
        for flip in [1, 3, 0x80] {
            let mut changed = bytes.clone();
            changed[at] ^= flip;
            let opened = Vault::decode(&changed).and_then(|v| v.open(&signature(&v.challenge)));
            assert!(opened.is_err(), "byte {at}");
        }
    }
}

#[test]
fn a_vault_without_a_phone_comes_back_and_no_byte_of_it_can_be_changed() {
    let vault = Vault::seal(None, [7; 32], &keys(), &signature(&[7; 32])).unwrap();
    let bytes = vault.encode();
    let read = Vault::decode(&bytes).unwrap();
    assert_eq!((read.phone.as_ref(), read.outdated()), (None, false));
    assert_eq!(read.open(&signature(&[7; 32])).unwrap(), keys().into_iter().map(|k| k.1).collect::<Vec<_>>());
    for at in 0..bytes.len() {
        for flip in [1, 3, 0x80] {
            let mut changed = bytes.clone();
            changed[at] ^= flip;
            let opened = Vault::decode(&changed).and_then(|v| v.open(&signature(&v.challenge)));
            assert!(opened.is_err(), "byte {at}");
        }
    }
}

#[test]
fn a_phone_cannot_be_added_to_or_taken_from_a_file_as_it_stands() {
    let with = sealed().encode();
    let without = Vault::seal(None, [7; 32], &keys(), &signature(&[7; 32])).unwrap().encode();
    // The byte that says whether there is a phone follows magic, version, challenge and nonce.
    let at = 13 + 1 + 32 + 12;
    assert_eq!((with[at], without[at]), (1, 0));
    let fields = 16 + 65 + 65 + 4 + "Pixel".len() + 1;
    let spliced = [&without[..at], &[1], &with[at + 1..at + 1 + fields], &without[at + 1..]].concat();
    let cut = [&with[..at], &[0], &with[at + 1 + fields..]].concat();
    for changed in [spliced, cut] {
        assert_eq!(Vault::decode(&changed).unwrap().open(&signature(&[7; 32])), Err(VaultError::Decrypt));
    }
}

#[test]
fn the_remembered_time_is_20_unless_the_file_says_one_of_the_others() {
    let dir = temp("vault-time");
    assert_eq!(files::load_time(&dir), VaultTime::Hours20);
    for time in VaultTime::ALL {
        files::save_time(&dir, time).unwrap();
        assert_eq!(files::load_time(&dir), time);
    }
    let path = dir.join("unlock-hours.txt");
    for (text, time) in [("1", VaultTime::Hour), ("4\n", VaultTime::Hours4), ("8\r\n", VaultTime::Hours8)] {
        std::fs::write(&path, text).unwrap();
        assert_eq!(files::load_time(&dir), time, "{text:?}");
    }
    let bad: [&[u8]; 12] = [b"", b"0", b"2", b"24", b"200", b"-1", b"+1", b"01", b"1 4", b"four", b"\xff\xfe", &[b'4'; 100]];
    for text in bad {
        std::fs::write(&path, text).unwrap();
        assert_eq!(files::load_time(&dir), VaultTime::Hours20, "{text:?}");
    }
    std::fs::remove_file(&path).unwrap();
    std::fs::create_dir(&path).unwrap();
    assert_eq!(files::load_time(&dir), VaultTime::Hours20);
}

#[test]
fn an_emptied_file_is_no_vault_and_a_damaged_one_is_refused() {
    let dir = temp("vault-empty");
    std::fs::write(files::vault_path(&dir), b"").unwrap();
    assert_eq!(files::load_vault(&dir), Ok(None));
    std::fs::write(files::vault_path(&dir), b"k").unwrap();
    assert!(files::load_vault(&dir).is_err());
}

#[test]
fn an_unreadable_removed_phones_file_refuses_to_load_the_vault() {
    let dir = temp("vault-removed-bad");
    files::save_vault(&dir, &sealed()).unwrap();
    // Invalid UTF-8 in removed-phones.txt must fail closed rather than treating the list as empty.
    std::fs::write(dir.join("removed-phones.txt"), [0xff, 0xfe]).unwrap();
    assert!(files::load_vault(&dir).is_err());
    // A directory at that path is also unreadable.
    std::fs::remove_file(dir.join("removed-phones.txt")).unwrap();
    std::fs::create_dir(dir.join("removed-phones.txt")).unwrap();
    assert!(files::load_vault(&dir).is_err());
}

#[cfg(unix)]
#[test]
fn vault_and_store_files_are_private_on_unix() {
    use std::os::unix::fs::PermissionsExt;
    let dir = temp("vault-unix-perms").join("sub");
    files::save_vault(&dir, &sealed()).unwrap();
    files::save_time(&dir, VaultTime::Hours4).unwrap();
    assert_eq!(std::fs::metadata(&dir).unwrap().permissions().mode() & 0o777, 0o700);
    assert_eq!(std::fs::metadata(files::vault_path(&dir)).unwrap().permissions().mode() & 0o777, 0o600);
    assert_eq!(std::fs::metadata(dir.join("unlock-hours.txt")).unwrap().permissions().mode() & 0o777, 0o600);
}

#[test]
fn a_vault_without_keys_is_fine() {
    let vault = Vault::seal(Some(paired_phone()), [7; 32], &[], &signature(&[7; 32])).unwrap();
    assert_eq!(Vault::decode(&vault.encode()).unwrap().open(&signature(&[7; 32])), Ok(vec![]));
}

#[test]
fn every_changed_byte_is_refused() {
    let bytes = sealed().encode();
    for at in 0..bytes.len() {
        for flip in [1, 0x80] {
            let mut changed = bytes.clone();
            changed[at] ^= flip;
            let opened = Vault::decode(&changed).and_then(|v| v.open(&signature(&v.challenge)));
            assert!(opened.is_err(), "byte {at}");
        }
    }
}

#[test]
fn a_wrong_signature_opens_nothing() {
    assert_eq!(sealed().open(&[0; 32]), Err(VaultError::Decrypt));
    // Nor does the signature that would open a key file with the same challenge: the messages differ.
    let other = hello_signature(&keygate_host::store::hello_message(&[7; 32]));
    assert_eq!(sealed().open(&other), Err(VaultError::Decrypt));
}

#[test]
fn a_cut_extended_or_oversized_file_is_refused() {
    let bytes = sealed().encode();
    for n in 0..bytes.len() {
        let cut = Vault::decode(&bytes[..n]).and_then(|v| v.open(&signature(&v.challenge)));
        assert!(cut.is_err(), "{n} bytes");
    }
    let long = [bytes, vec![0; MAX_VAULT]].concat();
    assert_eq!(Vault::decode(&long), Err(VaultError::Format));
    let many: Vec<_> = (0..2000u32)
        .map(|n| {
            let mut seed = [0; 32];
            seed[..4].copy_from_slice(&n.to_be_bytes());
            let public = ed25519_dalek::SigningKey::from_bytes(&seed).verifying_key().to_bytes();
            (Entry { public, file_hash: [0; 32] }, Zeroizing::new(seed))
        })
        .collect();
    assert_eq!(Vault::seal(Some(paired_phone()), [7; 32], &many, &signature(&[7; 32])), Err(VaultError::Format));
}

/// Right in every other way, so that only the size can be what refuses it.
#[test]
fn a_file_is_read_up_to_the_largest_size() {
    let bytes = sealed().encode();
    // Magic, version, challenge, nonce, mark, pairing id and both keys; then the name and its length.
    let at = 13 + 1 + 32 + 12 + 1 + 16 + 65 + 65;
    let rest = &bytes[at + 4 + paired_phone().name.len()..];
    let sized = |size: usize| {
        let name = size - at - 4 - rest.len();
        [&bytes[..at], &(name as u32).to_be_bytes(), &vec![b'x'; name], rest].concat()
    };
    assert!(Vault::decode(&sized(MAX_VAULT)).is_ok());
    assert_eq!(Vault::decode(&sized(MAX_VAULT + 1)), Err(VaultError::Format));
}

#[test]
fn a_new_nonce_at_every_write() {
    assert_ne!(sealed().encode(), sealed().encode());
}

#[test]
fn a_seed_that_is_not_its_entrys_is_refused() {
    let mut mixed = keys();
    mixed[0].1 = mixed[1].1.clone();
    let vault = Vault::seal(Some(paired_phone()), [7; 32], &mixed, &signature(&[7; 32])).unwrap();
    assert_eq!(vault.open(&signature(&[7; 32])), Err(VaultError::Decrypt));
}

#[test]
fn saved_and_loaded_and_gone_once_removed() {
    let dir = temp("vault-files");
    assert_eq!(files::load_vault(&dir), Ok(None));
    let vault = sealed();
    files::save_vault(&dir, &vault).unwrap();
    assert_eq!(files::load_vault(&dir), Ok(Some(vault.clone())));
    // The key files are not disturbed by it.
    assert_eq!(files::load(&dir).unwrap(), (vec![], vec![]));
    files::remove_vault(&dir, &paired_phone().pairing).unwrap();
    assert_eq!(files::load_vault(&dir), Ok(None));
    std::fs::write(files::vault_path(&dir), b"nonsense").unwrap();
    assert!(files::load_vault(&dir).is_err());
}

#[cfg(unix)]
#[test]
fn a_vault_that_cannot_be_deleted_is_not_taken_up_again() {
    use std::os::unix::fs::PermissionsExt;
    let dir = temp("vault-stuck");
    let vault = sealed();
    files::save_vault(&dir, &vault).unwrap();
    let mode = |path: &std::path::Path, m| std::fs::set_permissions(path, std::fs::Permissions::from_mode(m)).unwrap();

    // Cannot be deleted, but can be emptied.
    mode(&dir, 0o500);
    let why = files::remove_vault(&dir, &paired_phone().pairing).unwrap_err();
    mode(&dir, 0o700);
    assert!(why.contains("could not be deleted"), "{why}");
    assert!(!matches!(files::load_vault(&dir), Ok(Some(_))));

    // Nothing can be written at all: said plainly.
    files::save_vault(&dir, &vault).unwrap();
    mode(&files::vault_path(&dir), 0o400);
    mode(&dir, 0o500);
    let why = files::remove_vault(&dir, &paired_phone().pairing).unwrap_err();
    mode(&dir, 0o700);
    assert!(why.contains("Delete it by hand"), "{why}");
}

#[test]
fn a_removed_pairing_stays_removed_when_the_file_comes_back() {
    let dir = temp("vault-marked");
    let vault = sealed();
    files::save_vault(&dir, &vault).unwrap();
    files::mark_removed(&dir, &paired_phone().pairing).unwrap();
    assert_eq!(files::load_vault(&dir), Ok(None));
}

fn attempt() -> Attempt {
    let mut approval = vec![4];
    approval.extend([2; 64]);
    let mut connection = vec![4];
    connection.extend([3; 64]);
    Attempt {
        secret: vec![1; 32],
        fingerprint: vec![9; 32],
        address: "100.64.0.1:4000".into(),
        approval,
        connection,
        name: "Pixel".into(),
        unlock: None,
    }
}

/// Made with Python's hashlib from `docs/VAULT.md`.
const CODE: &str = "K9DT-DQLW-R7ED";

#[test]
fn the_pairing_code_is_as_documented() {
    assert_eq!(pairing::code(&attempt()), CODE);
}

#[test]
fn every_field_changes_the_pairing_code() {
    let changes: [fn(&mut Attempt); 7] = [
        |a| a.secret[0] ^= 1,
        |a| a.fingerprint[0] ^= 1,
        |a| a.address.push('1'),
        |a| a.approval[64] ^= 1,
        |a| a.connection[64] ^= 1,
        |a| a.name.push('!'),
        // The same bytes, split elsewhere.
        |a| {
            a.secret.push(9);
            a.fingerprint.pop();
        },
    ];
    let unchanged = pairing::code(&attempt());
    for (n, change) in changes.iter().enumerate() {
        let mut changed = attempt();
        change(&mut changed);
        assert_ne!(pairing::code(&changed), unchanged, "change {n}");
    }
}
