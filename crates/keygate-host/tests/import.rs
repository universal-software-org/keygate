//! The keys below were made with `ssh-keygen` for this test and are used nowhere.
use base64ct::{Base64, Encoding};
use ed25519_dalek::SigningKey;
use keygate_host::import::*;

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
const ECDSA: &str = "-----BEGIN OPENSSH PRIVATE KEY-----
b3BlbnNzaC1rZXktdjEAAAAABG5vbmUAAAAEbm9uZQAAAAAAAAABAAAAaAAAABNlY2RzYS
1zaGEyLW5pc3RwMjU2AAAACG5pc3RwMjU2AAAAQQRFZumHpV2fNVqfVr3mKcz5BOurclXb
P2u5teT3ohACYLdsm5t+eu27phn7gPkC1FdUXNOS7sbuUq7EtxNcL9rRAAAAoKM3XA6jN1
wOAAAAE2VjZHNhLXNoYTItbmlzdHAyNTYAAAAIbmlzdHAyNTYAAABBBEVm6YelXZ81Wp9W
veYpzPkE66tyVds/a7m15PeiEAJgt2ybm3567bumGfuA+QLUV1Rc05Luxu5SrsS3E1wv2t
EAAAAhAIqlyjGRDF+WiJxj7Wtv9a4atdlmoZvIFKnrG+Yg1K/aAAAAB2ZpeHR1cmU=
-----END OPENSSH PRIVATE KEY-----
";

#[test]
fn the_seed_gives_the_public_key_ssh_keygen_wrote() {
    for text in [ED.to_string(), ED.replace('\n', "\r\n"), format!("{ED}\n\n")] {
        let seed = seed_from_openssh(&text).unwrap();
        let public = SigningKey::from_bytes(&seed).verifying_key().to_bytes();
        assert!(Base64::decode_vec(PUBLIC).unwrap().ends_with(&public));
    }
}

#[test]
fn only_unencrypted_ed25519() {
    assert_eq!(seed_from_openssh(ENCRYPTED).unwrap_err(), ImportError::Encrypted);
    // Without ECDSA support the parser may not get as far as naming the type.
    assert!(seed_from_openssh(ECDSA).is_err());
    for junk in ["", "hello", PUBLIC, &ED[..100]] {
        assert_eq!(seed_from_openssh(junk).unwrap_err(), ImportError::Format);
    }
}

/// `ssh-keygen -N 'correct horse' -C locked@test`.
const LOCKED: &str = include_str!("common/locked.key");
const LOCKED_PUBLIC: &str = "AAAAC3NzaC1lZDI1NTE5AAAAIKiCMqtx61k7JtaB+4fa4wgp8D650WmP8s9h0A16li6H";

#[test]
fn a_key_is_inspected_without_its_passphrase() {
    let plain = inspect_openssh(&ED.replace('\n', "\r\n")).unwrap();
    assert!(Base64::decode_vec(PUBLIC).unwrap().ends_with(&plain.public));
    assert_eq!((plain.comment.as_str(), plain.encrypted), ("fixture", false));
    assert!(plain.fingerprint.starts_with("SHA256:"), "{}", plain.fingerprint);

    let locked = inspect_openssh(LOCKED).unwrap();
    assert!(Base64::decode_vec(LOCKED_PUBLIC).unwrap().ends_with(&locked.public));
    // The comment is inside the encrypted part.
    assert_eq!((locked.comment.as_str(), locked.encrypted), ("", true));

    assert_eq!(inspect_openssh(ECDSA).unwrap_err(), ImportError::NotEd25519);
    assert_eq!(inspect_openssh("hello").unwrap_err(), ImportError::Format);
}

#[test]
fn the_passphrase_opens_an_encrypted_key() {
    let seed = seed_from_openssh_with_passphrase(LOCKED, Some("correct horse")).unwrap();
    let public = SigningKey::from_bytes(&seed).verifying_key().to_bytes();
    assert!(Base64::decode_vec(LOCKED_PUBLIC).unwrap().ends_with(&public));
    for none in [None, Some("")] {
        assert_eq!(seed_from_openssh_with_passphrase(LOCKED, none).unwrap_err(), ImportError::Encrypted);
    }
    assert_eq!(seed_from_openssh_with_passphrase(LOCKED, Some("wrong")).unwrap_err(), ImportError::WrongPassphrase);
    assert_eq!(*seed_from_openssh_with_passphrase(ED, Some("not needed")).unwrap(), *seed_from_openssh(ED).unwrap());
}

#[test]
fn the_ssh_folder_offers_the_ed25519_keys_keygate_does_not_have() {
    let dir = std::env::temp_dir().join(format!("keygate-ssh-dir-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(dir.join("folder")).unwrap();
    for (name, text) in [
        ("zeta", LOCKED),
        ("alpha", ED),
        ("alpha.pub", ED),
        ("config", ED),
        ("known_hosts.old", ED),
        ("authorized_keys2", ED),
        ("ecdsa", ECDSA),
        ("junk", "hello"),
        ("folder/nested", ED),
    ] {
        std::fs::write(dir.join(name), text).unwrap();
    }
    std::fs::write(dir.join("huge"), format!("{ED}{}", " ".repeat(20_000))).unwrap();
    #[cfg(unix)]
    std::os::unix::fs::symlink(dir.join("alpha"), dir.join("link")).unwrap();

    let found = discover_ssh_keys(&dir, &[]);
    let seen: Vec<_> = found.iter().map(|k| (k.file_name.as_str(), k.comment.as_str(), k.encrypted)).collect();
    assert_eq!(seen, [("alpha", "fixture", false), ("zeta", "", true)]);
    assert_eq!(found[0].path, dir.join("alpha"));
    assert_eq!(found[0].fingerprint, inspect_openssh(ED).unwrap().fingerprint);

    let had = inspect_openssh(ED).unwrap().public;
    let names: Vec<_> = discover_ssh_keys(&dir, &[had]).into_iter().map(|k| k.file_name).collect();
    assert_eq!(names, ["zeta"]);
    assert!(discover_ssh_keys(&dir.join("missing"), &[]).is_empty());
    std::fs::remove_dir_all(&dir).unwrap();
}
