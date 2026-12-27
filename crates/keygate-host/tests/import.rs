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
