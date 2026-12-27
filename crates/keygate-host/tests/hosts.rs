use base64ct::{Base64, Encoding};
use keygate_host::hosts::*;

fn blob(n: u8) -> Vec<u8> {
    let mut b = vec![0, 0, 0, 11];
    b.extend(b"ssh-ed25519");
    b.extend([0, 0, 0, 32]);
    b.extend([n; 32]);
    b
}

fn file() -> String {
    let (a, b, c) = (Base64::encode_string(&blob(1)), Base64::encode_string(&blob(2)), Base64::encode_string(&blob(3)));
    format!(
        "# a comment\n\ntower,192.168.1.2 ssh-ed25519 {a}\r\n[faye]:2222 ssh-ed25519 {b} note\ntower ssh-rsa AAAAB3NzaC1yc2E=\n\
         @cert-authority *.lan ssh-ed25519 {c}\n@revoked old ssh-ed25519 {c}\n|1|abc=|def= ssh-ed25519 {c}\nbroken ssh-ed25519 !!!\n\
         alias ssh-ed25519 {a}\n"
    )
}

#[test]
fn keys_by_exact_name() {
    let f = file();
    assert_eq!(keys_for(&f, "tower"), [blob(1)]);
    assert_eq!(keys_for(&f, "192.168.1.2"), [blob(1)]);
    assert_eq!(keys_for(&f, "[faye]:2222"), [blob(2)]);
    for name in ["faye", "towe", "old", "x.lan", "*.lan", ""] {
        assert!(keys_for(&f, name).is_empty(), "{name}");
    }
}

#[test]
fn names_by_key() {
    let f = file();
    assert_eq!(names_for(&f, &blob(1)), ["tower", "192.168.1.2", "alias"]);
    assert_eq!(names_for(&f, &blob(2)), ["[faye]:2222"]);
    assert!(names_for(&f, &blob(3)).is_empty());
}

#[test]
fn fingerprint_as_openssh_writes_it() {
    // printf '' | openssl dgst -sha256 -binary | base64
    assert_eq!(fingerprint(b""), "SHA256:47DEQpj8HBSa+/TImW+5JCeuQeRkm5NMpJWZG3hSuFU");
}
