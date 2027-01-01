mod common;
#[path = "common/fixtures.rs"]
mod fixtures;

use common::*;
use keygate_core::agent::*;

const SID: &[u8] = &[7; 32];

fn sign_of(conn: &mut Connection, msg: &[u8]) -> SignRequest {
    match conn.handle(msg) {
        Incoming::Sign(r) => r,
        other => panic!("not a sign request: {other:?}"),
    }
}

fn reply_of(conn: &mut Connection, msg: &[u8]) -> Vec<u8> {
    match conn.handle(msg) {
        Incoming::Reply(r) => r,
        other => panic!("not a reply: {other:?}"),
    }
}

fn hex(s: &str) -> Vec<u8> {
    (0..s.len() / 2).map(|i| u8::from_str_radix(&s[2 * i..2 * i + 2], 16).unwrap()).collect()
}

/// A connection bound to host 2, and the key blob of key 1.
fn bound() -> (Connection, Vec<u8>, Vec<u8>) {
    let mut c = Connection::new();
    assert_eq!(reply_of(&mut c, &bind(&signing_key(2), SID, false)), success());
    (c, blob(&signing_key(1)), blob(&signing_key(2)))
}

#[test]
fn list_identities_and_replies() {
    assert!(matches!(Connection::new().handle(&[11]), Incoming::ListIdentities));
    let key = blob(&signing_key(1));
    let mut want = vec![12, 0, 0, 0, 1];
    want.extend(strings(&[&key, b"me@pc"]));
    assert_eq!(identities(&[(KeyId::new(key), "me@pc")]), want);
    let mut want = vec![14];
    want.extend(strings(&[&strings(&[b"ssh-ed25519", &[9; 64]])]));
    assert_eq!(signature(&[9; 64]), want);
    assert_eq!((failure(), success()), (vec![5], vec![6]));
    assert_eq!(frame(&[5]), [0, 0, 0, 1, 5]);
}

#[test]
fn everything_else_fails() {
    let mut other_ext = vec![27];
    put(&mut other_ext, b"query");
    for msg in [&[][..], &[11, 0], &[17], &[18], &[19], &[22], &[23], &[25], &[200], &other_ext, &[13], &[27]] {
        assert_eq!(reply_of(&mut Connection::new(), msg), failure(), "{msg:?}");
    }
    let mut trailing = sign_msg(&blob(&signing_key(1)), b"x");
    trailing.push(0);
    assert_eq!(reply_of(&mut Connection::new(), &trailing), failure());
}

#[test]
fn size_limit() {
    assert_eq!(MAX_MESSAGE, 256 * 1024);
    assert_eq!(frame_len(0u32.to_be_bytes()), None);
    assert_eq!(frame_len((MAX_MESSAGE as u32).to_be_bytes()), Some(MAX_MESSAGE));
    assert_eq!(frame_len((MAX_MESSAGE as u32 + 1).to_be_bytes()), None);
    let big = sign_msg(&blob(&signing_key(1)), &vec![0; MAX_MESSAGE]);
    assert_eq!(reply_of(&mut Connection::new(), &big), failure());
}

#[test]
fn login_after_bind_names_the_server() {
    let (mut c, key, host) = bound();
    for data in [userauth(SID, &key, PUBLICKEY, None), userauth(SID, &key, HOSTBOUND, Some(&host))] {
        let r = sign_of(&mut c, &sign_msg(&key, &data));
        assert!(r.is_login());
        assert_eq!(r.server(), Some(&HostKey::new(host.clone())));
        assert_eq!((r.key(), r.data()), (&KeyId::new(key.clone()), &data[..]));
    }
}

#[test]
fn not_a_login() {
    let (mut c, key, host) = bound();
    let good = userauth(SID, &key, PUBLICKEY, None);
    let edit = |f: &dyn Fn(&mut Vec<u8>)| {
        let mut d = good.clone();
        f(&mut d);
        d
    };
    let replace = |from: &[u8], to: &[u8]| {
        let at = good.windows(from.len()).position(|w| w == from).unwrap();
        let mut d = good.clone();
        d.splice(at..at + from.len(), to.iter().copied());
        d
    };
    let other = blob(&signing_key(3));
    let cases = [
        ("git signing", b"SSHSIG\0\0\0\x03git".to_vec()),
        ("empty", vec![]),
        ("trailing byte", edit(&|d| d.push(0))),
        (
            "truncated",
            edit(&|d| {
                d.pop();
            }),
        ),
        ("wrong message number", edit(&|d| d[36] = 51)),
        ("has-signature false", replace(b"publickey\x01", b"publickey\x00")),
        ("other service", replace(b"ssh-connection", b"ssh-userauth!!")),
        ("other method", replace(b"publickey\x01", b"publickez\x01")),
        ("other algorithm", replace(b"ssh-ed25519\0\0\0\x33", b"ssh-ed25518\0\0\0\x33")),
        ("other session id", userauth(&[8; 32], &key, PUBLICKEY, None)),
        ("other key inside", userauth(SID, &other, PUBLICKEY, None)),
        ("hostbound without host", userauth(SID, &key, HOSTBOUND, None)),
        ("hostbound other host", userauth(SID, &key, HOSTBOUND, Some(&other))),
        ("plain with host", userauth(SID, &key, PUBLICKEY, Some(&host))),
    ];
    for (name, data) in cases {
        let r = sign_of(&mut c, &sign_msg(&key, &data));
        assert!(!r.is_login(), "{name}");
        assert_eq!(r.server(), None, "{name}");
    }
}

#[test]
fn without_a_bind_the_server_is_unknown() {
    let key = blob(&signing_key(1));
    let data = userauth(SID, &key, PUBLICKEY, None);
    let r = sign_of(&mut Connection::new(), &sign_msg(&key, &data));
    assert!(r.is_login());
    assert_eq!(r.server(), None);
}

#[test]
fn a_bad_bind_leaves_the_server_unknown_and_uses_up_the_bind() {
    let host = signing_key(2);
    let key = blob(&signing_key(1));
    let bad_sig = strings(&[b"ssh-ed25519", &[1; 64]]);
    let cert = strings(&[b"ssh-ed25519-cert-v01@openssh.com", &[0; 40]]);
    for first in [bind_msg(&blob(&host), SID, &bad_sig, false), bind_msg(&cert, SID, &bad_sig, false), bind(&host, b"", false)] {
        let mut c = Connection::new();
        assert_eq!(reply_of(&mut c, &first), failure());
        assert_eq!(reply_of(&mut c, &bind(&host, SID, false)), failure());
        let r = sign_of(&mut c, &sign_msg(&key, &userauth(SID, &key, PUBLICKEY, None)));
        assert_eq!((r.is_login(), r.server()), (true, None));
    }
}

#[test]
fn a_second_bind_is_refused_and_changes_nothing() {
    let (mut c, key, host) = bound();
    assert_eq!(reply_of(&mut c, &bind(&signing_key(3), &[8; 32], false)), failure());
    let r = sign_of(&mut c, &sign_msg(&key, &userauth(SID, &key, PUBLICKEY, None)));
    assert_eq!(r.server(), Some(&HostKey::new(host)));
}

#[test]
fn forwarding_never_signs() {
    let host = signing_key(2);
    let key = blob(&signing_key(1));
    let bad_sig = strings(&[b"ssh-ed25519", &[1; 64]]);
    let mut truncated = bind(&host, SID, true);
    truncated.pop();
    let binds: [Vec<Vec<u8>>; 4] = [
        vec![bind(&host, SID, true)],
        vec![bind_msg(&blob(&host), SID, &bad_sig, true)],
        // forwarding declared by a later, refused bind
        vec![bind(&host, SID, false), bind(&host, SID, true)],
        // a bind too broken to read the forwarding flag
        vec![truncated],
    ];
    for msgs in binds {
        let mut c = Connection::new();
        for m in &msgs {
            c.handle(m);
        }
        // what a remote ssh sends next over the forwarded channel
        assert_eq!(reply_of(&mut c, &bind(&signing_key(3), &[8; 32], false)), failure());
        for sid in [SID, &[8; 32]] {
            let r = sign_of(&mut c, &sign_msg(&key, &userauth(sid, &key, PUBLICKEY, None)));
            assert!(!r.is_login(), "{msgs:?}");
        }
    }
}

#[test]
fn only_ed25519_host_keys_are_verified() {
    use fixtures::*;
    for (host, sig, ok) in [
        (RSA_HOST, RSA_SHA256_SIG, false),
        (RSA_HOST, RSA_SHA512_SIG, false),
        (RSA_HOST, RSA_SHA1_SIG, false),
        (ECDSA_HOST, ECDSA_SIG, false),
        (ECDSA_HOST, RSA_SHA256_SIG, false),
    ] {
        let want = if ok { success() } else { failure() };
        assert_eq!(reply_of(&mut Connection::new(), &bind_msg(&hex(host), fixtures::SID, &hex(sig), false)), want);
    }
    // the signature covers the session id
    assert_eq!(reply_of(&mut Connection::new(), &bind_msg(&hex(RSA_HOST), crate::SID, &hex(RSA_SHA256_SIG), false)), failure());
    // nothing may follow the signature
    let mut long = hex(RSA_SHA256_SIG);
    long.push(0);
    assert_eq!(reply_of(&mut Connection::new(), &bind_msg(&hex(RSA_HOST), fixtures::SID, &long, false)), failure());
}

#[test]
fn p384_host_and_user_login_are_verified() {
    use p384::ecdsa::signature::Signer as _;
    let host_sk = p384::ecdsa::SigningKey::from_slice(&[5u8; 48]).unwrap();
    let host_point = host_sk.verifying_key().to_sec1_point(false);
    let mut host_blob = Vec::new();
    put(&mut host_blob, b"ecdsa-sha2-nistp384");
    put(&mut host_blob, b"nistp384");
    put(&mut host_blob, host_point.as_bytes());
    assert_eq!(key_algorithm(&host_blob), Some("ecdsa-sha2-nistp384"));

    let sig: p384::ecdsa::Signature = host_sk.sign(SID);
    let sig_msg = signature_p384(&sig.to_bytes().into());
    // Strip SIGN_RESPONSE (1 byte) + outer length prefix (4 bytes) to get the raw SSH signature blob.
    let sig_blob = &sig_msg[5..];

    let mut conn = Connection::new();
    assert_eq!(reply_of(&mut conn, &bind_msg(&host_blob, SID, sig_blob, false)), success());

    // Tampered signature must fail.
    let mut bad_sig = sig_blob.to_vec();
    *bad_sig.last_mut().unwrap() ^= 1;
    assert_eq!(reply_of(&mut Connection::new(), &bind_msg(&host_blob, SID, &bad_sig, false)), failure());

    // User login using a P-384 user key on the bound connection.
    let user_sk = p384::ecdsa::SigningKey::from_slice(&[6u8; 48]).unwrap();
    let mut user_blob = Vec::new();
    put(&mut user_blob, b"ecdsa-sha2-nistp384");
    put(&mut user_blob, b"nistp384");
    put(&mut user_blob, user_sk.verifying_key().to_sec1_point(false).as_bytes());

    let mut auth = Vec::new();
    put(&mut auth, SID);
    auth.push(50); // SSH_MSG_USERAUTH_REQUEST
    put(&mut auth, b"alice");
    put(&mut auth, b"ssh-connection");
    put(&mut auth, b"publickey");
    auth.push(1);
    put(&mut auth, b"ecdsa-sha2-nistp384");
    put(&mut auth, &user_blob);
    let Incoming::Sign(req) = conn.handle(&sign_msg(&user_blob, &auth)) else { panic!("expected Sign") };
    assert!(req.is_login());
    assert_eq!(req.server().map(HostKey::blob), Some(host_blob.as_slice()));
}

#[test]
fn mldsa44_ed25519_host_and_user_login_are_verified() {
    use ed25519_dalek::Signer as _;
    use ml_dsa::{B32, Keypair, MlDsa44, Signer as _, SigningKey as MlDsaSigningKey};

    let mldsa_sk = MlDsaSigningKey::<MlDsa44>::from_seed(&B32::from([11u8; 32]));
    let ed_sk = ed25519_dalek::SigningKey::from_bytes(&[12u8; 32]);
    let mut comp_pk = Vec::new();
    comp_pk.extend_from_slice(mldsa_sk.verifying_key().encode().as_slice());
    comp_pk.extend_from_slice(ed_sk.verifying_key().as_bytes());
    let mut host_blob = Vec::new();
    put(&mut host_blob, b"ssh-mldsa44-ed25519");
    put(&mut host_blob, &comp_pk);
    assert_eq!(key_algorithm(&host_blob), Some("ssh-mldsa44-ed25519"));

    let mldsa_sig: [u8; 2420] = mldsa_sk.sign(SID).encode().as_slice().try_into().unwrap();
    let ed_sig = ed_sk.sign(SID).to_bytes();
    let sig_msg = signature_mldsa44_ed25519(&mldsa_sig, &ed_sig);
    let sig_blob = &sig_msg[5..];

    let mut conn = Connection::new();
    assert_eq!(reply_of(&mut conn, &bind_msg(&host_blob, SID, sig_blob, false)), success());

    // Tampering with ML-DSA half fails.
    let mut bad_mldsa = mldsa_sig;
    bad_mldsa[0] ^= 1;
    let bad_msg = signature_mldsa44_ed25519(&bad_mldsa, &ed_sig);
    assert_eq!(reply_of(&mut Connection::new(), &bind_msg(&host_blob, SID, &bad_msg[5..], false)), failure());

    // Tampering with Ed25519 half fails.
    let mut bad_ed = ed_sig;
    bad_ed[0] ^= 1;
    let bad_msg = signature_mldsa44_ed25519(&mldsa_sig, &bad_ed);
    assert_eq!(reply_of(&mut Connection::new(), &bind_msg(&host_blob, SID, &bad_msg[5..], false)), failure());

    // User login using ssh-mldsa44-ed25519 key on the bound connection.
    let mut auth = Vec::new();
    put(&mut auth, SID);
    auth.push(50);
    put(&mut auth, b"alice");
    put(&mut auth, b"ssh-connection");
    put(&mut auth, b"publickey");
    auth.push(1);
    put(&mut auth, b"ssh-mldsa44-ed25519");
    put(&mut auth, &host_blob);
    let Incoming::Sign(req) = conn.handle(&sign_msg(&host_blob, &auth)) else { panic!("expected Sign") };
    assert!(req.is_login());
    assert_eq!(req.server().map(HostKey::blob), Some(host_blob.as_slice()));
}
