//! For `scripts/e2e-windows.sh` only: a hand-written agent client with throwaway host and session keys, and a driver for
//! keygate's own windows. It contacts no server.

#[cfg(windows)]
#[path = "testclient/ui.rs"]
mod ui;

#[path = "testclient/phone.rs"]
mod phone;

use std::io::{Read, Write};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use base64ct::{Base64, Encoding};
use ed25519_dalek::{Signature, Signer, SigningKey, Verifier};
use keygate_core::proof;
use sha2::Digest;

fn put(out: &mut Vec<u8>, s: &[u8]) {
    out.extend((s.len() as u32).to_be_bytes());
    out.extend_from_slice(s);
}

fn blob(public: &[u8]) -> Vec<u8> {
    let mut out = vec![];
    put(&mut out, b"ssh-ed25519");
    put(&mut out, public);
    out
}

fn key(seed: &str) -> SigningKey {
    SigningKey::from_bytes(&[seed.parse().expect("seed"); 32])
}

fn ask(pipe: &mut std::fs::File, message: &[u8]) -> std::io::Result<Vec<u8>> {
    let mut framed = vec![];
    put(&mut framed, message);
    pipe.write_all(&framed)?;
    let mut length = [0; 4];
    pipe.read_exact(&mut length)?;
    let mut reply = vec![0; u32::from_be_bytes(length) as usize];
    pipe.read_exact(&mut reply)?;
    Ok(reply)
}

/// `sign PIPE PUBLIC-KEY-BASE64 HOST-SEED LEAVE-AFTER-MS` (0 waits), then any `-o Tag=` for keygate to read. A HOST-SEED of
/// `-` binds no server, as an old client does.
fn sign(pipe: &str, public: &str, host: &str, leave_after: u64) -> Result<(), String> {
    let user = Base64::decode_vec(public).map_err(|e| e.to_string())?;
    let user_key: [u8; 32] = user.last_chunk().copied().ok_or("short key")?;
    let host = (host != "-").then(|| key(host));
    let session_id = [7; 32];
    let path = format!(r"\\.\pipe\{pipe}");
    let mut pipe = std::fs::OpenOptions::new().read(true).write(true).open(&path).map_err(|e| format!("open: {e}"))?;
    let io = |e: std::io::Error| format!("pipe: {e}");

    if let Some(host) = host {
        let mut bind = vec![27];
        put(&mut bind, b"session-bind@openssh.com");
        put(&mut bind, &blob(host.verifying_key().as_bytes()));
        put(&mut bind, &session_id);
        let mut signature = vec![];
        put(&mut signature, b"ssh-ed25519");
        put(&mut signature, &host.sign(&session_id).to_bytes());
        put(&mut bind, &signature);
        bind.push(0);
        if ask(&mut pipe, &bind).map_err(io)? != [6] {
            return Err("bind refused".into());
        }
    }

    let mut data = vec![];
    put(&mut data, &session_id);
    data.push(50);
    for field in [&b"git"[..], b"ssh-connection", b"publickey"] {
        put(&mut data, field);
    }
    data.push(1);
    put(&mut data, b"ssh-ed25519");
    put(&mut data, &user);
    let mut request = vec![13];
    put(&mut request, &user);
    put(&mut request, &data);
    request.extend(0u32.to_be_bytes());

    if leave_after > 0 {
        let mut framed = vec![];
        put(&mut framed, &request);
        pipe.write_all(&framed).map_err(io)?;
        std::thread::sleep(Duration::from_millis(leave_after));
        println!("left without an answer");
        return Ok(());
    }
    let reply = ask(&mut pipe, &request).map_err(io)?;
    match reply.first() {
        Some(14) => {
            let bytes: &[u8; 64] = reply.last_chunk().ok_or("short signature")?;
            let public = ed25519_dalek::VerifyingKey::from_bytes(&user_key).map_err(|e| e.to_string())?;
            public.verify(&data, &Signature::from_bytes(bytes)).map_err(|_| "BAD SIGNATURE")?;
            println!("signed, signature verifies");
        }
        Some(5) => println!("refused"),
        other => return Err(format!("unexpected reply {other:?}")),
    }
    Ok(())
}

fn main() -> Result<(), String> {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let args: Vec<&str> = args.iter().map(String::as_str).collect();
    let now = SystemTime::now().duration_since(UNIX_EPOCH).map_or(0, |d| d.as_secs());
    match args.as_slice() {
        ["phone", rest @ ..] => return phone::run(rest),
        ["hostline", name, seed] => {
            println!("{name} ssh-ed25519 {}", Base64::encode_string(&blob(key(seed).verifying_key().as_bytes())));
        }
        ["proof", seed, name] => {
            let mut nonce = [0; 16];
            getrandom::fill(&mut nonce).map_err(|e| e.to_string())?;
            let sk_seed = sha2::Sha384::digest(seed.as_bytes());
            let sk = p384::ecdsa::SigningKey::from_slice(&sk_seed).map_err(|e| format!("{e:?}"))?;
            println!("{}", proof::encode(&sk, name, nonce, now).map_err(|e| format!("{e:?}"))?);
        }
        ["sign", pipe, public, host, leave, ..] => sign(pipe, public, host, leave.parse().map_err(|_| "ms")?)?,
        #[cfg(windows)]
        ["ui", rest @ ..] => ui::run(rest)?,
        _ => return Err("usage".into()),
    }
    Ok(())
}
