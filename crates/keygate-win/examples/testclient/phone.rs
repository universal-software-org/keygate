//! The paired phone of the end-to-end test: it speaks to the fake build through files in its test folder (see
//! `src/win/fake.rs`), and checks and signs a request as the app will, with a throwaway key.

use std::path::Path;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use keygate_core::agent::{Connection, Incoming};
use keygate_core::approval;
use keygate_core::machine::WindowTime;
use keygate_core::proof;
use keygate_win::pairing::{self, Attempt};
use p256::ecdsa::signature::Signer;
use p256::ecdsa::{DerSignature, SigningKey};

/// The approval key's seed, and one that is not the phone's.
const APPROVAL: u8 = 5;
const CONNECTION: u8 = 6;
const FORGER: u8 = 7;

fn key(seed: u8) -> SigningKey {
    SigningKey::from_slice(&[seed; 32]).expect("a key")
}

fn point(seed: u8) -> Vec<u8> {
    key(seed).verifying_key().to_sec1_point(false).as_bytes().to_vec()
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

fn unhex(text: &str) -> Result<Vec<u8>, String> {
    let byte = |i| text.get(i..i + 2).and_then(|b| u8::from_str_radix(b, 16).ok()).ok_or_else(|| "bad hex".to_owned());
    (0..text.len()).step_by(2).map(byte).collect()
}

/// Puts the command in place whole, and waits until keygate has taken it.
fn send(dir: &Path, line: &str) -> Result<(), String> {
    let why = |e: std::io::Error| e.to_string();
    let (part, file) = (dir.join("fake-phone.part"), dir.join("fake-phone.in"));
    std::fs::write(&part, line).map_err(why)?;
    std::fs::rename(&part, &file).map_err(why)?;
    let start = Instant::now();
    while file.exists() {
        if start.elapsed() > Duration::from_secs(8) {
            return Err("keygate did not take the command".into());
        }
        std::thread::sleep(Duration::from_millis(20));
    }
    Ok(())
}

/// The fields of the latest request keygate sent.
fn latest(dir: &Path) -> Result<Vec<String>, String> {
    let log = std::fs::read_to_string(dir.join("fake-phone.log")).map_err(|e| e.to_string())?;
    let line = log.lines().rev().find(|l| l.starts_with("ask ")).ok_or("nothing was asked")?;
    Ok(line.split(' ').skip(1).map(str::to_owned).collect())
}

/// The signature over what the phone itself reads from the request.
fn sign(fields: &[String], choice: Option<WindowTime>, seed: u8) -> Result<Vec<u8>, String> {
    let [_, pairing, nonce, bind, request, tag, shared] = fields else { return Err("not a request".into()) };
    let mut connection = Connection::new();
    if bind != "-" {
        connection.handle(&unhex(bind)?);
    }
    let Incoming::Sign(request) = connection.handle(&unhex(request)?) else { return Err("not a sign request".into()) };
    if !request.is_login() {
        return Err("not a login".into());
    }
    let wall = SystemTime::now().duration_since(UNIX_EPOCH).map_or(0, |d| d.as_secs());
    let session = match tag.as_str() {
        "-" => None,
        tag => Some(*proof::verify(tag, wall).map_err(|e| format!("proof: {e:?}"))?.session().as_bytes()),
    };
    let signed = approval::Request {
        pairing: unhex(pairing)?.try_into().map_err(|_| "pairing")?,
        nonce: unhex(nonce)?.try_into().map_err(|_| "nonce")?,
        data: request.data(),
        key: request.key(),
        server: request.server(),
        session,
        shared: shared == "shared",
    }
    .signed_bytes(choice);
    let signature: DerSignature = key(seed).sign(&signed);
    Ok(signature.as_bytes().to_vec())
}

/// `pair DIR NAME` scans the latest QR code and prints the code; `approve DIR SECONDS` and `forge DIR SECONDS` (0 is Once), `deny DIR` answer the latest
/// request.
pub fn run(args: &[&str]) -> Result<(), String> {
    match args {
        ["pair", dir, name] => {
            // What the QR code on the screen says.
            let log = std::fs::read_to_string(Path::new(dir).join("fake-phone.log")).map_err(|e| e.to_string())?;
            let line = log.lines().rev().find(|l| l.starts_with("pairing ")).ok_or("no pairing was started")?;
            let [_, secret, fingerprint, address] = line.split(' ').collect::<Vec<_>>()[..] else {
                return Err("not a pairing".into());
            };
            let attempt = Attempt {
                secret: unhex(secret)?,
                fingerprint: unhex(fingerprint)?,
                address: address.into(),
                approval: point(APPROVAL),
                connection: point(CONNECTION),
                name: (*name).into(),
                unlock: None,
            };
            let (a, c) = (hex(&attempt.approval), hex(&attempt.connection));
            let (secret, fingerprint) = (hex(&attempt.secret), hex(&attempt.fingerprint));
            println!("{}", pairing::code(&attempt));
            send(Path::new(dir), &format!("pair {secret} {fingerprint} {} {a} {c} {name}", attempt.address))
        }
        [how @ ("approve" | "forge"), dir, seconds] => {
            let fields = latest(Path::new(dir))?;
            let seconds: u64 = seconds.parse().map_err(|_| "seconds")?;
            let choice = WindowTime::ALL.into_iter().find(|t| t.duration().as_secs() == seconds);
            let seed = if *how == "approve" { APPROVAL } else { FORGER };
            let signature = sign(&fields, choice, seed)?;
            send(Path::new(dir), &format!("approve {} {seconds} {}", fields[0], hex(&signature)))
        }
        ["deny", dir] => {
            let fields = latest(Path::new(dir))?;
            send(Path::new(dir), &format!("deny {}", fields[0]))
        }
        _ => Err("phone usage".into()),
    }
}
