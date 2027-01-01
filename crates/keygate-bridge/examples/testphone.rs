//! The paired phone of `scripts/e2e-bridge-windows.sh`, a process for each step: it speaks `docs/BRIDGE.md` to the real
//! bridge over TLS on 127.0.0.1 with throwaway keys. It also plays Google for the bridge's pushes. Tests only.

#![allow(dead_code)]

#[path = "../tests/common/phone.rs"]
mod phone;
#[path = "../tests/common/push.rs"]
mod push;

use std::net::SocketAddr;
use std::path::Path;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use keygate_core::pairing::{self, Attempt};
use keygate_wire::phone::{ClientMessage, Outcome, PairState, Request, ServerMessage};
use keygate_wire::qr::Qr;
use phone::{Phone, point};

/// What the phone keeps: `ADDRESS FINGERPRINT PAIRING`.
const STATE: &str = "phone.txt";

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

fn unhex<const N: usize>(text: &str) -> Result<[u8; N], String> {
    let byte = |i| text.get(i..i + 2).and_then(|b| u8::from_str_radix(b, 16).ok());
    let bytes: Option<Vec<u8>> = (0..text.len()).step_by(2).map(byte).collect();
    bytes.and_then(|b| b.try_into().ok()).ok_or_else(|| "bad hex".into())
}

fn load(dir: &Path) -> Result<Phone, String> {
    let text = std::fs::read_to_string(dir.join(STATE)).map_err(|e| e.to_string())?;
    let [address, fingerprint, pairing] = text.split_whitespace().collect::<Vec<_>>()[..] else {
        return Err("not paired".into());
    };
    let address: SocketAddr = address.parse().map_err(|_| "address")?;
    Ok(Phone { address, fingerprint: unhex(fingerprint)?, pairing: unhex(pairing)?, approval: 5, connection: 6 })
}

/// Scans the QR code, prints the code to compare, and waits for the answer at the PC.
fn pair(dir: &Path, text: &str) -> Result<(), String> {
    let qr = Qr::parse(text).ok_or("not a QR code of keygate")?;
    let mut phone = Phone::new(&qr);
    let attempt = Attempt {
        secret: qr.secret.to_vec(),
        fingerprint: qr.fingerprint.to_vec(),
        address: keygate_wire::qr::format_endpoints(&qr.endpoints),
        approval: point(phone.approval),
        connection: point(phone.connection),
        name: "TestPhone".into(),
        unlock: None,
    };
    println!("code {}", pairing::code(&attempt));
    phone.pair(&qr.secret, "TestPhone").ok_or("the bridge refused")?;
    let start = Instant::now();
    loop {
        match phone.pair_status() {
            Some(PairState::Waiting) if start.elapsed() < Duration::from_secs(30) => {
                std::thread::sleep(Duration::from_millis(100));
            }
            Some(PairState::Confirmed) => break,
            state => {
                println!("pairing {state:?}");
                return Ok(());
            }
        }
    }
    let line = format!("{} {} {}", phone.address, hex(&phone.fingerprint), hex(&phone.pairing));
    std::fs::write(dir.join(STATE), line).map_err(|e| e.to_string())?;
    println!("pairing confirmed");
    Ok(())
}

fn list(phone: &Phone) -> Result<(), String> {
    let Some(ServerMessage::State { vault, requests, keys, refused, unlock_seconds, .. }) = phone.list() else {
        return Err("no answer".into());
    };
    let open = if vault.unlocked_seconds.is_some() { "open" } else { "closed" };
    let names: Vec<&str> = keys.iter().map(|k| k.name.as_str()).collect();
    let refused = refused.map_or_else(|| "none".into(), |r| format!("locked={}", r.locked));
    let unlock = if unlock_seconds.is_some() { "asked" } else { "no" };
    let count = requests.len();
    println!("vault {open}; requests {count}; keys {}; refused {refused}; unlock {unlock}", names.join(" "));
    Ok(())
}

/// The oldest waiting request; keygate may take a moment to hand it on.
fn waiting(phone: &Phone) -> Result<Request, String> {
    let start = Instant::now();
    while start.elapsed() < Duration::from_secs(8) {
        if let Some(request) = phone.requests().into_iter().next() {
            return Ok(request);
        }
        std::thread::sleep(Duration::from_millis(100));
    }
    Err("nothing is waiting".into())
}

fn said(outcome: Option<Outcome>) -> Result<(), String> {
    println!("outcome {outcome:?}");
    outcome.map(drop).ok_or_else(|| "no answer".into())
}

fn answer(phone: &Phone, how: &str, choice: &str) -> Result<(), String> {
    let request = waiting(phone)?;
    let choice: u32 = choice.parse().map_err(|_| "seconds")?;
    let wall = SystemTime::now().duration_since(UNIX_EPOCH).map_or(0, |d| d.as_secs());
    match how {
        "approve" => said(phone.approve(&request, choice, wall)),
        // Signed with a key that is not the phone's.
        "forge" => said(Phone { approval: 7, ..phone.clone() }.approve(&request, choice, wall)),
        // Signed for Once, sent as `choice`.
        _ => {
            let ClientMessage::Approve { id, signature, .. } = phone.approval(&request, 0, wall)? else {
                return Err("no approval".into());
            };
            let reply = phone.ask(ClientMessage::Approve { id, choice, signature });
            said(reply.and_then(|r| match r {
                ServerMessage::Result { outcome } => Some(outcome),
                _ => None,
            }))
        }
    }
}

/// Stands in for Google until it is ended, and writes each request to `push.log`.
fn push_server(dir: &Path) -> Result<(), String> {
    let server = push::Server::start();
    std::fs::write(dir.join("push-url"), &server.url).map_err(|e| e.to_string())?;
    let start = Instant::now();
    while start.elapsed() < Duration::from_secs(300) && !dir.join("push-stop").exists() {
        let log: String = server.got().iter().map(|g| format!("{} {}\n", g.path, g.body)).collect();
        std::fs::write(dir.join("push.log"), log).map_err(|e| e.to_string())?;
        std::thread::sleep(Duration::from_millis(100));
    }
    Ok(())
}

fn run(args: &[&str]) -> Result<(), String> {
    match args {
        ["push-server", dir] => push_server(Path::new(dir)),
        ["pair", dir, text] => pair(Path::new(dir), text),
        ["list", dir] => list(&load(Path::new(dir))?),
        [how @ ("approve" | "forge" | "stretch"), dir, choice] => answer(&load(Path::new(dir))?, how, choice),
        ["deny", dir] => {
            let phone = load(Path::new(dir))?;
            said(phone.deny(&waiting(&phone)?.id))
        }
        ["push-token", dir, token] => {
            let reply = load(Path::new(dir))?.ask(ClientMessage::PushToken { token: (*token).into(), kind: None, env: None });
            reply.map(|r| println!("{r:?}")).ok_or_else(|| "no answer".into())
        }
        _ => Err("usage: testphone push-server|pair|list|approve|forge|stretch|deny|push-token DIR [ARG]".into()),
    }
}

fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    if let Err(why) = run(&args.iter().map(String::as_str).collect::<Vec<_>>()) {
        println!("error: {why}");
        std::process::exit(1);
    }
}
