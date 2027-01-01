//! keygate's bridge to the paired phone: a TLS listener on 127.0.0.1, which `tailscale serve` forwards to, and the push that
//! says something waits. keygate.exe starts it and talks to it over its stdin and stdout.
//!
//! It is trusted with delivery only. keygate checks every approval and pairing code itself, so a bridge that lies can
//! lose or delay a request, or show the phone one that does not exist, but approve nothing. See `docs/BRIDGE.md`.
#![forbid(unsafe_code)]

mod endpoints;
mod files;
pub mod net;
mod push;
mod serve;
mod state;
mod tailscale;
pub mod update;

use std::io::{Read, Write};
use std::net::{Ipv4Addr, TcpListener};
use std::sync::Arc;
use std::sync::mpsc::sync_channel;
use std::time::Duration;

use keygate_wire::ipc::{MAX_FRAME, ToBridge};
use keygate_wire::read_frame;

pub use files::{Plain, Protect};
pub use net::{AdapterInfo, AdapterKind, NetSnapshot, NetworkCategory, ServeStatus};
pub use push::Endpoints;
pub use tailscale::{Network, forwards_to, parse_address, serve_status_from_json};

/// Pushes that may wait to be sent.
const PUSH_QUEUE: usize = 16;

/// TLS 1.3 primitives for the listener and outbound HTTPS: aws-lc-rs with `prefer-post-quantum` (`X25519MLKEM768` first),
/// restricted to `TLS13_AES_256_GCM_SHA384` (no AES-128, no TLS 1.2 suites).
fn provider() -> Arc<rustls::crypto::CryptoProvider> {
    let mut p = rustls::crypto::aws_lc_rs::default_provider();
    p.cipher_suites.retain(|s| s.suite() == rustls::CipherSuite::TLS13_AES_256_GCM_SHA384);
    Arc::new(p)
}

/// How long things may take.
#[derive(Clone, Copy, Debug)]
pub struct Limits {
    /// A connection, from its start to its end.
    pub connection: Duration,
    /// keygate's answer to an approval or a denial.
    pub answer: Duration,
    /// The wait before a failed authentication is answered, once failures pile up.
    pub penalty: Duration,
    /// Before a push is tried again; then twice that.
    pub retry: Duration,
    /// How often Tailscale is looked at while pairing, and a taken port. The push credential: every 15th of these.
    pub tick: Duration,
    /// How long the phone is told that a request waits for the unlock: as long as a request waits.
    pub unlock: Duration,
}

impl Default for Limits {
    fn default() -> Self {
        Limits {
            connection: Duration::from_secs(15),
            answer: Duration::from_secs(5),
            penalty: Duration::from_secs(1),
            retry: Duration::from_secs(1),
            tick: Duration::from_secs(2),
            unlock: keygate_core::machine::ROW_TIMEOUT,
        }
    }
}

/// Everything that comes from outside.
pub struct Config {
    /// On 127.0.0.1.
    pub port: u16,
    pub network: Box<dyn Network>,
    pub endpoints: Endpoints,
    /// For the files that hold a key or a token.
    pub protect: Arc<dyn Protect>,
    pub limits: Limits,
}

/// Serves until `input` ends or holds something that is not a message of keygate's. The first message has to be
/// [`ToBridge::Start`].
pub fn run(config: Config, mut input: impl Read, output: impl Write + Send + 'static) {
    let mut next = move || {
        let payload = read_frame(&mut input, MAX_FRAME).ok()??;
        ToBridge::decode(&payload).ok()
    };
    let Some(ToBridge::Start { dir }) = next() else { return };
    let (push, jobs) = sync_channel(PUSH_QUEUE);
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, config.port)).ok();
    let shared = Arc::new(state::Shared::new(dir.into(), config.protect, config.limits, Box::new(output), push));
    // Known before anything asks for it.
    shared.state().port = listener.as_ref().and_then(|l| l.local_addr().ok()).map(|a| a.port());
    let sender = push::Fcm::new(shared.dir.clone(), config.endpoints.clone());
    std::thread::spawn({
        let shared = shared.clone();
        move || push::deliver(&shared, sender, jobs)
    });
    let accept = std::thread::spawn({
        let (shared, port) = (shared.clone(), config.port);
        move || serve::listen(&shared, listener, port)
    });
    let watch = std::thread::spawn({
        let (shared, network, endpoints) = (shared.clone(), config.network, config.endpoints);
        move || state::watch(&shared, network, endpoints)
    });
    while let Some(message) = next() {
        shared.apply(message);
    }
    shared.stop();
    let _ = accept.join();
    let _ = watch.join();
}
