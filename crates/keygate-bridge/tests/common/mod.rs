//! The bridge as a whole, run on threads with pipes in place of the child's stdin and stdout, and listening on 127.0.0.1.
#![allow(dead_code)]

pub mod phone;
pub mod push;

use std::io::Write;
use std::net::{Ipv4Addr, TcpListener};
use std::path::{Path, PathBuf};
use std::sync::mpsc::{Receiver, RecvTimeoutError, channel};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use keygate_bridge::{Config, Endpoints, Limits, Network, Plain};
use keygate_wire::ipc::{self, FromBridge, ToBridge};
use keygate_wire::qr::Qr;
use keygate_wire::read_frame;

pub const SECRET: [u8; 32] = [7; 32];
pub const PAIRING: [u8; 16] = [3; 16];

#[derive(Clone)]
pub struct Tailnet {
    pub address: Arc<Mutex<Option<Ipv4Addr>>>,
    pub forwarded: Arc<Mutex<bool>>,
}

impl Default for Tailnet {
    fn default() -> Self {
        Tailnet { address: Arc::new(Mutex::new(Some(Ipv4Addr::LOCALHOST))), forwarded: Arc::new(Mutex::new(true)) }
    }
}

impl Network for Tailnet {
    fn address(&mut self) -> Option<Ipv4Addr> {
        *self.address.lock().unwrap()
    }
    fn forwards(&mut self, _: u16, _: u16) -> bool {
        *self.forwarded.lock().unwrap()
    }
}

pub fn temp(name: &str) -> PathBuf {
    let dir = Path::new(env!("CARGO_TARGET_TMPDIR")).join(format!("{name}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

pub fn free_port() -> u16 {
    TcpListener::bind("127.0.0.1:0").unwrap().local_addr().unwrap().port()
}

/// Waits are short so that the tests of them are quick, and generous where a slow machine matters.
pub fn config(port: u16) -> Config {
    Config {
        port,
        network: Box::new(Tailnet::default()),
        endpoints: Endpoints::local("http://127.0.0.1:1"),
        protect: Arc::new(Plain),
        limits: Limits {
            connection: Duration::from_secs(5),
            answer: Duration::from_millis(1500),
            penalty: Duration::from_millis(300),
            retry: Duration::from_millis(20),
            tick: Duration::from_millis(20),
            unlock: Duration::from_secs(100),
        },
    }
}

pub struct Bridge {
    to: Option<std::io::PipeWriter>,
    pub from: Receiver<FromBridge>,
    thread: Option<std::thread::JoinHandle<()>>,
    pub dir: PathBuf,
    /// The last word on whether pushes can be sent.
    push: std::cell::Cell<Option<bool>>,
}

impl Bridge {
    pub fn start(dir: PathBuf, config: Config) -> Bridge {
        let (input, to) = std::io::pipe().unwrap();
        let (mut output, writer) = std::io::pipe().unwrap();
        let thread = std::thread::spawn(move || keygate_bridge::run(config, input, writer));
        let (sender, from) = channel();
        std::thread::spawn(move || {
            while let Ok(Some(payload)) = read_frame(&mut output, ipc::MAX_FROM_BRIDGE) {
                if sender.send(FromBridge::decode(&payload).unwrap()).is_err() {
                    return;
                }
            }
        });
        let mut bridge = Bridge { to: Some(to), from, thread: Some(thread), dir, push: Default::default() };
        let dir = bridge.dir.to_str().unwrap().to_owned();
        bridge.send(ToBridge::Start { dir });
        bridge
    }

    pub fn send(&mut self, message: ToBridge) {
        self.to.as_mut().unwrap().write_all(&message.encode().unwrap()).unwrap();
    }

    /// The next message that is not about pushes.
    pub fn receive(&self) -> FromBridge {
        loop {
            match self.from.recv_timeout(Duration::from_secs(5)).expect("nothing from the bridge") {
                FromBridge::Push { ready } => self.push.set(Some(ready)),
                message => return message,
            }
        }
    }

    pub fn nothing(&self) -> bool {
        loop {
            match self.from.recv_timeout(Duration::from_millis(200)) {
                Ok(FromBridge::Push { .. }) => {}
                Ok(_) => return false,
                Err(RecvTimeoutError::Timeout | RecvTimeoutError::Disconnected) => return true,
            }
        }
    }

    /// Waits until the bridge's last word on pushes is this.
    pub fn wait_push(&self, ready: bool) {
        while self.push.get() != Some(ready) {
            match self.from.recv_timeout(Duration::from_secs(5)).expect("no word on pushes") {
                FromBridge::Push { ready } => self.push.set(Some(ready)),
                other => panic!("{other:?}"),
            }
        }
    }

    /// Starts a pairing and reads what the QR code would say.
    pub fn open_pairing(&mut self) -> Qr {
        self.send(ToBridge::StartPairing { secret: SECRET, left_ms: 120_000 });
        let FromBridge::Listening { fingerprint, address, .. } = self.receive() else { panic!("not listening") };
        Qr { endpoints: keygate_wire::qr::parse_endpoints(&address).unwrap(), fingerprint, secret: SECRET }
    }

    /// Pairs a test phone, with keygate's confirmation played here.
    pub fn pair(&mut self) -> phone::Phone {
        let qr = self.open_pairing();
        let mut phone = phone::Phone::new(&qr);
        phone.pair(&qr.secret, "Pixel").expect("pairing refused");
        let FromBridge::Pair(attempt) = self.receive() else { panic!("no pairing attempt") };
        let connection = attempt.connection.try_into().unwrap();
        self.send(ToBridge::Phone(Some(ipc::Phone { pairing: PAIRING, connection })));
        self.send(ToBridge::EndPairing);
        for _ in 0..100 {
            if phone.pair_status() == Some(keygate_wire::phone::PairState::Confirmed) {
                return phone;
            }
            std::thread::sleep(Duration::from_millis(10));
        }
        panic!("not confirmed");
    }

    /// Closes its stdin, and waits for it to end.
    pub fn stop(&mut self) {
        self.to = None;
        if let Some(thread) = self.thread.take() {
            thread.join().unwrap();
        }
    }
}

impl Drop for Bridge {
    fn drop(&mut self) {
        self.stop();
    }
}
