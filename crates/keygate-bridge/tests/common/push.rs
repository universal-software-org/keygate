//! A local stand-in for Google's token and FCM hosts: it keeps what was sent and answers as told.

use std::collections::VecDeque;
use std::io::{BufRead, BufReader, Read, Write};
use std::net::{TcpListener, TcpStream};
use std::path::Path;
use std::process::Command;
use std::sync::{Arc, Mutex};
use std::time::Duration;

#[derive(Clone, Debug)]
pub struct Got {
    pub path: String,
    pub authorization: String,
    pub body: String,
}

#[derive(Default)]
struct World {
    got: Vec<Got>,
    /// The next answers to sends: status and body. Then all succeed.
    answers: VecDeque<(u16, String)>,
    /// How long it takes to answer.
    delay: Duration,
}

pub struct Server {
    pub url: String,
    world: Arc<Mutex<World>>,
}

impl Server {
    pub fn start() -> Server {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let url = format!("http://{}", listener.local_addr().unwrap());
        let world = Arc::new(Mutex::new(World::default()));
        let mine = world.clone();
        std::thread::spawn(move || {
            for stream in listener.incoming().flatten() {
                let _ = answer(stream, &mine);
            }
        });
        Server { url, world }
    }

    pub fn then(&self, status: u16, body: &str) {
        self.world.lock().unwrap().answers.push_back((status, body.into()));
    }

    pub fn slow(&self, delay: Duration) {
        self.world.lock().unwrap().delay = delay;
    }

    pub fn got(&self) -> Vec<Got> {
        self.world.lock().unwrap().got.clone()
    }

    pub fn sends(&self) -> Vec<Got> {
        self.got().into_iter().filter(|g| g.path.ends_with("messages:send") || g.path.ends_with("/v1/wake")).collect()
    }

    /// Waits until `n` sends have arrived, and then a moment for one too many.
    pub fn wait_sends(&self, n: usize) -> Vec<Got> {
        for _ in 0..500 {
            if self.sends().len() >= n {
                break;
            }
            std::thread::sleep(Duration::from_millis(10));
        }
        std::thread::sleep(Duration::from_millis(100));
        self.sends()
    }
}

fn answer(stream: TcpStream, world: &Mutex<World>) -> std::io::Result<()> {
    stream.set_read_timeout(Some(Duration::from_secs(5)))?;
    let mut reader = BufReader::new(stream);
    let mut line = String::new();
    reader.read_line(&mut line)?;
    let path = line.split(' ').nth(1).unwrap_or_default().to_owned();
    let (mut length, mut authorization) = (0, String::new());
    loop {
        line.clear();
        reader.read_line(&mut line)?;
        let Some((name, value)) = line.trim_end().split_once(": ") else { break };
        match name.to_ascii_lowercase().as_str() {
            "content-length" => length = value.parse().unwrap_or(0),
            "authorization" => authorization = value.to_owned(),
            _ => {}
        }
    }
    let mut body = vec![0; length];
    reader.read_exact(&mut body)?;
    let body = String::from_utf8_lossy(&body).into_owned();
    let (status, text, delay) = {
        let mut world = world.lock().unwrap();
        let token = path.ends_with("/token");
        let n = world.got.iter().filter(|g| g.path.ends_with("/token")).count();
        world.got.push(Got { path, authorization, body });
        let (status, text) = match token {
            true => (200, format!(r#"{{"access_token":"access-{n}","expires_in":3599,"token_type":"Bearer"}}"#)),
            false => world.answers.pop_front().unwrap_or((200, r#"{"name":"m"}"#.into())),
        };
        (status, text, world.delay)
    };
    std::thread::sleep(delay);
    let mut stream = reader.into_inner();
    // Where a redirect, if the status is one, leads.
    let head = format!("HTTP/1.1 {status} X\r\nLocation: /elsewhere\r\nContent-Length: {}\r\nConnection: close", text.len());
    write!(stream, "{head}\r\n\r\n{text}")
}

/// A service account file with a throwaway RSA key, made by `openssl` for this test.
pub fn service_account(dir: &Path) {
    let args = ["genpkey", "-algorithm", "RSA", "-pkeyopt", "rsa_keygen_bits:2048"];
    let made = Command::new("openssl").args(args).output().expect("openssl");
    assert!(made.status.success());
    let key = String::from_utf8(made.stdout).unwrap().replace('\n', "\\n");
    let account = format!(
        r#"{{"type":"service_account","project_id":"keygate-test","client_email":"push@keygate-test.iam","private_key":"{key}"}}"#
    );
    std::fs::write(dir.join("push-service-account.json"), account).unwrap();
}

/// The public half of a PEM RSA key, as `ring` verifies with it.
pub fn public_key(pem: &str) -> Vec<u8> {
    use ring::signature::KeyPair;
    use rustls::pki_types::PrivatePkcs8KeyDer;
    use rustls::pki_types::pem::PemObject;
    let der = PrivatePkcs8KeyDer::from_pem_slice(pem.as_bytes()).unwrap();
    ring::signature::RsaKeyPair::from_pkcs8(der.secret_pkcs8_der()).unwrap().public_key().as_ref().to_vec()
}
