//! The push that says something is waiting, and nothing else: no key, server, session, command, id or count. What waits
//! is fetched from this PC over the tailnet.

use std::path::{Path, PathBuf};
use std::sync::mpsc::Receiver;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use base64ct::{Base64UrlUnpadded, Encoding};
use ring::signature::{RSA_PKCS1_SHA256, RsaKeyPair};
use rustls::pki_types::PrivatePkcs8KeyDer;
use rustls::pki_types::pem::PemObject;
use serde_json::{Value, json};
use ureq::tls::{RootCerts, TlsConfig, TlsProvider};
use zeroize::Zeroizing;

use crate::state::Shared;

/// The service account of the user's Firebase project, in keygate's folder.
pub const ACCOUNT_FILE: &str = "push-service-account.json";
const MAX_ACCOUNT: u64 = 16 * 1024;
const SCOPE: &str = "https://www.googleapis.com/auth/firebase.messaging";
/// Also the audience of the token request, wherever it is sent in a test.
const TOKEN_URL: &str = "https://oauth2.googleapis.com/token";
const FCM: &str = "https://fcm.googleapis.com";
const ATTEMPTS: u32 = 3;
const MAX_ANSWER: u64 = 64 * 1024;

/// Where pushes go. A build without the `test-net` feature has Google's hosts only.
#[derive(Clone, Debug)]
pub struct Endpoints {
    token: String,
    send: String,
    /// Plain HTTP to this PC, in tests.
    local: bool,
}

impl Endpoints {
    pub fn google() -> Endpoints {
        Endpoints { token: TOKEN_URL.into(), send: FCM.into(), local: false }
    }

    /// A stand-in on this PC.
    #[cfg(feature = "test-net")]
    pub fn local(url: &str) -> Endpoints {
        Endpoints { token: format!("{url}/token"), send: url.into(), local: true }
    }
}

/// Why a push was not sent.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Failed {
    /// It may work in a moment.
    Retry,
    /// The token is not any more.
    Gone,
    Fatal,
}

/// Sends the push. Another kind of phone needs another one.
pub trait Sender: Send {
    fn send(&mut self, token: &str, ttl: Duration, quiet: bool) -> Result<(), Failed>;
}

struct Account {
    project: String,
    email: String,
    key: RsaKeyPair,
}

fn account(dir: &Path) -> Option<Account> {
    let text = read(&dir.join(ACCOUNT_FILE))?;
    let account: Value = serde_json::from_slice(&text).ok()?;
    let field = |name: &str| account.get(name)?.as_str();
    let project = field("project_id")?;
    // It goes into the address.
    if !project.bytes().all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-') || project.is_empty() {
        return None;
    }
    let der = PrivatePkcs8KeyDer::from_pem_slice(field("private_key")?.as_bytes()).ok()?;
    let key = RsaKeyPair::from_pkcs8(der.secret_pkcs8_der()).ok()?;
    Some(Account { project: project.into(), email: field("client_email")?.into(), key })
}

fn read(path: &Path) -> Option<Zeroizing<Vec<u8>>> {
    use std::io::Read;
    let mut text = Zeroizing::new(Vec::with_capacity(MAX_ACCOUNT as usize));
    std::fs::File::open(path).ok()?.take(MAX_ACCOUNT).read_to_end(&mut text).ok()?;
    Some(text)
}

/// Whether the credential file is there and usable.
pub fn configured(dir: &Path) -> bool {
    account(dir).is_some()
}

/// Printable ASCII, and not endless.
pub fn plausible_token(token: &str) -> bool {
    (1..=4096).contains(&token.len()) && token.bytes().all(|b| b.is_ascii_graphic())
}

/// FCM's HTTP v1 interface, with the service account.
pub struct Fcm {
    dir: PathBuf,
    endpoints: Endpoints,
    agent: ureq::Agent,
    /// The access token, the project it is for and when to get another.
    access: Option<(Zeroizing<String>, String, Instant)>,
}

impl Fcm {
    pub fn new(dir: PathBuf, endpoints: Endpoints) -> Fcm {
        let tls = TlsConfig::builder()
            .provider(TlsProvider::Rustls)
            .root_certs(RootCerts::PlatformVerifier)
            .unversioned_rustls_crypto_provider(crate::provider())
            .build();
        let config = ureq::Agent::config_builder()
            .tls_config(tls)
            .https_only(!endpoints.local)
            .proxy(None)
            .max_redirects(0)
            .http_status_as_error(false)
            .timeout_global(Some(Duration::from_secs(10)));
        Fcm { dir, endpoints, agent: config.build().new_agent(), access: None }
    }

    /// The answer's status and body.
    fn post(&self, url: &str, kind: &str, authorization: Option<&str>, body: &str) -> Result<(u16, String), Failed> {
        let mut request = self.agent.post(url).header("Content-Type", kind);
        if let Some(token) = authorization {
            request = request.header("Authorization", &format!("Bearer {token}"));
        }
        let mut answer = request.send(body).map_err(|_| Failed::Retry)?;
        let status = answer.status().as_u16();
        let text = answer.body_mut().with_config().limit(MAX_ANSWER).read_to_string().map_err(|_| Failed::Retry)?;
        Ok((status, text))
    }

    /// The access token and its project, from the cache or a new one.
    fn access(&mut self) -> Result<(&str, &str), Failed> {
        if self.access.as_ref().is_none_or(|a| Instant::now() >= a.2) {
            let account = account(&self.dir).ok_or(Failed::Fatal)?;
            let now = SystemTime::now().duration_since(UNIX_EPOCH).map_or(0, |d| d.as_secs());
            let claims = json!({"iss": account.email, "scope": SCOPE, "aud": TOKEN_URL, "iat": now, "exp": now + 3600});
            let encode = |text: &[u8]| Base64UrlUnpadded::encode_string(text);
            let header = json!({"alg": "RS256", "typ": "JWT"});
            let signed = format!("{}.{}", encode(header.to_string().as_bytes()), encode(claims.to_string().as_bytes()));
            let mut signature = vec![0; account.key.public().modulus_len()];
            let random = ring::rand::SystemRandom::new();
            account.key.sign(&RSA_PKCS1_SHA256, &random, signed.as_bytes(), &mut signature).map_err(|_| Failed::Fatal)?;
            let form = format!(
                "grant_type=urn%3Aietf%3Aparams%3Aoauth%3Agrant-type%3Ajwt-bearer&assertion={signed}.{}",
                encode(&signature)
            );
            let (status, body) = self.post(&self.endpoints.token, "application/x-www-form-urlencoded", None, &form)?;
            if status != 200 {
                return Err(if status >= 500 { Failed::Retry } else { Failed::Fatal });
            }
            let answer: Value = serde_json::from_str(&body).map_err(|_| Failed::Fatal)?;
            let token = answer.get("access_token").and_then(Value::as_str).filter(|t| plausible_token(t));
            let lasts = answer.get("expires_in").and_then(Value::as_u64).unwrap_or(0).min(3600);
            let until = Instant::now() + Duration::from_secs(lasts.saturating_sub(60));
            self.access = Some((Zeroizing::new(token.ok_or(Failed::Fatal)?.to_owned()), account.project, until));
        }
        self.access.as_ref().map(|a| (a.0.as_str(), a.1.as_str())).ok_or(Failed::Fatal)
    }
}

/// Whether FCM's error says that the app instance has gone.
fn unregistered(body: &str) -> bool {
    let Ok(answer) = serde_json::from_str::<Value>(body) else { return false };
    let details = answer.pointer("/error/details").and_then(Value::as_array);
    details.is_some_and(|d| d.iter().any(|d| d.get("errorCode").and_then(Value::as_str) == Some("UNREGISTERED")))
}

impl Sender for Fcm {
    fn send(&mut self, token: &str, ttl: Duration, quiet: bool) -> Result<(), Failed> {
        // Android holds back an app whose urgent pushes show nothing.
        let priority = if quiet { "NORMAL" } else { "HIGH" };
        let android = json!({"priority": priority, "ttl": format!("{}s", ttl.as_secs())});
        let message = json!({"message": {"token": token, "data": {"keygate": "waiting"}, "android": android}});
        let (access, project) = self.access()?;
        let (access, url) = (Zeroizing::new(access.to_owned()), format!("/v1/projects/{project}/messages:send"));
        let url = format!("{}{url}", self.endpoints.send);
        match self.post(&url, "application/json", Some(&access), &message.to_string())? {
            (200, _) => Ok(()),
            (401, _) => {
                self.access = None;
                Err(Failed::Retry)
            }
            (404, body) if unregistered(&body) => Err(Failed::Gone),
            // 429 asks for a minute or more, which is longer than a request waits.
            (500 | 502 | 503 | 504, _) => Err(Failed::Retry),
            _ => Err(Failed::Fatal),
        }
    }
}

/// A push to send, worth it until then.
pub struct Job {
    pub until: Instant,
    /// Something has ended, so the phone need not be woken for it.
    pub quiet: bool,
}

/// Sends what is queued, until the bridge ends.
pub fn deliver(shared: &Shared, mut sender: impl Sender, jobs: Receiver<Job>) {
    for job in jobs {
        for attempt in 0..ATTEMPTS {
            let Some(token) = shared.state().token.clone() else { break };
            // Whole seconds, so that FCM does not keep it longer than the request waits.
            let left = Duration::from_secs(job.until.saturating_duration_since(Instant::now()).as_secs());
            if left.is_zero() {
                break;
            }
            match sender.send(&token, left, job.quiet) {
                Ok(()) | Err(Failed::Fatal) => break,
                Err(Failed::Gone) => {
                    shared.forget(&token);
                    break;
                }
                Err(Failed::Retry) if attempt + 1 < ATTEMPTS => std::thread::sleep(shared.limits.retry * (1 << attempt)),
                Err(Failed::Retry) => {}
            }
        }
    }
}
