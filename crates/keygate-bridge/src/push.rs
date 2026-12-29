//! The push that says something is waiting, and nothing else: no key, server, session, command, id or count. What waits
//! is fetched from this PC over the tailnet.

use std::io::{ErrorKind, Read};
use std::path::{Path, PathBuf};
use std::sync::mpsc::Receiver;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use base64ct::{Base64UrlUnpadded, Encoding};
use keygate_wire::phone::{PushEnv, PushKind};
use ring::signature::{RSA_PKCS1_SHA256, RsaKeyPair};
use rustls::pki_types::PrivatePkcs8KeyDer;
use rustls::pki_types::pem::PemObject;
use serde_json::{Value, json};
use ureq::tls::{RootCerts, TlsConfig, TlsProvider};
use zeroize::Zeroizing;

use crate::state::Shared;

/// The service account of the user's Firebase project, in keygate's folder (direct-to-Google override).
pub const ACCOUNT_FILE: &str = "push-service-account.json";
/// Optional relay override file: a custom `https://` relay URL, or `off` to disable push.
pub const RELAY_FILE: &str = "push-relay.txt";
/// Default stateless wake-up relay.
pub const DEFAULT_RELAY: &str = "https://push.keygate.universalsoftware.org/v1/wake";

const MAX_ACCOUNT: u64 = 16 * 1024;
const MAX_RELAY_FILE: u64 = 1024;
const SCOPE: &str = "https://www.googleapis.com/auth/firebase.messaging";
/// Also the audience of the token request, wherever it is sent in a test.
const TOKEN_URL: &str = "https://oauth2.googleapis.com/token";
const FCM: &str = "https://fcm.googleapis.com";
const ATTEMPTS: u32 = 3;
const MAX_ANSWER: u64 = 64 * 1024;

/// Where pushes go. A build without the `test-net` feature has Google's and the default relay's hosts only.
#[derive(Clone, Debug)]
pub struct Endpoints {
    token: String,
    send: String,
    relay: String,
    /// Plain HTTP to this PC, in tests.
    local: bool,
}

impl Endpoints {
    pub fn google() -> Endpoints {
        Endpoints { token: TOKEN_URL.into(), send: FCM.into(), relay: DEFAULT_RELAY.into(), local: false }
    }

    /// A stand-in on this PC.
    #[cfg(feature = "test-net")]
    pub fn local(url: &str) -> Endpoints {
        Endpoints { token: format!("{url}/token"), send: url.into(), relay: format!("{url}/v1/wake"), local: true }
    }
}

/// Why a push was not sent.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Failed {
    /// It may work in a moment.
    Retry,
    /// The token is not any more.
    Gone,
    /// The token does not match the configured Firebase project / app.
    Rejected,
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

enum Route {
    Direct(Box<Account>),
    Relay(String),
    Disabled,
}

fn parse_account(file: std::fs::File) -> Option<Account> {
    let mut text = Zeroizing::new(Vec::with_capacity(MAX_ACCOUNT as usize));
    file.take(MAX_ACCOUNT).read_to_end(&mut text).ok()?;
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

fn parse_relay_url(raw: &str, allow_http: bool) -> Option<String> {
    let trimmed = raw.trim();
    let rest = trimmed.strip_prefix("https://").or_else(|| if allow_http { trimmed.strip_prefix("http://") } else { None })?;
    if rest.is_empty() {
        return None;
    }
    if trimmed.bytes().any(|b| !b.is_ascii_graphic() || matches!(b, b'@' | b'?' | b'#')) {
        return None;
    }
    let host = rest.split('/').next().unwrap_or("");
    if host.is_empty() {
        return None;
    }
    Some(trimmed.to_owned())
}

/// Evaluates the active push route. Override files fail closed: only `NotFound` falls through.
fn resolve_route(dir: &Path, endpoints: &Endpoints) -> Route {
    match std::fs::File::open(dir.join(ACCOUNT_FILE)) {
        Ok(file) => return parse_account(file).map_or(Route::Disabled, |a| Route::Direct(Box::new(a))),
        Err(e) if e.kind() == ErrorKind::NotFound => {}
        Err(_) => return Route::Disabled,
    }
    match std::fs::File::open(dir.join(RELAY_FILE)) {
        Ok(file) => {
            let mut buf = Vec::with_capacity(MAX_RELAY_FILE as usize);
            if file.take(MAX_RELAY_FILE).read_to_end(&mut buf).is_err() {
                return Route::Disabled;
            }
            let Ok(text) = std::str::from_utf8(&buf) else { return Route::Disabled };
            let trimmed = text.trim();
            if trimmed.eq_ignore_ascii_case("off") {
                return Route::Disabled;
            }
            return parse_relay_url(trimmed, endpoints.local).map_or(Route::Disabled, Route::Relay);
        }
        Err(e) if e.kind() == ErrorKind::NotFound => {}
        Err(_) => return Route::Disabled,
    }
    Route::Relay(endpoints.relay.clone())
}

/// Identifies the active route when push is usable, or `None` when disabled/misconfigured.
pub fn route_key(dir: &Path, endpoints: &Endpoints) -> Option<String> {
    match resolve_route(dir, endpoints) {
        Route::Direct(account) => Some(format!("direct:{}", account.project)),
        Route::Relay(url) => Some(format!("relay:{url}")),
        Route::Disabled => None,
    }
}

/// Printable ASCII, and not endless.
pub fn plausible_token(token: &str) -> bool {
    (1..=4096).contains(&token.len()) && token.bytes().all(|b| b.is_ascii_graphic())
}

/// Validates and encodes a registered phone token for storage.
/// Legacy FCM tokens are stored verbatim for downgrade compatibility.
pub fn encode_token(token: &str, kind: Option<PushKind>, env: Option<PushEnv>) -> Option<String> {
    match kind.unwrap_or(PushKind::Fcm) {
        PushKind::Fcm => {
            if env.is_some() || !plausible_token(token) {
                return None;
            }
            Some(token.to_owned())
        }
        PushKind::Apns => {
            let env_str = match env? {
                PushEnv::Production => "production",
                PushEnv::Sandbox => "sandbox",
            };
            if !(64..=256).contains(&token.len()) || !token.bytes().all(|b| b.is_ascii_hexdigit()) {
                return None;
            }
            Some(format!("apns:{env_str}\n{token}"))
        }
    }
}

fn decode_stored_token(stored: &str) -> Option<(PushKind, Option<PushEnv>, &str)> {
    if let Some((head, raw)) = stored.split_once('\n') {
        match head {
            "apns:production" => Some((PushKind::Apns, Some(PushEnv::Production), raw)),
            "apns:sandbox" => Some((PushKind::Apns, Some(PushEnv::Sandbox), raw)),
            _ => None,
        }
    } else {
        Some((PushKind::Fcm, None, stored))
    }
}

/// FCM's HTTP v1 interface (direct with a local service account) or the stateless wake-up relay.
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
    fn access(&mut self, account: Account) -> Result<(&str, &str), Failed> {
        if self.access.as_ref().is_none_or(|a| Instant::now() >= a.2 || a.1 != account.project) {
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

    fn send_direct(&mut self, account: Account, token: &str, ttl: Duration, quiet: bool) -> Result<(), Failed> {
        let (kind, _, raw_token) = decode_stored_token(token).ok_or(Failed::Fatal)?;
        if kind != PushKind::Fcm {
            return Err(Failed::Fatal);
        }
        // Android holds back an app whose urgent pushes show nothing.
        let priority = if quiet { "NORMAL" } else { "HIGH" };
        let android = json!({"priority": priority, "ttl": format!("{}s", ttl.as_secs())});
        let message = json!({"message": {"token": raw_token, "data": {"keygate": "waiting"}, "android": android}});
        let (access, project) = self.access(account)?;
        let (access, url) = (Zeroizing::new(access.to_owned()), format!("/v1/projects/{project}/messages:send"));
        let url = format!("{}{url}", self.endpoints.send);
        match self.post(&url, "application/json", Some(&access), &message.to_string())? {
            (200, _) => Ok(()),
            (401, _) => {
                self.access = None;
                Err(Failed::Retry)
            }
            (403, body) if fcm_error_code(&body, "SENDER_ID_MISMATCH") => Err(Failed::Rejected),
            (404, body) if fcm_error_code(&body, "UNREGISTERED") => Err(Failed::Gone),
            // 429 asks for a minute or more, which is longer than a request waits.
            (500 | 502 | 503 | 504, _) => Err(Failed::Retry),
            _ => Err(Failed::Fatal),
        }
    }

    fn send_relay(&self, relay_url: &str, token: &str, ttl: Duration, quiet: bool) -> Result<(), Failed> {
        let (kind, env, raw_token) = decode_stored_token(token).ok_or(Failed::Fatal)?;
        let ttl_secs = ttl.as_secs().clamp(1, 300);
        let body = match kind {
            PushKind::Fcm => json!({"kind": "fcm", "token": raw_token, "ttl": ttl_secs, "quiet": quiet}),
            PushKind::Apns => {
                let env_str = match env.ok_or(Failed::Fatal)? {
                    PushEnv::Production => "production",
                    PushEnv::Sandbox => "sandbox",
                };
                json!({"kind": "apns", "env": env_str, "token": raw_token, "ttl": ttl_secs, "quiet": quiet})
            }
        };
        match self.post(relay_url, "application/json", None, &body.to_string())? {
            (200 | 204, _) => Ok(()),
            (410, body) if relay_error(&body, "unregistered") => Err(Failed::Gone),
            (422, body) if relay_error(&body, "wrong_app") => Err(Failed::Rejected),
            (500 | 502 | 503 | 504, _) => Err(Failed::Retry),
            _ => Err(Failed::Fatal),
        }
    }
}

/// Whether FCM's error details include the given error code.
fn fcm_error_code(body: &str, code: &str) -> bool {
    let Ok(answer) = serde_json::from_str::<Value>(body) else { return false };
    let details = answer.pointer("/error/details").and_then(Value::as_array);
    details.is_some_and(|d| d.iter().any(|d| d.get("errorCode").and_then(Value::as_str) == Some(code)))
}

/// Whether the relay's JSON error body matches the expected error string.
fn relay_error(body: &str, expected: &str) -> bool {
    let Ok(answer) = serde_json::from_str::<Value>(body) else { return false };
    answer.get("error").and_then(Value::as_str) == Some(expected)
}

impl Sender for Fcm {
    fn send(&mut self, token: &str, ttl: Duration, quiet: bool) -> Result<(), Failed> {
        match resolve_route(&self.dir, &self.endpoints) {
            Route::Direct(account) => self.send_direct(*account, token, ttl, quiet),
            Route::Relay(url) => self.send_relay(&url, token, ttl, quiet),
            Route::Disabled => Err(Failed::Fatal),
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
                Err(Failed::Rejected) => {
                    shared.reject_push(&token);
                    break;
                }
                Err(Failed::Retry) if attempt + 1 < ATTEMPTS => std::thread::sleep(shared.limits.retry * (1 << attempt)),
                Err(Failed::Retry) => {}
            }
        }
    }
}
