//! A waiting request, checked. One [`Checked`] object holds what was proven about it; the screen's text and the bytes the
//! approval key signs both come from that object, so they cannot differ. It stays here, behind a handle.

use std::collections::BTreeMap;
use std::sync::Mutex;

use keygate_core::agent::{self, Connection, HostKey, Incoming, KeyId};
use keygate_core::approval::{self, PhoneKey};
use keygate_core::machine::{ROW_TIMEOUT, WindowTime};
use keygate_core::proof;
use keygate_wire::phone::{self, Key, ServerMessage, decode};

use crate::list::{self, fingerprint, key_blob};
use crate::{Refusal, clean, net};

/// Characters of the reported command that are shown.
pub const MAX_COMMAND: usize = 2000;
const MAX_NAME: usize = 100;
/// How far the phone's clock may be from the PC's, on top of what a proof allows.
const CLOCK_SLACK_S: u64 = 30;
/// Checked requests kept at once, the oldest giving way: keygate shows at most 16 rows.
const KEPT: usize = 64;
const GONE: Refusal = "This request is no longer here. Fetch it again.";

/// What the phone knows about itself.
pub struct Phone {
    pub pairing: [u8; 16],
    /// The public half of the approval key, an uncompressed point.
    pub approval: Vec<u8>,
}

/// The two clocks: Unix seconds to age proofs, and a monotonic one in milliseconds for the countdown.
#[derive(Clone, Copy)]
pub struct Clock {
    pub wall: u64,
    pub now_ms: u64,
}

/// What a request's screen shows.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct View {
    /// The name in the app's own list. `None`: unknown server.
    pub server: Option<String>,
    /// Of the proven host key. `None`: nothing was proven.
    pub fingerprint: Option<String>,
    pub key: String,
    /// Reported by the PC, as is the command. `None`: no valid session proof.
    pub session: Option<String>,
    pub command: String,
    /// The choices in seconds, 0 (Once) first.
    pub choices: Vec<u32>,
    /// The window to offer first. `None`: Once only.
    pub window: Option<u32>,
    /// A window covers every session on the PC, not just this one.
    pub shared: bool,
}

/// A request of the list: shown with a handle to sign it by, or the reason it did not pass the check.
#[derive(Clone, Debug)]
pub struct Shown {
    pub id: Vec<u8>,
    pub seconds_left: u32,
    pub view: Result<(i64, View), Refusal>,
}

#[derive(Clone, Debug)]
pub struct Refused {
    pub key: String,
    pub locked: bool,
    pub seconds_ago: u32,
}

/// The bridge's `state`, as far as the app can stand behind it.
#[derive(Clone, Debug)]
pub struct State {
    /// `None`: the vault is locked.
    pub unlocked_seconds: Option<u32>,
    pub missing: u32,
    pub requests: Vec<Shown>,
    pub refused: Option<Refused>,
    /// A request waits at the PC for the unlock: how long that is still so. `None`: none does.
    pub unlock_seconds: Option<u32>,
    /// keygate's list of keys and servers as it is now, for the app to keep if the user takes it.
    pub list: String,
    /// How it differs from the one the app uses. Empty: it does not.
    pub changes: Vec<String>,
    /// Current valid endpoints advertised by the bridge, so paired phones can refresh hints after DHCP/IP changes.
    pub endpoints: Vec<keygate_wire::qr::Endpoint>,
    /// Armed warm phone-unlock offer, when enabled and armed.
    pub warm: Option<phone::WarmOffer>,
}

/// `known`: the list the app keeps, empty before it has one.
pub fn state(payload: &[u8], known: &str, phone: &Phone, clock: Clock) -> Result<State, Refusal> {
    let Ok(ServerMessage::State { vault, requests, keys, refused, unlock_seconds, endpoints, warm }) = decode(payload) else {
        return Err(net::UNREADABLE);
    };
    let kept = list::parse(known)?;
    let requests = requests.iter().map(|r| one(r, &kept, phone, clock)).collect();
    let name = |public: &[u8]| {
        let key = kept.iter().chain(&keys).find(|k| k.public == public);
        key.map_or_else(|| "a key".into(), |k| clean(&k.name, MAX_NAME))
    };
    let valid_endpoints = endpoints
        .unwrap_or_default()
        .into_iter()
        .filter_map(|raw| keygate_wire::qr::Endpoint::parse(&raw))
        .take(keygate_wire::qr::MAX_ENDPOINTS)
        .collect();
    let valid_warm = warm.filter(|w| {
        w.ciphertext.len() == keygate_core::warm::RSA_BYTES
            && w.host_p384_pub.len() == keygate_core::warm::P384_POINT_LEN
            && w.host_mlkem_ek.len() == keygate_core::warm::MLKEM1024_EK_LEN
            && w.nonce.len() == 32
            && w.seconds_left > 0
    });
    Ok(State {
        unlocked_seconds: vault.unlocked_seconds,
        unlock_seconds: unlock_seconds.map(row_seconds),
        missing: vault.missing,
        requests,
        refused: refused.map(|r| Refused { key: name(&r.key), locked: r.locked, seconds_ago: r.seconds_ago }),
        changes: list::changes(&kept, &keys),
        list: list::text(&keys),
        endpoints: valid_endpoints,
        warm: valid_warm,
    })
}

/// No more than a request waits, whatever the bridge says.
fn row_seconds(seconds: u32) -> u32 {
    seconds.min(ROW_TIMEOUT.as_secs() as u32)
}

fn one(request: &phone::Request, known: &[Key], phone: &Phone, clock: Clock) -> Shown {
    let seconds_left = row_seconds(request.seconds_left);
    let view = checked(request, known, phone, clock).map(|(checked, view)| (keep(checked), view));
    Shown { id: request.id.clone(), seconds_left, view }
}

/// Everything that is signed, and until when it may be.
struct Checked {
    id: Vec<u8>,
    pairing: [u8; 16],
    approval: Vec<u8>,
    nonce: [u8; 32],
    data: Vec<u8>,
    key: KeyId,
    server: Option<HostKey>,
    session: Option<[u8; 32]>,
    view: View,
    deadline_ms: u64,
}

impl Checked {
    fn request(&self) -> approval::Request<'_> {
        approval::Request {
            pairing: self.pairing,
            nonce: self.nonce,
            data: &self.data,
            key: &self.key,
            server: self.server.as_ref(),
            session: self.session,
            shared: self.view.shared,
        }
    }

    /// The choice as keygate-core has it, if it is one that the screen offers.
    fn offered(&self, choice: u32) -> Result<Option<WindowTime>, Refusal> {
        if !self.view.choices.contains(&choice) {
            return Err("That choice is not offered for this request.");
        }
        Ok(window_time(choice))
    }

    fn same(&self, other: &Checked) -> bool {
        let fields = |c: &Checked| (c.id.clone(), c.pairing, c.nonce, c.data.clone(), c.key.clone());
        fields(self) == fields(other)
            && (&self.approval, &self.server, self.session, &self.view)
                == (&other.approval, &other.server, other.session, &other.view)
    }
}

fn window_time(seconds: u32) -> Option<WindowTime> {
    WindowTime::ALL.into_iter().find(|t| t.duration().as_secs() == u64::from(seconds))
}

/// The login as keygate's own parser judges it, with the server that proved itself.
fn login(request: &phone::Request) -> Result<agent::SignRequest, Refusal> {
    let mut connection = Connection::new();
    if let Some(bind) = &request.bind
        && !matches!(connection.handle(bind), Incoming::Reply(r) if r == agent::success())
    {
        return Err("The server's proof of who it is does not check out.");
    }
    match connection.handle(&request.sign) {
        Incoming::Sign(sign) if sign.is_login() => Ok(sign),
        _ => Err(
            "This is not a normal SSH login from your PC: it would sign something else, or comes over a forwarded connection.",
        ),
    }
}

/// Whether the proof was good when the request arrived, which is when keygate judged it: a proof lasts 35 seconds and a
/// request 100.
fn session(request: &phone::Request, clock: Clock) -> Result<Option<proof::Proof>, Refusal> {
    let Some(tag) = &request.proof else { return Ok(None) };
    let age = ROW_TIMEOUT.as_secs().saturating_sub(request.seconds_left.into());
    let arrived = clock.wall.saturating_sub(age);
    let near = [arrived, arrived.saturating_sub(CLOCK_SLACK_S), arrived.saturating_add(CLOCK_SLACK_S)];
    match near.into_iter().find_map(|at| proof::verify(tag, at).ok()) {
        Some(proof) => Ok(Some(proof)),
        // keygate offers a window only with a good proof. To sign without the session would not be what it has.
        None if request.window.is_some() => Err("The session proof does not check out. Is the clock of this phone right?"),
        None => Ok(None),
    }
}

fn session_label(proof: &proof::Proof) -> String {
    let name = if proof.name().is_empty() { "unnamed" } else { proof.name() };
    let key = proof.session().as_bytes().iter().take(4).map(|b| format!("{b:02x}")).collect::<String>();
    format!("{name} [{key}]")
}

fn checked(request: &phone::Request, known: &[Key], phone: &Phone, clock: Clock) -> Result<(Checked, View), Refusal> {
    if request.id.len() != 16 {
        return Err(net::UNREADABLE);
    }
    let nonce = request.nonce[..].try_into().map_err(|_| net::UNREADABLE)?;
    let login = login(request)?;
    let ours = known.iter().find(|k| key_blob(&k.public) == login.key().blob());
    let ours = ours.ok_or("It is for a key that is not on this phone's list.")?;
    let server = login.server().cloned();
    let named = server.as_ref().and_then(|h| ours.servers.iter().find(|s| s.key == h.blob()));
    let proof = session(request, clock)?;
    let allowed = named.is_some() && proof.is_some();
    let window = request.window.filter(|&w| allowed && window_time(w).is_some());
    let windows = WindowTime::ALL.map(|t| t.duration().as_secs() as u32);
    let choices = if window.is_some() { [&[0][..], &windows].concat() } else { vec![0] };
    let view = View {
        server: named.map(|s| clean(&s.name, MAX_NAME)),
        fingerprint: server.as_ref().map(|h| fingerprint(h.blob())),
        key: clean(&ours.name, MAX_NAME),
        session: proof.as_ref().map(session_label),
        command: clean(&request.command, MAX_COMMAND),
        choices,
        window,
        shared: request.shared,
    };
    let seconds = u64::from(request.seconds_left).min(ROW_TIMEOUT.as_secs());
    let checked = Checked {
        id: request.id.clone(),
        pairing: phone.pairing,
        approval: phone.approval.clone(),
        nonce,
        data: login.data().to_vec(),
        key: login.key().clone(),
        server,
        session: proof.map(|p| *p.session().as_bytes()),
        view: view.clone(),
        deadline_ms: clock.now_ms.saturating_add(seconds * 1000),
    };
    Ok((checked, view))
}

#[derive(Default)]
struct Kept {
    last: i64,
    all: BTreeMap<i64, Checked>,
}

static CHECKED: Mutex<Kept> = Mutex::new(Kept { last: 0, all: BTreeMap::new() });

fn kept() -> std::sync::MutexGuard<'static, Kept> {
    CHECKED.lock().unwrap_or_else(|e| e.into_inner())
}

/// The same request keeps its handle, so a new handle for an id says that something about it changed.
fn keep(checked: Checked) -> i64 {
    let mut kept = kept();
    if let Some((&handle, old)) = kept.all.iter_mut().find(|(_, old)| old.same(&checked)) {
        old.deadline_ms = old.deadline_ms.min(checked.deadline_ms);
        return handle;
    }
    while kept.all.len() >= KEPT {
        kept.all.pop_first();
    }
    kept.last += 1;
    let handle = kept.last;
    kept.all.insert(handle, checked);
    handle
}

/// What the approval key signs for this choice. `now_ms`: the clock of [`Clock::now_ms`].
pub fn signed_bytes(handle: i64, choice: u32, now_ms: u64) -> Result<Vec<u8>, Refusal> {
    let kept = kept();
    let checked = kept.all.get(&handle).ok_or(GONE)?;
    let choice = checked.offered(choice)?;
    if now_ms >= checked.deadline_ms {
        return Err("This request has run out.");
    }
    Ok(checked.request().signed_bytes(choice))
}

/// The frame that approves, once the signature is seen to be this phone's over exactly this request and choice.
pub fn approve(handle: i64, choice: u32, signature: &[u8]) -> Result<Vec<u8>, Refusal> {
    let kept = kept();
    let checked = kept.all.get(&handle).ok_or(GONE)?;
    let time = checked.offered(choice)?;
    let key = PhoneKey::from_sec1(&checked.approval).map_err(|_| "The phone's approval key is not usable.")?;
    approval::verify(&key, &checked.request(), time, signature)
        .map_err(|_| "The signature is not for this request and choice.")?;
    net::approve(&checked.id, choice, signature)
}
