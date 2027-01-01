//! What the bridge knows, which is only what keygate and the phone have told it, and what keygate's messages do to it.

use std::collections::{BTreeMap, VecDeque};
use std::io::Write;
use std::net::Ipv4Addr;
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::SyncSender;
use std::sync::{Arc, Condvar, Mutex, MutexGuard};
use std::time::{Duration, Instant};

use keygate_wire::ipc::{Ask, FromBridge, KeyInfo, Phone, Reach, ToBridge};
use keygate_wire::phone::{Outcome, PairState};
use rustls::ServerConfig;
use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};
use zeroize::Zeroizing;

use crate::Limits;
use crate::endpoints;
use crate::files::{self, CERTIFICATE, PUSH_TOKEN, Protect};
use crate::net;
use crate::push::{self, Job};
use crate::serve::Connections;
use crate::tailscale::Network;
use keygate_wire::qr::format_endpoints;

/// Requests and their ends that are remembered at most. keygate has 16 rows.
const REMEMBERED: usize = 64;
/// Between pushes about requests that the vault refused.
const REFUSAL_GAP: Duration = Duration::from_secs(180);
/// Ticks between looks at the push credential while nothing is being paired.
const IDLE: u32 = 15;
/// How long such a push is worth delivering.
const REFUSAL_TTL: Duration = Duration::from_secs(100);

/// A request that keygate has not closed.
pub struct Waiting {
    pub ask: Ask,
    pub until: Instant,
    /// How many approvals keygate did not take.
    rejected: u32,
    /// The phone's answer is with keygate: the phone knows that the request ends.
    by_phone: bool,
}

/// The pairing that a QR code is shown for.
pub struct Pairing {
    pub secret: [u8; 32],
    pub until: Instant,
    pub used: bool,
    /// First usable address advertised for this pairing secret, frozen so mid-pairing network churn
    /// cannot cause a pairing-code hash mismatch.
    pub frozen_address: Option<String>,
}

/// The phone that sent the secret, and what keygate made of it.
pub struct Candidate {
    pub connection: [u8; keygate_core::warm::P384_POINT_LEN],
    pub state: PairState,
    pub pairing: [u8; 16],
}

/// The certificate the listener uses, and its SHA-256.
#[derive(Clone)]
pub struct Identity {
    pub tls: Arc<ServerConfig>,
    pub fingerprint: [u8; 32],
}

#[derive(Default)]
pub struct State {
    pub phone: Option<Phone>,
    pub requests: BTreeMap<[u8; 16], Waiting>,
    /// The ends of closed requests: whether they were signed. Latest last.
    closed: VecDeque<([u8; 16], bool)>,
    pub keys: Vec<KeyInfo>,
    /// When the open vault closes.
    pub vault: Option<Instant>,
    pub missing: u32,
    /// Armed warm phone-unlock offer and its absolute deadline.
    pub warm: Option<(keygate_wire::ipc::WarmOffer, Instant)>,
    /// The latest refusal for the vault: key, whether it was locked, and when.
    pub refused: Option<([u8; 32], bool, Instant)>,
    refusal_pushed: Option<Instant>,
    /// Until when a request waits at the PC for the unlock, as far as the bridge is told.
    pub unlock: Option<Instant>,
    pub pairing: Option<Pairing>,
    pub candidate: Option<Candidate>,
    pub identity: Option<Identity>,
    /// The phone's push token.
    pub token: Option<String>,
    /// True when the push route rejected the current token (e.g. wrong Firebase project).
    pub push_rejected: bool,
    /// The port the loopback listener has.
    pub port: Option<u16>,
    /// Non-loopback Private LAN/VPN IPv4 addresses the bridge should directly bind on `port`.
    pub bind_ips: Vec<Ipv4Addr>,
    /// Current advertised endpoints (for authenticated `state` replies so paired phones survive DHCP).
    pub advertised_endpoints: Vec<String>,
    /// `ip:port` list as last told for the QR code, which the pairing code covers.
    pub address: String,
    /// Monotonic counter incremented on every poke so multiple waiters never steal each other's wakeups.
    pub poke_gen: u64,
}

pub struct Shared {
    pub dir: PathBuf,
    pub protect: Arc<dyn Protect>,
    pub limits: Limits,
    pub connections: Connections,
    state: Mutex<State>,
    changed: Condvar,
    stopping: AtomicBool,
    to_keygate: Mutex<Box<dyn Write + Send>>,
    push: SyncSender<Job>,
}

/// A certificate and key for one pairing, which the phone pins.
fn new_certificate() -> Option<(Vec<u8>, Zeroizing<Vec<u8>>)> {
    let key = rcgen::KeyPair::generate_for(&rcgen::PKCS_ECDSA_P384_SHA384).ok()?;
    let certificate = rcgen::CertificateParams::new(vec!["keygate".to_owned()]).ok()?.self_signed(&key).ok()?;
    Some((certificate.der().to_vec(), Zeroizing::new(key.serialize_der())))
}

/// TLS 1.3 with this certificate.
fn identity(certificate: &[u8], key: &[u8]) -> Option<Identity> {
    let key = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(key.to_vec()));
    let tls = ServerConfig::builder_with_provider(crate::provider())
        .with_protocol_versions(&[&rustls::version::TLS13])
        .ok()?
        .with_no_client_auth()
        .with_single_cert(vec![CertificateDer::from(certificate.to_vec())], key)
        .ok()?;
    let digest = ring::digest::digest(&ring::digest::SHA256, certificate);
    Some(Identity { tls: Arc::new(tls), fingerprint: digest.as_ref().try_into().ok()? })
}

impl Shared {
    pub fn new(
        dir: PathBuf,
        protect: Arc<dyn Protect>,
        limits: Limits,
        to_keygate: Box<dyn Write + Send>,
        push: SyncSender<Job>,
    ) -> Shared {
        Shared {
            dir,
            protect,
            limits,
            connections: Connections::default(),
            state: Mutex::default(),
            changed: Condvar::new(),
            stopping: AtomicBool::new(false),
            to_keygate: Mutex::new(to_keygate),
            push,
        }
    }

    pub fn state(&self) -> MutexGuard<'_, State> {
        self.state.lock().unwrap_or_else(|e| e.into_inner())
    }

    pub fn stopping(&self) -> bool {
        self.stopping.load(Ordering::SeqCst)
    }

    pub fn stop(&self) {
        self.stopping.store(true, Ordering::SeqCst);
        self.poke();
        self.connections.close_all();
    }

    pub fn poke(&self) {
        let mut s = self.state();
        s.poke_gen = s.poke_gen.wrapping_add(1);
        drop(s);
        self.changed.notify_all();
    }

    pub fn desired_bind_ips(&self) -> Vec<Ipv4Addr> {
        self.state().bind_ips.clone()
    }

    /// Waits up to `time`, or until `poke_gen` advances past `*seen` or `stopping()` is set.
    pub fn sleep_since(&self, seen: &mut u64, time: Duration) {
        let state = self.state();
        let target = *seen;
        let wait = self.changed.wait_timeout_while(state, time, |s| s.poke_gen == target && !self.stopping());
        let guard = wait.unwrap_or_else(|e| e.into_inner()).0;
        *seen = guard.poke_gen;
    }

    /// A message that cannot be written is one that keygate would not take.
    pub fn tell(&self, message: &FromBridge) -> bool {
        let Ok(frame) = message.encode() else { return false };
        let mut out = self.to_keygate.lock().unwrap_or_else(|e| e.into_inner());
        out.write_all(&frame).and_then(|()| out.flush()).is_ok()
    }

    /// Waits up to `max` for `done` to become true on `State`.
    pub fn wait_until(&self, max: Duration, mut done: impl FnMut(&State) -> bool) {
        let deadline = Instant::now() + max;
        let mut state = self.state();
        while !done(&state) && !self.stopping() {
            let left = deadline.saturating_duration_since(Instant::now());
            if left.is_zero() {
                break;
            }
            state = self.changed.wait_timeout(state, left).unwrap_or_else(|e| e.into_inner()).0;
        }
    }

    /// Asks keygate for something about request `id`, and waits to hear what became of it.
    pub fn answer(&self, id: &[u8], message: impl FnOnce([u8; 16]) -> FromBridge) -> Outcome {
        let Ok(id) = <[u8; 16]>::try_from(id) else { return Outcome::Gone };
        let found = self.state().requests.get_mut(&id).map(|w| {
            w.by_phone = true;
            w.rejected
        });
        let Some(before) = found else { return Outcome::Gone };
        if !self.tell(&message(id)) {
            self.not_answered(&id);
            return Outcome::NotAccepted;
        }
        let waits = |s: &mut State| s.requests.get(&id).is_some_and(|w| w.rejected == before) && !self.stopping();
        let waited = self.changed.wait_timeout_while(self.state(), self.limits.answer, waits);
        let state = waited.unwrap_or_else(|e| e.into_inner()).0;
        match state.requests.get(&id) {
            Some(waiting) if waiting.rejected != before => Outcome::NotAccepted,
            Some(_) => {
                drop(state);
                self.not_answered(&id);
                Outcome::NoAnswer
            }
            None => match state.closed.iter().rev().find(|c| c.0 == id) {
                Some((_, true)) => Outcome::Signed,
                Some((_, false)) => Outcome::Refused,
                None => Outcome::Gone,
            },
        }
    }

    /// keygate did not end the request for this answer.
    fn not_answered(&self, id: &[u8; 16]) {
        if let Some(waiting) = self.state().requests.get_mut(id) {
            waiting.by_phone = false;
        }
    }

    pub fn apply(&self, message: ToBridge) {
        match message {
            // Only the first message.
            ToBridge::Start { .. } => {}
            ToBridge::Phone(phone) => self.paired(phone),
            ToBridge::Ask(ask) => self.ask(ask),
            ToBridge::Closed { id, signed } => {
                let mut state = self.state();
                if let Some(waiting) = state.requests.remove(&id) {
                    // Answered at the PC, or withdrawn: the phone is to look, so that its notification goes.
                    if !waiting.by_phone {
                        self.push(&state, waiting.until, true);
                    }
                    state.closed.push_back((id, signed));
                    if state.closed.len() > REMEMBERED {
                        state.closed.pop_front();
                    }
                }
            }
            ToBridge::NotAccepted { id } => {
                if let Some(waiting) = self.state().requests.get_mut(&id) {
                    waiting.rejected = waiting.rejected.wrapping_add(1);
                    waiting.by_phone = false;
                }
            }
            ToBridge::NotInVault { key, locked } => self.refused(key, locked),
            ToBridge::Vault { open_secs, missing } => {
                let mut state = self.state();
                state.vault = open_secs.map(|s| Instant::now() + Duration::from_secs(s.into()));
                state.missing = missing;
                // What waited is asked before keygate says this; with nothing asked, the phone only has to look.
                if open_secs.is_some() {
                    self.end_unlock(&mut state);
                }
            }
            ToBridge::Keys(keys) => self.state().keys = keys,
            ToBridge::StartPairing { secret, left_ms } => self.start_pairing(secret, left_ms),
            ToBridge::EndPairing => self.end_pairing(),
            ToBridge::AskUnlock => self.ask_unlock(),
            ToBridge::UnlockOver => self.end_unlock(&mut self.state()),
            ToBridge::WarmOffer(offer) => {
                let mut state = self.state();
                state.warm = if state.phone.is_some() {
                    offer
                        .filter(|o| o.left_secs > 0)
                        .map(|o| (o.clone(), Instant::now() + Duration::from_secs(o.left_secs.into())))
                } else {
                    None
                };
            }
        }
        self.changed.notify_all();
    }

    fn paired(&self, phone: Option<Phone>) {
        let mut state = self.state();
        if state.phone != phone {
            state.unlock = None;
        }
        let Some(phone) = phone else {
            files::delete(&self.dir, CERTIFICATE);
            files::delete(&self.dir, PUSH_TOKEN);
            (state.phone, state.token, state.candidate, state.warm) = (None, None, None, None);
            state.requests.clear();
            state.poke_gen = state.poke_gen.wrapping_add(1);
            return;
        };
        if let Some(candidate) = state.candidate.as_mut().filter(|c| c.connection == phone.connection) {
            (candidate.state, candidate.pairing) = (PairState::Confirmed, phone.pairing);
        }
        if state.identity.is_none() {
            state.identity = self.load_identity().or_else(|| self.make_identity());
        }
        state.token = self.load_token(&phone.pairing);
        state.phone = Some(phone);
        state.poke_gen = state.poke_gen.wrapping_add(1);
    }

    fn load_identity(&self) -> Option<Identity> {
        let stored = files::load(&self.dir, CERTIFICATE, self.protect.as_ref())?;
        let (length, rest) = stored.split_first_chunk::<4>()?;
        let (certificate, key) = rest.split_at_checked(u32::from_be_bytes(*length) as usize)?;
        identity(certificate, key)
    }

    fn make_identity(&self) -> Option<Identity> {
        let (certificate, key) = new_certificate()?;
        let length = (certificate.len() as u32).to_be_bytes();
        let stored = Zeroizing::new([&length[..], &certificate, &key].concat());
        files::save(&self.dir, CERTIFICATE, self.protect.as_ref(), &stored);
        identity(&certificate, &key)
    }

    /// A token is for the pairing it came under.
    fn load_token(&self, pairing: &[u8; 16]) -> Option<String> {
        let stored = files::load(&self.dir, PUSH_TOKEN, self.protect.as_ref())?;
        let (of, token) = stored.split_first_chunk::<16>()?;
        String::from_utf8(token.to_vec()).ok().filter(|_| of == pairing)
    }

    /// The token the paired phone registered.
    pub fn register(
        &self,
        token: &str,
        kind: Option<keygate_wire::phone::PushKind>,
        env: Option<keygate_wire::phone::PushEnv>,
    ) -> bool {
        let mut state = self.state();
        let Some(pairing) = state.phone.as_ref().map(|p| p.pairing) else { return false };
        let Some(encoded) = push::encode_token(token, kind, env) else {
            return false;
        };
        let stored = [&pairing[..], encoded.as_bytes()].concat();
        files::save(&self.dir, PUSH_TOKEN, self.protect.as_ref(), &stored);
        state.token = Some(encoded);
        state.push_rejected = false;
        state.poke_gen = state.poke_gen.wrapping_add(1);
        drop(state);
        self.changed.notify_all();
        true
    }

    /// FCM says this token is gone.
    pub fn forget(&self, token: &str) {
        let mut state = self.state();
        if state.token.as_deref() == Some(token) {
            state.token = None;
            state.push_rejected = false;
            files::delete(&self.dir, PUSH_TOKEN);
            state.poke_gen = state.poke_gen.wrapping_add(1);
        }
        drop(state);
        self.changed.notify_all();
    }

    /// The push route rejected this token as belonging to another app/project.
    pub fn reject_push(&self, token: &str) {
        let mut state = self.state();
        if state.token.as_deref() == Some(token) {
            state.push_rejected = true;
            state.poke_gen = state.poke_gen.wrapping_add(1);
        }
        drop(state);
        self.changed.notify_all();
    }

    fn push(&self, state: &State, until: Instant, quiet: bool) {
        // Full: pushes are waiting already, and one says as much as many.
        if state.token.is_some() && !state.push_rejected {
            let _ = self.push.try_send(Job { until, quiet });
        }
    }

    fn ask_unlock(&self) {
        let mut state = self.state();
        if state.phone.is_some() {
            let until = Instant::now() + self.limits.unlock;
            state.unlock = Some(until);
            self.push(&state, until, false);
        }
    }

    fn end_unlock(&self, state: &mut State) {
        if let Some(until) = state.unlock.take()
            && state.requests.is_empty()
        {
            self.push(state, until, true);
        }
    }

    fn ask(&self, ask: Ask) {
        let until = Instant::now() + Duration::from_millis(ask.left_ms.into());
        let mut state = self.state();
        if state.phone.is_none() || state.requests.len() >= REMEMBERED {
            return;
        }
        let id = ask.id;
        if state.requests.insert(id, Waiting { ask, until, rejected: 0, by_phone: false }).is_none() {
            self.push(&state, until, false);
        }
    }

    fn refused(&self, key: [u8; 32], locked: bool) {
        let now = Instant::now();
        let mut state = self.state();
        state.refused = Some((key, locked, now));
        // With the screen locked too, keygate has refused whatever waited for the unlock.
        if locked {
            self.end_unlock(&mut state);
        }
        if state.refusal_pushed.is_none_or(|at| now >= at + REFUSAL_GAP) {
            state.refusal_pushed = Some(now);
            self.push(&state, now + REFUSAL_TTL, false);
        }
    }

    fn start_pairing(&self, secret: [u8; 32], left_ms: u32) {
        let identity = self.make_identity();
        let mut state = self.state();
        state.identity = identity;
        state.pairing = Some(Pairing {
            secret,
            until: Instant::now() + Duration::from_millis(left_ms.into()),
            used: false,
            frozen_address: None,
        });
        state.candidate = None;
        state.poke_gen = state.poke_gen.wrapping_add(1);
    }

    fn end_pairing(&self) {
        let mut state = self.state();
        state.pairing = None;
        if let Some(candidate) = state.candidate.as_mut().filter(|c| c.state == PairState::Waiting) {
            candidate.state = PairState::Refused;
        }
        if state.phone.is_none() {
            files::delete(&self.dir, CERTIFICATE);
        }
    }
}

/// Tells keygate what changes outside: whether pushes can be sent, reconciles bound interfaces & mDNS,
/// and while pairing, reports how the phone can reach this PC.
pub fn watch(shared: &Shared, mut network: Box<dyn Network>, endpoints: push::Endpoints) {
    let (mut ready, mut told, mut last_route) = (None, None, None);
    let mut mdns_guard: Option<Box<dyn Send>> = None;
    let mut mdns_port: Option<u16> = None;
    let mut seen = shared.state().poke_gen;
    while !shared.stopping() {
        let route = push::route_key(&shared.dir, &endpoints);
        let (token, rejected, pairing, port, fingerprint) = {
            let mut s = shared.state();
            if last_route != route {
                s.push_rejected = false;
                last_route = route.clone();
            }
            (s.token.is_some(), s.push_rejected, s.pairing.is_some(), s.port, s.identity.as_ref().map(|i| i.fingerprint))
        };
        let can = token && route.is_some() && !rejected;
        if ready.replace(can) != Some(can) {
            shared.tell(&FromBridge::Push { ready: can });
        }

        // Continuously reconcile adapters, bind IPs, advertised endpoints, and mDNS even when not pairing.
        let plan = port.map(|p| {
            let mode = endpoints::load_mode(&shared.dir);
            let manual = endpoints::load(&shared.dir);
            let snap = network.snapshot(p, p);
            net::plan(&snap, p, &manual, mode)
        });
        if let Some(ref plan) = plan {
            let new_eps: Vec<String> = plan.endpoints.iter().map(|e| e.format()).collect();
            let mut s = shared.state();
            let binds_changed = s.bind_ips != plan.bind_ips;
            if binds_changed {
                s.bind_ips.clone_from(&plan.bind_ips);
                s.poke_gen = s.poke_gen.wrapping_add(1);
            }
            if s.advertised_endpoints != new_eps {
                s.advertised_endpoints = new_eps;
            }
            drop(s);
            if binds_changed {
                shared.changed.notify_all();
            }
            if plan.register_mdns && mdns_port != port {
                mdns_guard = port.and_then(|p| network.register_mdns(p));
                mdns_port = if mdns_guard.is_some() { port } else { None };
            } else if !plan.register_mdns && mdns_guard.is_some() {
                mdns_guard = None;
                mdns_port = None;
            }
        } else if mdns_guard.is_some() {
            mdns_guard = None;
            mdns_port = None;
        }

        match fingerprint.filter(|_| pairing) {
            None => told = None,
            Some(fingerprint) => {
                let listening = match plan {
                    None => FromBridge::Listening {
                        fingerprint,
                        address: String::new(),
                        reach: Reach::PortTaken,
                        transports: Vec::new(),
                        hints: Vec::new(),
                    },
                    Some(plan) => FromBridge::Listening {
                        fingerprint,
                        address: format_endpoints(&plan.endpoints),
                        reach: plan.reach,
                        transports: plan.transports,
                        hints: plan.hints,
                    },
                };
                if told.as_ref() != Some(&listening) {
                    if let FromBridge::Listening { address, reach, .. } = &listening {
                        let mut s = shared.state();
                        s.address.clone_from(address);
                        if *reach == Reach::Ready
                            && let Some(p) = s.pairing.as_mut()
                            && p.frozen_address.is_none()
                        {
                            p.frozen_address = Some(address.clone());
                        }
                    }
                    shared.tell(&listening);
                    told = Some(listening);
                }
            }
        }
        // Only a pairing, with the user in front of it, is worth looking often.
        shared.sleep_since(&mut seen, if pairing { shared.limits.tick } else { shared.limits.tick * IDLE });
    }
    drop(mdns_guard);
}
