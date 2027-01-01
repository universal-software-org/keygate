//! The mobile app state machine, shared across Android (Kotlin) and future iOS (SwiftUI).
//! Enforces all 9 rules of `formal/APP_SPEC.md` (`formal/app.qnt`). Every transition is synchronous and pure:
//! callers pass an [`Event`] and monotonic `now_ms`, and receive a [`Step`] containing the current [`Screen`]
//! and platform [`Effect`]s to execute.

use serde::{Deserialize, Serialize};

use crate::data::{Ending, Endpoint, Invite, Outcome, Pairing, Request, Snapshot, Trouble};
use crate::look::{self, Act, Card, Warning};
use crate::tap_guard::TapGuard;
use crate::texts;

/// The scan's two minutes and the two to confirm at the PC.
const PAIR_MS: u64 = 240_000;
const ASK_EVERY_MS: u64 = 1_000;

pub const NO_CAMERA: &str = "Keygate needs the camera to scan the code. Allow it in Android settings.";
pub const CODE_REFUSED: &str = "The PC did not take this code. It may be old: press \"Pair a phone\" again.";
pub const KEYS_GONE: &str =
    "This phone's approval key is gone or no longer works (a fingerprint was added or removed). Unpair, then pair again.";

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum Screen {
    Welcome {
        message: Option<String>,
    },
    Scan {
        message: Option<String>,
    },
    Compare {
        code: Option<String>,
        note: Option<String>,
    },
    Home {
        headline: String,
        vault: String,
        unlock: bool,
        requests: Vec<Request>,
        cards: Vec<Card>,
        left: Vec<u32>,
        refusal: Option<String>,
        notifications: String,
        problem: Option<String>,
        danger: bool,
        #[serde(rename = "listChanged")]
        list_changed: bool,
        busy: bool,
        #[serde(rename = "keysGone")]
        keys_gone: bool,
        #[serde(rename = "warmSeconds", default)]
        warm_seconds: Option<u32>,
        #[serde(rename = "vaultOpen", default)]
        vault_open: bool,
        #[serde(rename = "vaultBusy", default)]
        vault_busy: bool,
    },
    Approval {
        request: Box<Request>,
        #[serde(rename = "secondsLeft")]
        seconds_left: Option<u32>,
        others: bool,
        status: Option<String>,
        open: bool,
        #[serde(rename = "canDeny")]
        can_deny: bool,
        more: usize,
        who: String,
        server: String,
        key: String,
        command: String,
        warning: Option<Warning>,
        covers: Option<String>,
        buttons: Vec<Act>,
        ended: Option<String>,
    },
    Keys {
        list: String,
        lines: Vec<String>,
        first: bool,
        message: Option<String>,
        seen: bool,
    },
    Remove {
        message: Option<String>,
    },
    About,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum Effect {
    DeleteKeys,
    CreateAndPair {
        epoch: u64,
        invite: Invite,
        #[serde(rename = "allowWarm", default)]
        allow_warm: bool,
    },
    PollPairStatus {
        epoch: u64,
        invite: Invite,
    },
    SavePairing {
        pairing: Option<Pairing>,
    },
    RegisterPush,
    ForgetPush,
    Fetch {
        epoch: u64,
        pairing: Pairing,
        #[serde(rename = "askedMs")]
        asked_ms: u64,
    },
    HeardSnapshot {
        snapshot: Option<Snapshot>,
    },
    SignApproval {
        epoch: u64,
        attempt: u64,
        handle: i64,
        choice: u32,
        title: String,
        detail: String,
    },
    AbandonFinger,
    SendApprove {
        epoch: u64,
        attempt: u64,
        pairing: Pairing,
        handle: i64,
        choice: u32,
        signature: String,
    },
    SendDeny {
        epoch: u64,
        attempt: u64,
        pairing: Pairing,
        #[serde(rename = "requestId")]
        request_id: String,
    },
    ConfirmList {
        epoch: u64,
        attempt: u64,
        list: String,
        title: String,
    },
    DecryptWarm {
        epoch: u64,
        attempt: u64,
        pairing: Pairing,
        ciphertext: String,
        #[serde(rename = "hostP384Pub")]
        host_p384_pub: String,
        #[serde(rename = "hostMlkemEk")]
        host_mlkem_ek: String,
        nonce: String,
        hours: u32,
        title: String,
        detail: String,
    },
    SendWarmUnlock {
        epoch: u64,
        attempt: u64,
        pairing: Pairing,
        #[serde(rename = "sealedFrame")]
        sealed_frame: String,
    },
    SendLockVault {
        epoch: u64,
        attempt: u64,
        pairing: Pairing,
    },
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum Event {
    Shown,
    StartScan {
        #[serde(rename = "allowWarm", default)]
        allow_warm: bool,
    },
    CameraDenied,
    CancelPairing,
    Scanned {
        invite: Option<Invite>,
        error: Option<String>,
    },
    PairDone {
        epoch: u64,
        invite: Invite,
        approval: Option<String>,
        code: Option<String>,
        note: Option<String>,
        trouble: Option<Trouble>,
        error: Option<String>,
    },
    PairStatusDone {
        epoch: u64,
        /// `None`: still waiting. `Some("")`: refused. `Some(b64)`: confirmed pairing id.
        id: Option<String>,
        error: Option<String>,
        removed: bool,
    },
    Refresh {
        notifications: String,
    },
    FetchDone {
        epoch: u64,
        #[serde(rename = "askedMs")]
        asked_ms: u64,
        snapshot: Snapshot,
        #[serde(rename = "untilText")]
        until_text: Option<String>,
        #[serde(rename = "knownLines", default)]
        known_lines: Vec<String>,
        #[serde(rename = "snapshotLines", default)]
        snapshot_lines: Vec<String>,
        notifications: String,
    },
    FetchFailed {
        epoch: u64,
        trouble: Option<Trouble>,
        error: Option<String>,
        notifications: String,
    },
    OpenWaiting,
    OpenRequest {
        id: String,
        #[serde(rename = "knownLines", default)]
        known_lines: Vec<String>,
    },
    OtherTimes,
    Approve {
        choice: u32,
    },
    SignBytesFailed {
        epoch: u64,
        attempt: u64,
        message: String,
    },
    FingerDone {
        epoch: u64,
        attempt: u64,
        signature: Option<String>,
        #[serde(rename = "keysUsable")]
        keys_usable: bool,
    },
    Deny,
    AnswerDone {
        epoch: u64,
        attempt: u64,
        outcome: Option<Outcome>,
        trouble: Option<Trouble>,
        error: Option<String>,
        notifications: String,
    },
    Back {
        notifications: String,
    },
    ShowList {
        #[serde(rename = "snapshotLines", default)]
        snapshot_lines: Vec<String>,
    },
    ListSeen,
    TakeList {
        notifications: String,
    },
    ConfirmListDone {
        epoch: u64,
        attempt: u64,
        list: String,
        yes: bool,
        notifications: String,
    },
    AskRemove,
    OpenAbout,
    Remove,
    WarmUnlock {
        hours: u32,
    },
    WarmDecryptDone {
        epoch: u64,
        attempt: u64,
        #[serde(rename = "sealedFrame")]
        sealed_frame: Option<String>,
        #[serde(rename = "keysUsable")]
        keys_usable: bool,
    },
    LockVault,
    VaultActionDone {
        epoch: u64,
        attempt: u64,
        trouble: Option<Trouble>,
        error: Option<String>,
        notifications: String,
    },
    Tick {
        notifications: String,
        #[serde(rename = "knownLines", default)]
        known_lines: Vec<String>,
    },
    Resumed {
        pairing: Option<Pairing>,
        #[serde(rename = "keysUsable")]
        keys_usable: bool,
        notifications: String,
        #[serde(rename = "knownLines", default)]
        known_lines: Vec<String>,
    },
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Step {
    pub screen: Screen,
    #[serde(rename = "canGoBack")]
    pub can_go_back: bool,
    pub effects: Vec<Effect>,
}

struct Pairing0 {
    invite: Invite,
    approval: String,
    until: u64,
    asking: bool,
    next: u64,
}

struct Open {
    request: Request,
    until: u64,
    elsewhere: bool,
    ended: Option<String>,
    others: bool,
    status: Option<String>,
    closed: bool,
    busy: bool,
    finger_active: bool,
    attempt: u64,
    choice: Option<u32>,
}

struct ListPrompt {
    list: String,
    lines: Vec<String>,
    first: bool,
    message: Option<String>,
    seen: bool,
    confirm_pending: bool,
    confirm_attempt: u64,
}

pub struct AppModel {
    screen: Screen,
    guard: TapGuard,
    pairing: Option<Pairing>,
    pairing0: Option<Pairing0>,
    open: Option<Open>,
    list_prompt: Option<ListPrompt>,
    snapshot: Option<Snapshot>,
    known_lines: Vec<String>,
    fetched: u64,
    until_text: Option<String>,
    notifications: String,
    problem: Option<String>,
    danger: bool,
    fetching: bool,
    again: bool,
    gone: bool,
    tapped: bool,
    epoch: u64,
    next_attempt: u64,
    next_confirm_attempt: u64,
    allow_warm_pair: bool,
    vault_busy: bool,
    vault_attempt: u64,
}

impl AppModel {
    pub fn new(pairing: Option<Pairing>, keys_usable: bool, notifications: String, now_ms: u64) -> Self {
        let mut model = Self {
            screen: Screen::Welcome { message: None },
            guard: TapGuard::new(now_ms),
            pairing: pairing.clone(),
            pairing0: None,
            open: None,
            list_prompt: None,
            snapshot: None,
            known_lines: Vec::new(),
            fetched: 0,
            until_text: None,
            notifications,
            problem: None,
            danger: false,
            fetching: false,
            again: false,
            gone: false,
            tapped: false,
            epoch: 1,
            next_attempt: 1,
            next_confirm_attempt: 1,
            allow_warm_pair: false,
            vault_busy: false,
            vault_attempt: 0,
        };
        if pairing.is_some() {
            model.gone = !keys_usable;
            model.render_home(now_ms);
        }
        model
    }

    pub fn screen(&self) -> &Screen {
        &self.screen
    }

    pub fn can_go_back(&self) -> bool {
        !matches!(self.screen, Screen::Home { .. } | Screen::Welcome { .. })
    }

    pub fn dispatch(&mut self, event: Event, now_ms: u64) -> Step {
        let mut effects = Vec::new();
        match event {
            Event::Shown => self.guard.changed(now_ms),
            Event::StartScan { allow_warm } => {
                if self.pairing.is_none() {
                    self.allow_warm_pair = allow_warm;
                    self.screen = Screen::Scan { message: None };
                }
            }
            Event::CameraDenied => {
                if matches!(self.screen, Screen::Welcome { .. }) {
                    self.screen = Screen::Welcome { message: Some(NO_CAMERA.into()) };
                }
            }
            Event::CancelPairing => self.cancel_pairing(&mut effects),
            Event::Scanned { invite, error } => self.scanned(invite, error, &mut effects),
            Event::PairDone { epoch, invite, approval, code, note, trouble, error } => {
                self.pair_done(epoch, invite, approval, code, note, trouble, error, now_ms, &mut effects);
            }
            Event::PairStatusDone { epoch, id, error, removed } => {
                self.pair_status_done(epoch, id, error, removed, now_ms, &mut effects);
            }
            Event::Refresh { notifications } => {
                self.notifications = notifications;
                self.refresh(now_ms, &mut effects);
            }
            Event::FetchDone { epoch, asked_ms, snapshot, until_text, known_lines, snapshot_lines, notifications } => {
                self.notifications = notifications;
                self.fetch_done(epoch, asked_ms, snapshot, until_text, known_lines, snapshot_lines, now_ms, &mut effects);
            }
            Event::FetchFailed { epoch, trouble, error, notifications } => {
                self.notifications = notifications;
                self.fetch_failed(epoch, trouble, error, now_ms, &mut effects);
            }
            Event::OpenWaiting => self.tapped = true,
            Event::OpenRequest { id, known_lines } => {
                if !known_lines.is_empty() {
                    self.known_lines = known_lines;
                }
                self.open_request(&id, now_ms);
            }
            Event::OtherTimes => self.other_times(now_ms),
            Event::Approve { choice } => self.approve(choice, now_ms, &mut effects),
            Event::SignBytesFailed { epoch, attempt, message } => self.sign_bytes_failed(epoch, attempt, message, now_ms),
            Event::FingerDone { epoch, attempt, signature, keys_usable } => {
                self.finger_done(epoch, attempt, signature, keys_usable, now_ms, &mut effects);
            }
            Event::Deny => self.deny(now_ms, &mut effects),
            Event::AnswerDone { epoch, attempt, outcome, trouble, error, notifications } => {
                self.notifications = notifications;
                self.answer_done(epoch, attempt, outcome, trouble, error, now_ms, &mut effects);
            }
            Event::Back { notifications } => {
                self.notifications = notifications;
                self.back(now_ms, &mut effects);
            }
            Event::ShowList { snapshot_lines } => self.show_list(snapshot_lines, now_ms),
            Event::ListSeen => self.list_seen(now_ms),
            Event::TakeList { notifications } => {
                self.notifications = notifications;
                self.take_list(now_ms, &mut effects);
            }
            Event::ConfirmListDone { epoch, attempt, list, yes, notifications } => {
                self.notifications = notifications;
                self.confirm_list_done(epoch, attempt, list, yes, now_ms, &mut effects);
            }
            Event::AskRemove => self.ask_remove(now_ms),
            Event::OpenAbout => self.open_about(now_ms),
            Event::Remove => self.remove(now_ms, &mut effects),
            Event::WarmUnlock { hours } => self.warm_unlock(hours, now_ms, &mut effects),
            Event::WarmDecryptDone { epoch, attempt, sealed_frame, keys_usable } => {
                self.warm_decrypt_done(epoch, attempt, sealed_frame, keys_usable, now_ms, &mut effects);
            }
            Event::LockVault => self.lock_vault(now_ms, &mut effects),
            Event::VaultActionDone { epoch, attempt, trouble, error, notifications } => {
                self.notifications = notifications;
                self.vault_action_done(epoch, attempt, trouble, error, now_ms, &mut effects);
            }
            Event::Tick { notifications, known_lines } => {
                self.notifications = notifications;
                if !known_lines.is_empty() {
                    self.known_lines = known_lines;
                }
                self.tick(now_ms, &mut effects);
            }
            Event::Resumed { pairing, keys_usable, notifications, known_lines } => {
                self.pairing = pairing;
                self.notifications = notifications;
                if !known_lines.is_empty() {
                    self.known_lines = known_lines;
                }
                self.resumed(keys_usable, now_ms, &mut effects);
            }
        }
        Step { screen: self.screen.clone(), can_go_back: self.can_go_back(), effects }
    }

    // --- Pairing ---

    fn cancel_pairing(&mut self, effects: &mut Vec<Effect>) {
        self.epoch += 1;
        self.pairing0 = None;
        if self.pairing.is_none() {
            effects.push(Effect::DeleteKeys);
            self.screen = Screen::Welcome { message: None };
        }
    }

    fn scanned(&mut self, invite: Option<Invite>, error: Option<String>, effects: &mut Vec<Effect>) {
        if !matches!(self.screen, Screen::Scan { .. }) || self.pairing0.is_some() {
            return;
        }
        let Some(invite) = invite else {
            self.screen = Screen::Scan { message: error.or_else(|| Some("That did not work.".into())) };
            return;
        };
        self.screen = Screen::Compare { code: None, note: Some("Connecting to the PC…".into()) };
        effects.push(Effect::CreateAndPair { epoch: self.epoch, invite, allow_warm: self.allow_warm_pair });
    }

    #[allow(clippy::too_many_arguments)]
    fn pair_done(
        &mut self,
        cb_epoch: u64,
        invite: Invite,
        approval: Option<String>,
        code: Option<String>,
        note: Option<String>,
        trouble: Option<Trouble>,
        error: Option<String>,
        now_ms: u64,
        effects: &mut Vec<Effect>,
    ) {
        if cb_epoch != self.epoch {
            return;
        }
        if let (Some(approval), Some(code)) = (approval, code) {
            self.pairing0 = Some(Pairing0 { invite, approval, until: now_ms.saturating_add(PAIR_MS), asking: false, next: 0 });
            self.screen = Screen::Compare { code: Some(code), note };
        } else {
            let why = if trouble == Some(Trouble::Removed) {
                CODE_REFUSED.into()
            } else if let Some(t) = trouble {
                texts::trouble(t).into()
            } else {
                error.unwrap_or_else(|| "That did not work.".into())
            };
            self.failed_pairing(why, effects);
        }
    }

    fn failed_pairing(&mut self, why: String, effects: &mut Vec<Effect>) {
        self.pairing0 = None;
        effects.push(Effect::DeleteKeys);
        self.screen = Screen::Welcome { message: Some(why) };
    }

    fn ask_pairing(&mut self, now_ms: u64, effects: &mut Vec<Effect>) {
        let Some(waiting) = self.pairing0.as_mut() else { return };
        if now_ms >= waiting.until {
            self.failed_pairing("Not confirmed at the PC in time. Start again there.".into(), effects);
            return;
        }
        if waiting.asking || now_ms < waiting.next {
            return;
        }
        waiting.asking = true;
        effects.push(Effect::PollPairStatus { epoch: self.epoch, invite: waiting.invite.clone() });
    }

    fn pair_status_done(
        &mut self,
        cb_epoch: u64,
        id: Option<String>,
        _error: Option<String>,
        removed: bool,
        now_ms: u64,
        effects: &mut Vec<Effect>,
    ) {
        if cb_epoch != self.epoch {
            return;
        }
        let Some(waiting) = self.pairing0.as_mut() else { return };
        waiting.asking = false;
        waiting.next = now_ms.saturating_add(ASK_EVERY_MS);
        if removed {
            self.failed_pairing("The pairing ended. Start it again.".into(), effects);
            return;
        }
        let Some(id) = id else { return };
        if id.is_empty() {
            self.failed_pairing("Refused at the PC.".into(), effects);
            return;
        }
        let waiting = self.pairing0.take().unwrap();
        let endpoints = if waiting.invite.endpoints.is_empty() {
            vec![Endpoint { host: waiting.invite.address.clone(), port: waiting.invite.port }]
        } else {
            waiting.invite.endpoints
        };
        let paired = Pairing {
            id,
            address: waiting.invite.address,
            port: waiting.invite.port,
            fingerprint: waiting.invite.fingerprint,
            approval: waiting.approval,
            list: String::new(),
            endpoints,
        };
        self.pairing = Some(paired.clone());
        self.snapshot = None;
        self.known_lines.clear();
        self.gone = false;
        self.guard.changed(now_ms);
        effects.push(Effect::SavePairing { pairing: Some(paired) });
        effects.push(Effect::RegisterPush);
        self.render_home(now_ms);
        self.refresh(now_ms, effects);
    }

    // --- Home & Fetch ---

    fn render_home(&mut self, now_ms: u64) {
        self.open = None;
        self.list_prompt = None;
        let Some(paired) = &self.pairing else {
            self.screen = Screen::Welcome { message: None };
            return;
        };
        let vault = match &self.snapshot {
            None => texts::NOT_KNOWN.into(),
            Some(now) => match now.unlocked_seconds {
                None => texts::VAULT_LOCKED.into(),
                Some(secs) if now_ms >= self.fetched.saturating_add(u64::from(secs) * 1000) => texts::UNLOCK_OVER.into(),
                Some(_) => self.vault_open(now.missing),
            },
        };
        let waiting: Vec<Request> = self
            .snapshot
            .as_ref()
            .map(|s| s.requests.clone())
            .unwrap_or_default()
            .into_iter()
            .filter(|r| self.left(r, now_ms) > 0)
            .collect();
        let unlock = waiting.is_empty()
            && self
                .snapshot
                .as_ref()
                .and_then(|s| s.unlock_asked)
                .is_some_and(|secs| now_ms < self.fetched.saturating_add(u64::from(secs) * 1000));
        let headline = if unlock {
            texts::UNLOCK_TITLE.into()
        } else if self.snapshot.is_some() {
            texts::waiting(waiting.len())
        } else if self.fetching {
            "Asking the PC…".into()
        } else {
            "Can’t check for requests".into()
        };
        let elsewhere = self.elsewhere(&waiting);
        let cards = waiting.iter().zip(&elsewhere).map(|(r, &e)| look::card(r, e)).collect();
        let left = waiting.iter().map(|r| self.left(r, now_ms)).collect();
        let refusal = self.snapshot.as_ref().and_then(|s| s.refused.as_ref()).map(texts::refusal);
        let list_changed = self.snapshot.as_ref().is_some_and(|s| !s.changes.is_empty() || paired.list.is_empty());
        self.screen = Screen::Home {
            headline,
            vault,
            unlock,
            requests: waiting,
            cards,
            left,
            refusal,
            notifications: self.notifications.clone(),
            problem: if self.gone { Some(KEYS_GONE.into()) } else { self.problem.clone() },
            danger: self.gone || self.danger,
            list_changed,
            busy: self.fetching,
            keys_gone: self.gone,
            warm_seconds: self.snapshot.as_ref().and_then(|s| s.warm.as_ref()).map(|w| w.seconds_left),
            vault_open: self.snapshot.as_ref().and_then(|s| s.unlocked_seconds).is_some(),
            vault_busy: self.vault_busy,
        };
    }

    fn warm_unlock(&mut self, hours: u32, now_ms: u64, effects: &mut Vec<Effect>) {
        // Rule 10 (warmUnlockGuarded): 500ms tap guard, paired, armed warm offer, mutually exclusive with approval/list prompt.
        if !matches!(self.screen, Screen::Home { .. })
            || !self.guard.counts(now_ms)
            || self.pairing.is_none()
            || self.vault_busy
            || self.open.is_some()
            || self.list_prompt.as_ref().is_some_and(|p| p.confirm_pending)
            || !matches!(hours, 1 | 4 | 8 | 20)
        {
            return;
        }
        let Some(pairing) = self.pairing.clone() else {
            return;
        };
        let Some(warm) = self.snapshot.as_ref().and_then(|s| s.warm.clone()) else {
            return;
        };
        let is_refresh = self.snapshot.as_ref().and_then(|s| s.unlocked_seconds).is_some();
        let attempt = self.next_attempt;
        self.next_attempt += 1;
        self.vault_busy = true;
        self.vault_attempt = attempt;
        let label = if hours == 1 { "1 hour".into() } else { format!("{hours} hours") };
        let title = if is_refresh { format!("Refresh vault for {label}") } else { format!("Unlock vault for {label}") };
        let detail = "Keygate on your PC".into();
        effects.push(Effect::DecryptWarm {
            epoch: self.epoch,
            attempt,
            pairing,
            ciphertext: warm.ciphertext,
            host_p384_pub: warm.host_p384_pub,
            host_mlkem_ek: warm.host_mlkem_ek,
            nonce: warm.nonce,
            hours,
            title,
            detail,
        });
        self.render_home(now_ms);
    }

    fn warm_decrypt_done(
        &mut self,
        cb_epoch: u64,
        attempt: u64,
        sealed_frame: Option<String>,
        keys_usable: bool,
        now_ms: u64,
        effects: &mut Vec<Effect>,
    ) {
        if cb_epoch != self.epoch || !self.vault_busy || attempt != self.vault_attempt {
            return;
        }
        let Some(pairing) = self.pairing.clone() else {
            self.vault_busy = false;
            return;
        };
        let Some(sealed_frame) = sealed_frame else {
            self.vault_busy = false;
            self.gone = !keys_usable;
            if matches!(self.screen, Screen::Home { .. }) {
                self.render_home(now_ms);
            }
            return;
        };
        effects.push(Effect::SendWarmUnlock { epoch: self.epoch, attempt, pairing, sealed_frame });
    }

    fn lock_vault(&mut self, now_ms: u64, effects: &mut Vec<Effect>) {
        if !matches!(self.screen, Screen::Home { .. })
            || !self.guard.counts(now_ms)
            || self.vault_busy
            || self.open.is_some()
            || self.snapshot.as_ref().and_then(|s| s.unlocked_seconds).is_none()
        {
            return;
        }
        let Some(pairing) = self.pairing.clone() else { return };
        let attempt = self.next_attempt;
        self.next_attempt += 1;
        self.vault_busy = true;
        self.vault_attempt = attempt;
        effects.push(Effect::SendLockVault { epoch: self.epoch, attempt, pairing });
        self.render_home(now_ms);
    }

    fn vault_action_done(
        &mut self,
        cb_epoch: u64,
        attempt: u64,
        trouble: Option<Trouble>,
        error: Option<String>,
        now_ms: u64,
        effects: &mut Vec<Effect>,
    ) {
        if cb_epoch != self.epoch || attempt != self.vault_attempt {
            return;
        }
        self.vault_busy = false;
        if let Some(t) = trouble {
            self.problem = Some(texts::trouble(t).into());
            self.danger = matches!(t, Trouble::WrongCertificate | Trouble::Removed);
            if matches!(self.screen, Screen::Home { .. }) {
                self.render_home(now_ms);
            }
        } else if let Some(err) = error {
            self.problem = Some(err);
            self.danger = false;
            if matches!(self.screen, Screen::Home { .. }) {
                self.render_home(now_ms);
            }
        } else {
            // Never assume unlocked/locked locally: fetch fresh PC-confirmed state.
            self.refresh(now_ms, effects);
        }
    }

    fn vault_open(&self, missing: u32) -> String {
        let lacking = match missing {
            0 => String::new(),
            1 => " 1 key is not in it.".into(),
            n => format!(" {n} keys are not in it."),
        };
        let until = self.until_text.as_deref().unwrap_or("");
        format!("Unlocked until {until}.{lacking}")
    }

    fn elsewhere(&self, requests: &[Request]) -> Vec<bool> {
        let unnamed = requests.iter().any(|r| r.server.is_none() && r.fingerprint.is_some());
        if !unnamed || self.known_lines.is_empty() {
            return vec![false; requests.len()];
        }
        requests
            .iter()
            .map(|r| {
                r.server.is_none()
                    && r.fingerprint.as_ref().is_some_and(|fp| {
                        let suffix = format!("({fp})");
                        self.known_lines.iter().any(|l| l.contains("→ server ") && l.ends_with(&suffix))
                    })
            })
            .collect()
    }

    fn left(&self, request: &Request, now_ms: u64) -> u32 {
        let deadline = self.fetched.saturating_add(u64::from(request.seconds_left) * 1000);
        if now_ms >= deadline {
            return 0;
        }
        let remaining = (deadline - now_ms).saturating_add(999) / 1000;
        (remaining.min(u64::from(request.seconds_left))) as u32
    }

    fn refresh(&mut self, now_ms: u64, effects: &mut Vec<Effect>) {
        let Some(paired) = self.pairing.clone() else { return };
        if self.fetching {
            self.again = true;
            return;
        }
        self.fetching = true;
        if matches!(self.screen, Screen::Home { .. }) {
            self.render_home(now_ms);
        }
        effects.push(Effect::Fetch { epoch: self.epoch, pairing: paired, asked_ms: now_ms });
    }

    #[allow(clippy::too_many_arguments)]
    fn fetch_done(
        &mut self,
        cb_epoch: u64,
        asked_ms: u64,
        snapshot: Snapshot,
        until_text: Option<String>,
        known_lines: Vec<String>,
        snapshot_lines: Vec<String>,
        now_ms: u64,
        effects: &mut Vec<Effect>,
    ) {
        if cb_epoch != self.epoch || self.pairing.is_none() {
            return;
        }
        self.fetching = false;
        self.fetched = asked_ms;
        self.until_text = until_text;
        self.problem = None;
        self.danger = false;
        if !known_lines.is_empty() {
            self.known_lines = known_lines;
        }
        if !snapshot.endpoints.is_empty()
            && let Some(current) = self.pairing.as_mut()
        {
            let merged = merge_endpoints(&snapshot.endpoints, &current.endpoints);
            if merged != current.endpoints {
                current.address = merged[0].host.clone();
                current.port = merged[0].port;
                current.endpoints = merged;
                effects.push(Effect::SavePairing { pairing: Some(current.clone()) });
            }
        }
        self.snapshot = Some(snapshot.clone());
        effects.push(Effect::HeardSnapshot { snapshot: Some(snapshot) });
        self.arrived(true, snapshot_lines, now_ms, effects);
        if self.again {
            self.again = false;
            self.refresh(now_ms, effects);
        }
    }

    fn fetch_failed(
        &mut self,
        cb_epoch: u64,
        trouble: Option<Trouble>,
        error: Option<String>,
        now_ms: u64,
        effects: &mut Vec<Effect>,
    ) {
        if cb_epoch != self.epoch || self.pairing.is_none() {
            return;
        }
        self.fetching = false;
        self.problem = Some(if let Some(t) = trouble {
            texts::trouble(t).into()
        } else {
            error.unwrap_or_else(|| "That did not work.".into())
        });
        self.danger = trouble == Some(Trouble::WrongCertificate);
        self.snapshot = None;
        self.arrived(false, Vec::new(), now_ms, effects);
        if self.again {
            self.again = false;
            self.refresh(now_ms, effects);
        }
    }

    fn arrived(&mut self, has_snap: bool, snapshot_lines: Vec<String>, now_ms: u64, effects: &mut Vec<Effect>) {
        let wanted = self.tapped;
        self.tapped = false;
        if wanted && has_snap && (self.open.as_ref().is_some_and(|o| o.closed) || matches!(self.screen, Screen::About)) {
            self.render_home(now_ms);
        }
        if self.open.is_some() {
            if has_snap {
                self.follow(now_ms, effects);
            }
            self.render_approval(now_ms);
        } else if matches!(self.screen, Screen::Home { .. }) {
            self.render_home(now_ms);
            if !has_snap {
                return;
            }
            if self.pairing.as_ref().is_some_and(|p| p.list.is_empty()) {
                self.show_list(snapshot_lines, now_ms);
            } else if wanted
                && let Some(first_id) = self
                    .snapshot
                    .as_ref()
                    .and_then(|s| s.requests.iter().find(|r| self.left(r, now_ms) > 0))
                    .map(|r| r.id.clone())
            {
                self.open_request(&first_id, now_ms);
            }
        }
    }

    fn follow(&mut self, now_ms: u64, effects: &mut Vec<Effect>) {
        let Some(snap) = &self.snapshot else { return };
        let Some(reading) = self.open.as_mut() else { return };
        if !reading.closed && (!reading.busy || reading.finger_active) {
            let same = snap.requests.iter().find(|r| r.id == reading.request.id);
            match same {
                None => {
                    close_open(
                        reading,
                        Ending { title: texts::NOT_WAITING_TITLE.into(), text: texts::NOT_WAITING.into() },
                        &mut self.guard,
                        now_ms,
                        effects,
                    );
                }
                Some(s) if s.handle != reading.request.handle || s.invalid != reading.request.invalid => {
                    close_open(
                        reading,
                        Ending {
                            title: "Changed on the PC".into(),
                            text: "The PC changed this request. Open it again from the start.".into(),
                        },
                        &mut self.guard,
                        now_ms,
                        effects,
                    );
                }
                Some(s) => {
                    reading.until = self.fetched.saturating_add(u64::from(s.seconds_left) * 1000);
                }
            }
        }
    }

    // --- Approval ---

    fn open_request(&mut self, id: &str, now_ms: u64) {
        if self.open.is_some() || !matches!(self.screen, Screen::Home { .. }) {
            return;
        }
        let Some(request) = self.snapshot.as_ref().and_then(|s| s.requests.iter().find(|r| r.id == id)).cloned() else {
            return;
        };
        let elsewhere = self.elsewhere(std::slice::from_ref(&request))[0];
        let until = self.fetched.saturating_add(u64::from(request.seconds_left) * 1000);
        self.open = Some(Open {
            request,
            until,
            elsewhere,
            ended: None,
            others: false,
            status: None,
            closed: false,
            busy: false,
            finger_active: false,
            attempt: 0,
            choice: None,
        });
        self.guard.changed(now_ms);
        self.render_approval(now_ms);
    }

    fn render_approval(&mut self, now_ms: u64) {
        let Some(reading) = &self.open else { return };
        let request = &reading.request;
        let seconds = if reading.closed {
            None
        } else {
            let rem = reading.until.saturating_sub(now_ms).saturating_add(999) / 1000;
            Some(rem as u32)
        };
        let more = self
            .snapshot
            .as_ref()
            .map(|s| s.requests.iter().filter(|r| r.id != request.id && self.left(r, now_ms) > 0).count())
            .unwrap_or(0);
        let buttons = if reading.closed {
            look::done()
        } else if reading.busy {
            Vec::new()
        } else {
            look::buttons(request, reading.others)
        };
        self.screen = Screen::Approval {
            request: Box::new(request.clone()),
            seconds_left: seconds,
            others: reading.others,
            status: reading.status.clone(),
            open: !reading.closed && !reading.busy && request.invalid.is_none(),
            can_deny: !reading.closed && !reading.busy,
            more,
            who: look::who(request),
            server: look::server(request, reading.elsewhere),
            key: texts::one_line(&request.key, " "),
            command: look::command(request),
            warning: look::warning(request, reading.elsewhere),
            covers: look::covers(request),
            buttons,
            ended: reading.ended.clone(),
        };
    }

    fn may_act(&self, now_ms: u64) -> bool {
        self.open.as_ref().is_some_and(|o| !o.closed && !o.busy && now_ms < o.until && self.guard.counts(now_ms))
    }

    fn other_times(&mut self, now_ms: u64) {
        if !self.may_act(now_ms) {
            return;
        }
        if let Some(reading) = self.open.as_mut() {
            reading.others = true;
            self.guard.changed(now_ms);
        }
        self.render_approval(now_ms);
    }

    fn approve(&mut self, choice: u32, now_ms: u64, effects: &mut Vec<Effect>) {
        if !self.may_act(now_ms) || self.pairing.is_none() {
            return;
        }
        let Some(reading) = self.open.as_mut() else { return };
        let req = &reading.request;
        // Rule 2: valid, offered, Once-only for unknown servers.
        if req.invalid.is_some() || !req.choices.contains(&choice) || (choice != 0 && req.server.is_none()) {
            return;
        }
        let attempt = self.next_attempt;
        self.next_attempt += 1;
        reading.busy = true;
        reading.finger_active = true;
        reading.attempt = attempt;
        reading.choice = Some(choice);
        reading.status = Some("Waiting for your fingerprint…".into());
        let server = req.server.as_deref().map_or_else(|| "unknown server".into(), |s| texts::one_line(s, " "));
        let title = format!("{}: {server}", texts::allow(choice));
        let detail = format!("Key {}", texts::one_line(&req.key, " "));
        let handle = req.handle;
        effects.push(Effect::SignApproval { epoch: self.epoch, attempt, handle, choice, title, detail });
        self.render_approval(now_ms);
    }

    fn sign_bytes_failed(&mut self, cb_epoch: u64, attempt: u64, message: String, now_ms: u64) {
        if cb_epoch != self.epoch {
            return;
        }
        let Some(reading) = self.open.as_mut() else { return };
        if reading.closed || !reading.finger_active || reading.attempt != attempt {
            return;
        }
        reading.finger_active = false;
        reading.busy = false;
        let mut dummy = Vec::new();
        close_open(reading, Ending { title: "Not signed".into(), text: message }, &mut self.guard, now_ms, &mut dummy);
        self.render_approval(now_ms);
    }

    fn finger_done(
        &mut self,
        cb_epoch: u64,
        attempt: u64,
        signature: Option<String>,
        keys_usable: bool,
        now_ms: u64,
        effects: &mut Vec<Effect>,
    ) {
        if cb_epoch != self.epoch {
            return;
        }
        let Some(paired) = self.pairing.clone() else { return };
        let Some(reading) = self.open.as_mut() else { return };
        if reading.closed || !reading.finger_active || reading.attempt != attempt {
            return;
        }
        reading.finger_active = false;
        match signature {
            None => {
                self.gone = !keys_usable;
                reading.busy = false;
                reading.status = Some(if self.gone { KEYS_GONE } else { "No fingerprint, so nothing was signed." }.into());
                self.guard.changed(now_ms);
            }
            Some(_) if now_ms >= reading.until => {
                reading.busy = false;
                let mut dummy = Vec::new();
                close_open(
                    reading,
                    Ending { title: "Time ran out".into(), text: "The time ran out. Nothing was sent.".into() },
                    &mut self.guard,
                    now_ms,
                    &mut dummy,
                );
            }
            Some(sig) => {
                let choice = reading.choice.unwrap_or(0);
                reading.busy = true;
                reading.status = Some("Sending to the PC…".into());
                effects.push(Effect::SendApprove {
                    epoch: self.epoch,
                    attempt,
                    pairing: paired,
                    handle: reading.request.handle,
                    choice,
                    signature: sig,
                });
            }
        }
        self.render_approval(now_ms);
    }

    fn deny(&mut self, now_ms: u64, effects: &mut Vec<Effect>) {
        if !self.may_act(now_ms) {
            return;
        }
        let Some(paired) = self.pairing.clone() else { return };
        let Some(reading) = self.open.as_mut() else { return };
        let attempt = self.next_attempt;
        self.next_attempt += 1;
        reading.busy = true;
        reading.finger_active = false;
        reading.attempt = attempt;
        reading.choice = None;
        reading.status = Some("Sending to the PC…".into());
        effects.push(Effect::SendDeny { epoch: self.epoch, attempt, pairing: paired, request_id: reading.request.id.clone() });
        self.render_approval(now_ms);
    }

    #[allow(clippy::too_many_arguments)]
    fn answer_done(
        &mut self,
        cb_epoch: u64,
        attempt: u64,
        outcome: Option<Outcome>,
        trouble: Option<Trouble>,
        error: Option<String>,
        now_ms: u64,
        effects: &mut Vec<Effect>,
    ) {
        if cb_epoch != self.epoch {
            return;
        }
        let Some(reading) = self.open.as_mut() else { return };
        if !reading.busy || reading.finger_active || reading.attempt != attempt {
            return;
        }
        reading.busy = false;
        let server =
            reading.request.server.as_deref().map_or_else(|| "a server Keygate doesn’t know".into(), |s| texts::one_line(s, " "));
        let approving = reading.choice.is_some();
        let choice = reading.choice.unwrap_or(0);
        let ending = if let Some(out) = outcome {
            texts::outcome(out, approving, choice, &server)
        } else if let Some(t) = trouble {
            texts::lost(t)
        } else {
            Ending { title: texts::NOT_KNOWN_TITLE.into(), text: error.unwrap_or_else(|| "That did not work.".into()) }
        };
        if outcome == Some(Outcome::NotAccepted) {
            reading.status = Some(ending.text);
            self.guard.changed(now_ms);
        } else {
            let mut dummy = Vec::new();
            close_open(reading, ending, &mut self.guard, now_ms, &mut dummy);
        }
        self.render_approval(now_ms);
        self.refresh(now_ms, effects);
    }

    // --- Navigation ---

    fn back(&mut self, now_ms: u64, effects: &mut Vec<Effect>) {
        match self.screen {
            Screen::Approval { .. } => {
                if self.open.as_ref().is_some_and(|o| o.busy) {
                    return;
                }
                self.guard.changed(now_ms);
                self.render_home(now_ms);
                self.refresh(now_ms, effects);
            }
            Screen::Scan { .. } | Screen::Compare { .. } => self.cancel_pairing(effects),
            Screen::Keys { .. } | Screen::Remove { .. } => {
                self.guard.changed(now_ms);
                self.render_home(now_ms);
            }
            Screen::About => {
                self.guard.changed(now_ms);
                if self.pairing.is_some() {
                    self.render_home(now_ms);
                } else {
                    self.screen = Screen::Welcome { message: None };
                }
            }
            Screen::Home { .. } | Screen::Welcome { .. } => {}
        }
    }

    // --- Key/Server List Confirmation ---

    fn show_list(&mut self, snapshot_lines: Vec<String>, now_ms: u64) {
        let Some(snap) = &self.snapshot else { return };
        let Some(paired) = &self.pairing else { return };
        if !matches!(self.screen, Screen::Home { .. }) {
            return;
        }
        let first = paired.list.is_empty();
        let lines = if first { snapshot_lines } else { snap.changes.clone() };
        self.list_prompt = Some(ListPrompt {
            list: snap.list.clone(),
            lines: lines.clone(),
            first,
            message: None,
            seen: false,
            confirm_pending: false,
            confirm_attempt: 0,
        });
        self.guard.changed(now_ms);
        self.screen = Screen::Keys { list: snap.list.clone(), lines, first, message: None, seen: false };
    }

    fn list_seen(&mut self, now_ms: u64) {
        let Some(prompt) = self.list_prompt.as_mut() else { return };
        if prompt.seen {
            return;
        }
        prompt.seen = true;
        self.guard.changed(now_ms);
        self.screen = Screen::Keys {
            list: prompt.list.clone(),
            lines: prompt.lines.clone(),
            first: prompt.first,
            message: prompt.message.clone(),
            seen: true,
        };
    }

    fn take_list(&mut self, now_ms: u64, effects: &mut Vec<Effect>) {
        let Some(prompt) = self.list_prompt.as_mut() else { return };
        if !prompt.seen || prompt.confirm_pending || !self.guard.counts(now_ms) {
            return;
        }
        let list = prompt.list.clone();
        if self.snapshot.as_ref().map(|s| s.list.as_str()) != Some(list.as_str()) {
            self.guard.changed(now_ms);
            self.render_home(now_ms);
            return;
        }
        let attempt = self.next_confirm_attempt;
        self.next_confirm_attempt += 1;
        prompt.confirm_pending = true;
        prompt.confirm_attempt = attempt;
        effects.push(Effect::ConfirmList { epoch: self.epoch, attempt, list, title: "Use this list of keys and servers".into() });
    }

    fn confirm_list_done(
        &mut self,
        cb_epoch: u64,
        attempt: u64,
        list: String,
        yes: bool,
        now_ms: u64,
        effects: &mut Vec<Effect>,
    ) {
        if cb_epoch != self.epoch {
            return;
        }
        let Some(paired) = self.pairing.clone() else { return };
        let Some(prompt) = self.list_prompt.as_mut() else { return };
        if !prompt.confirm_pending || prompt.confirm_attempt != attempt || prompt.list != list {
            return;
        }
        prompt.confirm_pending = false;
        prompt.confirm_attempt = 0;
        if !yes {
            prompt.message = Some("Not taken.".into());
            self.guard.changed(now_ms);
            self.screen = Screen::Keys {
                list: prompt.list.clone(),
                lines: prompt.lines.clone(),
                first: prompt.first,
                message: prompt.message.clone(),
                seen: prompt.seen,
            };
            return;
        }
        if self.snapshot.as_ref().map(|s| s.list.as_str()) != Some(list.as_str()) {
            self.guard.changed(now_ms);
            self.render_home(now_ms);
            return;
        }
        let updated = Pairing { list, ..paired };
        self.pairing = Some(updated.clone());
        self.snapshot = None;
        self.known_lines.clear();
        self.guard.changed(now_ms);
        effects.push(Effect::SavePairing { pairing: Some(updated) });
        self.render_home(now_ms);
        self.refresh(now_ms, effects);
    }

    // --- Unpair & About ---

    fn ask_remove(&mut self, now_ms: u64) {
        if !matches!(self.screen, Screen::Home { .. }) {
            return;
        }
        self.guard.changed(now_ms);
        self.screen = Screen::Remove { message: None };
    }

    fn open_about(&mut self, now_ms: u64) {
        if !matches!(self.screen, Screen::Welcome { .. } | Screen::Home { .. }) {
            return;
        }
        self.guard.changed(now_ms);
        self.screen = Screen::About;
    }

    fn remove(&mut self, now_ms: u64, effects: &mut Vec<Effect>) {
        if !matches!(self.screen, Screen::Remove { .. }) || !self.guard.counts(now_ms) {
            return;
        }
        self.epoch += 1;
        self.pairing = None;
        self.pairing0 = None;
        self.snapshot = None;
        self.known_lines.clear();
        self.problem = None;
        self.danger = false;
        self.fetching = false;
        self.again = false;
        self.open = None;
        self.list_prompt = None;
        self.vault_busy = false;
        self.vault_attempt = 0;
        self.gone = false;
        self.guard.changed(now_ms);
        effects.push(Effect::ForgetPush);
        effects.push(Effect::HeardSnapshot { snapshot: None });
        effects.push(Effect::DeleteKeys);
        effects.push(Effect::SavePairing { pairing: None });
        self.screen = Screen::Welcome { message: Some("Removed here. Remove the phone in Keygate on the PC too.".into()) };
    }

    // --- Tick & Resumed ---

    fn tick(&mut self, now_ms: u64, effects: &mut Vec<Effect>) {
        self.ask_pairing(now_ms, effects);
        if let Some(reading) = self.open.as_mut() {
            if !reading.closed && !reading.busy && now_ms >= reading.until {
                let mut dummy = Vec::new();
                close_open(
                    reading,
                    Ending { title: "Time ran out".into(), text: "The time ran out. Nothing was signed.".into() },
                    &mut self.guard,
                    now_ms,
                    &mut dummy,
                );
            }
            self.render_approval(now_ms);
        } else if matches!(self.screen, Screen::Home { .. }) {
            self.render_home(now_ms);
        }
    }

    fn resumed(&mut self, keys_usable: bool, now_ms: u64, effects: &mut Vec<Effect>) {
        self.guard.changed(now_ms);
        if self.pairing.is_some() {
            self.gone = !keys_usable;
            if matches!(self.screen, Screen::Welcome { .. } | Screen::Home { .. }) {
                self.render_home(now_ms);
            }
            effects.push(Effect::RegisterPush);
            self.refresh(now_ms, effects);
        }
    }
}

fn close_open(reading: &mut Open, why: Ending, guard: &mut TapGuard, now_ms: u64, effects: &mut Vec<Effect>) {
    reading.closed = true;
    reading.ended = Some(why.title);
    reading.status = Some(why.text);
    if reading.finger_active {
        reading.finger_active = false;
        reading.busy = false;
        effects.push(Effect::AbandonFinger);
    }
    guard.changed(now_ms);
}

/// Merges freshly advertised endpoints with previously stored ones (up to 4), so a temporary VPN outage at home never
/// drops the phone's remote Tailscale/VPN/hostname route. When over 4, old RFC1918 LAN IPs are evicted first.
pub fn merge_endpoints(fresh: &[Endpoint], old: &[Endpoint]) -> Vec<Endpoint> {
    let mut out = Vec::with_capacity(4);
    for ep in fresh {
        if !out.contains(ep) && out.len() < 4 {
            out.push(ep.clone());
        }
    }
    let remaining: Vec<&Endpoint> = old.iter().filter(|ep| !out.contains(ep)).collect();
    let (old_lan, old_remote): (Vec<&Endpoint>, Vec<&Endpoint>) = remaining.into_iter().partition(|ep| is_rfc1918(&ep.host));
    for ep in old_remote.into_iter().chain(old_lan) {
        if out.len() >= 4 {
            break;
        }
        out.push(ep.clone());
    }
    out
}

fn is_rfc1918(host: &str) -> bool {
    let parts: Vec<&str> = host.split('.').collect();
    if parts.len() != 4 {
        return false;
    }
    let (Ok(a), Ok(b), Ok(_), Ok(_)) =
        (parts[0].parse::<u8>(), parts[1].parse::<u8>(), parts[2].parse::<u8>(), parts[3].parse::<u8>())
    else {
        return false;
    };
    a == 10 || (a == 172 && (16..=31).contains(&b)) || (a == 192 && b == 168)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn paired() -> Pairing {
        Pairing {
            id: "CQ==".into(),
            address: "127.0.0.1".into(),
            port: 7390,
            fingerprint: "CA==".into(),
            approval: "Bw==".into(),
            list: "LIST".into(),
            endpoints: vec![Endpoint { host: "127.0.0.1".into(), port: 7390 }],
        }
    }

    fn req(id: &str, handle: i64, server: Option<&str>, invalid: Option<&str>) -> Request {
        Request {
            id: id.into(),
            seconds_left: 100,
            invalid: invalid.map(Into::into),
            handle,
            server: server.map(Into::into),
            fingerprint: Some("SHA256:abc".into()),
            key: "github".into(),
            session: Some("claude [00000000]".into()),
            command: "ssh git@github.com".into(),
            choices: if invalid.is_some() { vec![] } else { vec![0, 900, 3600] },
            window: server.map(|_| 3600),
            shared: false,
        }
    }

    fn snap(requests: Vec<Request>, list: &str, changes: Vec<&str>) -> Snapshot {
        Snapshot {
            unlocked_seconds: Some(7200),
            missing: 0,
            requests,
            refused: None,
            list: list.into(),
            changes: changes.into_iter().map(Into::into).collect(),
            unlock_asked: None,
            endpoints: vec![],
            warm: None,
        }
    }

    fn reading_model(r: Request) -> AppModel {
        let mut m = AppModel::new(Some(paired()), true, "Notifications: on.".into(), 1000);
        m.dispatch(
            Event::FetchDone {
                epoch: 1,
                asked_ms: 1000,
                snapshot: snap(vec![r.clone()], "LIST", vec![]),
                until_text: Some("12:00".into()),
                known_lines: vec![],
                snapshot_lines: vec![],
                notifications: "Notifications: on.".into(),
            },
            1000,
        );
        m.dispatch(Event::OpenRequest { id: r.id, known_lines: vec![] }, 1000);
        m
    }

    #[test]
    fn tap_guard_blocks_early_and_allows_after_500ms() {
        let mut m = reading_model(req("AQ==", 7, Some("github.com"), None));
        let early = m.dispatch(Event::Approve { choice: 0 }, 1499);
        assert!(early.effects.is_empty());
        let ok = m.dispatch(Event::Approve { choice: 0 }, 1500);
        assert!(matches!(ok.effects.as_slice(), [Effect::SignApproval { choice: 0, .. }]));
    }

    #[test]
    fn unknown_server_blocks_window_and_invalid_blocks_approve() {
        let mut m = reading_model(req("AQ==", 7, None, None));
        assert!(m.dispatch(Event::Approve { choice: 3600 }, 2000).effects.is_empty());
        assert!(matches!(
            m.dispatch(Event::Approve { choice: 0 }, 2000).effects.as_slice(),
            [Effect::SignApproval { choice: 0, .. }]
        ));

        let mut inv = reading_model(req("AQ==", 7, Some("github.com"), Some("bad")));
        assert!(inv.dispatch(Event::Approve { choice: 0 }, 2000).effects.is_empty());
        assert!(matches!(inv.dispatch(Event::Deny, 2000).effects.as_slice(), [Effect::SendDeny { .. }]));
    }

    #[test]
    fn cross_epoch_finger_answer_and_confirm_callbacks_are_dropped() {
        // 1. Stale epoch fingerDone
        let mut m = reading_model(req("AQ==", 7, Some("github.com"), None));
        let step = m.dispatch(Event::Approve { choice: 0 }, 2000);
        let attempt = match &step.effects[0] {
            Effect::SignApproval { attempt, .. } => *attempt,
            other => panic!("unexpected: {other:?}"),
        };
        let stale_finger =
            m.dispatch(Event::FingerDone { epoch: 99, attempt, signature: Some("sig".into()), keys_usable: true }, 2100);
        assert!(stale_finger.effects.is_empty());

        // 2. Real fingerDone sends approval, then stale epoch answerDone is dropped
        let sent = m.dispatch(Event::FingerDone { epoch: 1, attempt, signature: Some("sig".into()), keys_usable: true }, 2100);
        assert!(matches!(sent.effects.as_slice(), [Effect::SendApprove { .. }]));
        let stale_ans = m.dispatch(
            Event::AnswerDone {
                epoch: 99,
                attempt,
                outcome: Some(Outcome::Signed),
                trouble: None,
                error: None,
                notifications: "Notifications: on.".into(),
            },
            2200,
        );
        assert!(stale_ans.effects.is_empty());
        if let Screen::Approval { ended, .. } = stale_ans.screen {
            assert!(ended.is_none());
        } else {
            panic!("expected Approval");
        }

        // 3. Stale epoch confirmListDone is dropped
        let mut m2 = AppModel::new(Some(paired()), true, "Notifications: on.".into(), 1000);
        m2.dispatch(
            Event::FetchDone {
                epoch: 1,
                asked_ms: 1000,
                snapshot: snap(vec![], "LIST2", vec!["New: k"]),
                until_text: None,
                known_lines: vec![],
                snapshot_lines: vec![],
                notifications: "Notifications: on.".into(),
            },
            1000,
        );
        m2.dispatch(Event::ShowList { snapshot_lines: vec![] }, 1000);
        m2.dispatch(Event::ListSeen, 1000);
        let take = m2.dispatch(Event::TakeList { notifications: "Notifications: on.".into() }, 1600);
        let catt = match &take.effects[0] {
            Effect::ConfirmList { attempt, .. } => *attempt,
            other => panic!("unexpected: {other:?}"),
        };
        let stale_confirm = m2.dispatch(
            Event::ConfirmListDone {
                epoch: 99,
                attempt: catt,
                list: "LIST2".into(),
                yes: true,
                notifications: "Notifications: on.".into(),
            },
            1700,
        );
        assert!(stale_confirm.effects.is_empty());
        assert!(matches!(stale_confirm.screen, Screen::Keys { .. }));

        // 4. Cancelling pairing bumps epoch and drops late pairDone & pairStatusDone
        let mut m3 = AppModel::new(None, true, "Notifications: on.".into(), 1000);
        m3.dispatch(Event::StartScan { allow_warm: false }, 1000);
        let inv = Invite {
            qr: "keygate".into(),
            address: "127.0.0.1".into(),
            port: 7390,
            fingerprint: "CA==".into(),
            endpoints: vec![Endpoint { host: "127.0.0.1".into(), port: 7390 }],
        };
        m3.dispatch(Event::Scanned { invite: Some(inv.clone()), error: None }, 1000);
        m3.dispatch(Event::CancelPairing, 1000);
        let late_pair = m3.dispatch(
            Event::PairDone {
                epoch: 1,
                invite: inv,
                approval: Some("Bw==".into()),
                code: Some("ABCD-EFGH-JKLM".into()),
                note: None,
                trouble: None,
                error: None,
            },
            1100,
        );
        assert!(matches!(late_pair.screen, Screen::Welcome { .. }));
        let late_status =
            m3.dispatch(Event::PairStatusDone { epoch: 1, id: Some("CQ==".into()), error: None, removed: false }, 1200);
        assert!(late_status.effects.is_empty());
        assert!(matches!(late_status.screen, Screen::Welcome { .. }));
    }

    #[test]
    fn gone_request_abandons_finger_and_stale_attempt_is_dropped() {
        let mut m = reading_model(req("AQ==", 7, Some("github.com"), None));
        let step = m.dispatch(Event::Approve { choice: 0 }, 2000);
        let att1 = match &step.effects[0] {
            Effect::SignApproval { attempt, .. } => *attempt,
            other => panic!("unexpected: {other:?}"),
        };
        let gone = m.dispatch(
            Event::FetchDone {
                epoch: 1,
                asked_ms: 2100,
                snapshot: snap(vec![], "LIST", vec![]),
                until_text: None,
                known_lines: vec![],
                snapshot_lines: vec![],
                notifications: "Notifications: on.".into(),
            },
            2100,
        );
        assert!(gone.effects.contains(&Effect::AbandonFinger));
        let late =
            m.dispatch(Event::FingerDone { epoch: 1, attempt: att1, signature: Some("sig".into()), keys_usable: true }, 2200);
        assert!(late.effects.is_empty());
    }

    #[test]
    fn merge_endpoints_evicts_old_rfc1918_before_remote() {
        let ep = |h: &str, p: u16| Endpoint { host: h.into(), port: p };
        let fresh = vec![ep("192.168.1.10", 7390), ep("10.0.0.5", 7390), ep("172.16.0.1", 7390)];
        let old = vec![ep("192.168.1.20", 7390), ep("pc.tailnet.ts.net", 7390)];
        let merged = merge_endpoints(&fresh, &old);
        assert_eq!(merged.len(), 4);
        assert!(merged.contains(&ep("pc.tailnet.ts.net", 7390)));
        assert!(!merged.contains(&ep("192.168.1.20", 7390)));
    }
}
