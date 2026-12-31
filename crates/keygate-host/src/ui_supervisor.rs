//! Authoritative agent-side UI supervisor state machine matching `formal/UI_SPEC.md` and `formal/ui.qnt`.
//!
//! Pure and deterministic (no OS I/O or process spawning): callers pass explicit `now: Duration` and execute the
//! returned [`SupervisorEffect`] values.

use std::collections::{BTreeMap, BTreeSet};
use std::time::Duration;

use keygate_wire::ui::{ClickChoice, FromUi, MAX_COMMAND, MAX_NAME, MAX_ROWS, MainPage, MainUiEvent, PromptRow, ToUi};

use crate::bridge::cut;
use crate::waiting::DEAF;

/// Backoff schedule for repeated UI crashes before `Visible` arrives.
const RESPAWN_BACKOFF: [Duration; 3] =
    [Duration::from_millis(250), Duration::from_secs(1), Duration::from_secs(5)];

/// Pending SSH approval request tracked by [`UiSupervisor`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct UiRequest {
    pub request_id: u64,
    pub until: Duration,
    pub session: String,
    pub server: String,
    pub key: String,
    pub command: String,
    pub window_secs: u32,
    pub shared: bool,
    pub known_server: bool,
}

/// Side effect emitted by [`UiSupervisor`] for the host runner to execute.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum SupervisorEffect {
    SpawnUi { session_id: u64 },
    Send(ToUi),
    Accept { request_id: u64, choice: ClickChoice },
    MainAction(MainUiEvent),
}

/// State machine supervising the on-demand `keygate-ui` child process.
#[derive(Debug)]
pub struct UiSupervisor {
    live_session: u64,
    next_session: u64,
    layout_gen: u64,
    visible_at: Option<Duration>,
    open: BTreeMap<u64, UiRequest>,
    /// Temporarily hidden on screen lock (`HideRow`), eligible to re-appear on `Unlock` (`ShowRow`).
    hidden: BTreeMap<u64, UiRequest>,
    closed: BTreeSet<u64>,
    main_open: bool,
    main_page: MainPage,
    locked: bool,
    crash_streak: u32,
    respawn_at: Option<Duration>,
}

impl Default for UiSupervisor {
    fn default() -> Self {
        Self::new()
    }
}

impl UiSupervisor {
    pub fn new() -> Self {
        Self {
            live_session: 0,
            next_session: 1,
            layout_gen: 0,
            visible_at: None,
            open: BTreeMap::new(),
            hidden: BTreeMap::new(),
            closed: BTreeSet::new(),
            main_open: false,
            main_page: MainPage::Allowed,
            locked: false,
            crash_streak: 0,
            respawn_at: None,
        }
    }

    pub fn live_session(&self) -> u64 {
        self.live_session
    }

    pub fn layout_gen(&self) -> u64 {
        self.layout_gen
    }

    pub fn visible_at(&self) -> Option<Duration> {
        self.visible_at
    }

    pub fn open_count(&self) -> usize {
        self.open.len()
    }

    pub fn main_open(&self) -> bool {
        self.main_open
    }

    pub fn locked(&self) -> bool {
        self.locked
    }

    /// True when no prompt is open, `Visible` has not arrived for the current `(live_session, layout_gen)`,
    /// or fewer than [`DEAF`] ms have elapsed since `Visible`.
    pub fn is_deaf(&self, now: Duration) -> bool {
        self.open.is_empty() || self.visible_at.is_none_or(|vis| now < vis.saturating_add(DEAF))
    }

    fn is_live(&self, session_id: u64) -> bool {
        session_id != 0 && session_id == self.live_session
    }

    fn spawn_session(&mut self) -> u64 {
        let s = self.next_session;
        self.next_session += 1;
        self.live_session = s;
        self.respawn_at = None;
        s
    }

    fn quit_live(&mut self, effects: &mut Vec<SupervisorEffect>) {
        self.respawn_at = None;
        self.crash_streak = 0;
        if self.live_session != 0 {
            let s = self.live_session;
            self.live_session = 0;
            self.visible_at = None;
            effects.push(SupervisorEffect::Send(ToUi::Quit { session_id: s }));
        }
    }

    fn sync_prompt_msg(&self, now: Duration) -> ToUi {
        let rows = self
            .open
            .values()
            .take(MAX_ROWS)
            .map(|r| PromptRow {
                request_id: r.request_id,
                session: cut(&r.session, MAX_NAME),
                server: cut(&r.server, MAX_NAME),
                key: cut(&r.key, MAX_NAME),
                command: cut(&r.command, MAX_COMMAND),
                left_ms: r.until.saturating_sub(now).as_millis().min(u32::MAX as u128) as u32,
                window_secs: r.window_secs,
                shared: r.shared,
                known_server: r.known_server,
            })
            .collect();
        ToUi::SyncPrompt {
            session_id: self.live_session,
            layout_gen: self.layout_gen,
            deaf_ms: DEAF.as_millis() as u32,
            locked: self.locked,
            rows,
        }
    }

    fn after_layout_change(&mut self, now: Duration, effects: &mut Vec<SupervisorEffect>) {
        self.layout_gen += 1;
        self.visible_at = None;
        if self.open.is_empty() && !self.main_open {
            self.quit_live(effects);
        } else if self.live_session != 0 {
            let msg = if self.open.is_empty() {
                ToUi::HidePrompt { session_id: self.live_session, layout_gen: self.layout_gen }
            } else {
                self.sync_prompt_msg(now)
            };
            effects.push(SupervisorEffect::Send(msg));
        }
    }

    fn spawn_and_sync(&mut self, now: Duration, effects: &mut Vec<SupervisorEffect>) {
        let s = self.spawn_session();
        self.layout_gen += 1;
        self.visible_at = None;
        effects.push(SupervisorEffect::SpawnUi { session_id: s });
        if !self.open.is_empty() {
            effects.push(SupervisorEffect::Send(self.sync_prompt_msg(now)));
        }
        if self.main_open {
            effects.push(SupervisorEffect::Send(ToUi::ShowMain { session_id: s, page: self.main_page }));
        }
    }

    /// Registers a new pending request, or re-shows one previously hidden by [`Self::hide_row`].
    /// Permanently closed or already-shown request IDs are ignored (`noStaleApproval`).
    pub fn arrive(&mut self, req: UiRequest, now: Duration) -> Vec<SupervisorEffect> {
        if self.open.contains_key(&req.request_id) || self.closed.contains(&req.request_id) {
            return Vec::new();
        }
        self.hidden.remove(&req.request_id);
        if now >= req.until {
            self.closed.insert(req.request_id);
            return Vec::new();
        }
        self.open.insert(req.request_id, req);
        let mut effects = Vec::new();
        if self.live_session == 0 {
            self.spawn_and_sync(now, &mut effects);
        } else {
            self.layout_gen += 1;
            self.visible_at = None;
            effects.push(SupervisorEffect::Send(self.sync_prompt_msg(now)));
        }
        effects
    }

    /// Temporarily hides a row on screen lock or while Hello is up (`HideRow`) without permanently closing it.
    pub fn hide_row(&mut self, request_id: u64, now: Duration) -> Vec<SupervisorEffect> {
        let Some(req) = self.open.remove(&request_id) else {
            return Vec::new();
        };
        self.hidden.insert(request_id, req);
        let mut effects = Vec::new();
        self.after_layout_change(now, &mut effects);
        effects
    }

    /// Re-shows a row previously hidden by [`Self::hide_row`].
    pub fn reshow_row(&mut self, request_id: u64, now: Duration) -> Vec<SupervisorEffect> {
        let Some(req) = self.hidden.remove(&request_id) else {
            return Vec::new();
        };
        self.arrive(req, now)
    }

    /// Updates vault lock state (`lockedBlocksApprove`). Bumps `layout_gen` and clears `visible_at` if requests are open.
    pub fn set_locked(&mut self, locked: bool, now: Duration) -> Vec<SupervisorEffect> {
        if self.locked == locked {
            return Vec::new();
        }
        self.locked = locked;
        let mut effects = Vec::new();
        if !self.open.is_empty() {
            self.after_layout_change(now, &mut effects);
        }
        effects
    }

    /// Expires any open or hidden requests whose deadline has passed, and executes any delayed crash respawn.
    pub fn tick(&mut self, now: Duration) -> Vec<SupervisorEffect> {
        let expired_hidden: Vec<u64> = self.hidden.iter().filter(|(_, r)| now >= r.until).map(|(&id, _)| id).collect();
        for id in expired_hidden {
            self.hidden.remove(&id);
            self.closed.insert(id);
        }

        let expired_open: Vec<u64> = self.open.iter().filter(|(_, r)| now >= r.until).map(|(&id, _)| id).collect();
        let mut effects = Vec::new();
        if !expired_open.is_empty() {
            for id in expired_open {
                self.open.remove(&id);
                self.closed.insert(id);
            }
            self.after_layout_change(now, &mut effects);
        }

        if self.live_session == 0
            && self.respawn_at.is_some_and(|at| now >= at)
            && (!self.open.is_empty() || self.main_open)
        {
            self.spawn_and_sync(now, &mut effects);
        }
        effects
    }

    /// Permanently closes an open or hidden request (broker `Sign`, `Refuse`, phone approval, cancel).
    pub fn close_external(&mut self, request_id: u64, now: Duration) -> Vec<SupervisorEffect> {
        let was_open = self.open.remove(&request_id).is_some();
        let was_hidden = self.hidden.remove(&request_id).is_some();
        if !was_open && !was_hidden {
            return Vec::new();
        }
        self.closed.insert(request_id);
        let mut effects = Vec::new();
        if was_open {
            self.after_layout_change(now, &mut effects);
        }
        effects
    }

    fn is_open_unexpired(&self, id: u64, now: Duration) -> bool {
        !self.closed.contains(&id) && self.open.get(&id).is_some_and(|r| now < r.until)
    }

    /// Processes a message from `keygate-ui`, enforcing rules 1–3 and 5–9.
    /// Accepting a click forwards it to the broker and bumps `layout_gen` without permanently closing rows.
    pub fn on_from_ui(&mut self, msg: FromUi, now: Duration) -> Vec<SupervisorEffect> {
        match msg {
            FromUi::Visible { session_id, layout_gen } => {
                if self.is_live(session_id) && layout_gen == self.layout_gen && !self.open.is_empty() && self.visible_at.is_none() {
                    self.visible_at = Some(now);
                    self.crash_streak = 0;
                }
                Vec::new()
            }
            FromUi::Click { session_id, request_id, layout_gen, choice } => {
                if !self.is_live(session_id) || layout_gen != self.layout_gen || self.is_deaf(now) {
                    return Vec::new();
                }
                let is_approve = matches!(choice, ClickChoice::Once | ClickChoice::Window(_) | ClickChoice::ApproveTicked(_));
                if self.locked && is_approve {
                    return Vec::new();
                }
                let valid = match &choice {
                    ClickChoice::Once | ClickChoice::Window(_) | ClickChoice::Deny => self.is_open_unexpired(request_id, now),
                    ClickChoice::DenyAll => self.open.values().any(|r| now < r.until),
                    ClickChoice::ApproveTicked(ids) => {
                        !ids.is_empty() && ids.iter().all(|&id| self.is_open_unexpired(id, now))
                    }
                };
                if !valid {
                    return Vec::new();
                }
                let mut effects = vec![SupervisorEffect::Accept { request_id, choice }];
                self.after_layout_change(now, &mut effects);
                effects
            }
            FromUi::MainEvent { session_id, event } => {
                if !self.is_live(session_id) {
                    return Vec::new();
                }
                match event {
                    MainUiEvent::Closed => {
                        let mut effects = vec![SupervisorEffect::MainAction(event)];
                        effects.extend(self.close_main(now));
                        effects
                    }
                    MainUiEvent::SelectPage(page) => {
                        self.main_page = page;
                        vec![SupervisorEffect::MainAction(event)]
                    }
                    MainUiEvent::Unlock | MainUiEvent::LockNow => vec![SupervisorEffect::MainAction(event)],
                }
            }
        }
    }

    /// Handles UI process exit, crash, or broken pipe (`crashMeansNoAnswer`).
    /// Never approves, denies, or closes any waiting request. Repeated exits before `Visible` back off via [`Self::tick`].
    pub fn on_ui_exit(&mut self, session_id: u64, now: Duration) -> Vec<SupervisorEffect> {
        if !self.is_live(session_id) {
            return Vec::new();
        }
        let exited_before_visible = self.visible_at.is_none();
        self.live_session = 0;
        self.visible_at = None;
        if self.open.is_empty() && !self.main_open {
            self.respawn_at = None;
            return Vec::new();
        }
        if exited_before_visible {
            self.crash_streak = self.crash_streak.saturating_add(1);
        } else {
            self.crash_streak = 0;
        }
        let mut effects = Vec::new();
        if self.crash_streak <= 1 {
            self.spawn_and_sync(now, &mut effects);
        } else {
            let idx = (self.crash_streak - 2).min((RESPAWN_BACKOFF.len() - 1) as u32) as usize;
            self.respawn_at = Some(now.saturating_add(RESPAWN_BACKOFF[idx]));
        }
        effects
    }

    /// Opens the main window (`mainDoesNotApprove`).
    pub fn open_main(&mut self, now: Duration) -> Vec<SupervisorEffect> {
        self.main_open = true;
        let mut effects = Vec::new();
        if self.live_session == 0 {
            self.spawn_and_sync(now, &mut effects);
        } else {
            effects.push(SupervisorEffect::Send(ToUi::ShowMain {
                session_id: self.live_session,
                page: self.main_page,
            }));
        }
        effects
    }

    /// Closes the main window (`mainDoesNotApprove`), quitting the UI if no requests are open (`exitWhenIdle`).
    pub fn close_main(&mut self, _now: Duration) -> Vec<SupervisorEffect> {
        self.main_open = false;
        let mut effects = Vec::new();
        if self.live_session == 0 {
            if self.open.is_empty() {
                self.respawn_at = None;
            }
            return effects;
        }
        if self.open.is_empty() {
            self.quit_live(&mut effects);
        } else {
            effects.push(SupervisorEffect::Send(ToUi::HideMain { session_id: self.live_session }));
        }
        effects
    }
}
