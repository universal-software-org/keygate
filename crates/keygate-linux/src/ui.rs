//! Linux `Desktop` implementation: enforces the 500 ms waiting guard, sends best-effort
//! desktop notifications (`notify-send`), and accepts approval decisions via an explicit controller.

use std::collections::BTreeMap;
use std::process::{Command, Stdio};
use std::sync::mpsc::Sender;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use keygate_core::machine::{RequestId, VaultTime, WindowTime};
use keygate_host::broker::{
    Choice, Desktop, Job, KeysView, LogEntry, Msg, News, Notice, PairView, RowView, ScanView, Server, VaultView, WindowRow,
};

use crate::lock::SessionLock;

/// Minimum time a row must be visible before an approval counts (matches Windows `waiting.rs`).
pub const GUARD_MS: u64 = 500;

struct ShownRow {
    number: usize,
    view: RowView,
    shown_at: Instant,
}

#[derive(Default)]
struct State {
    next_number: usize,
    next_ticket: u64,
    by_id: BTreeMap<RequestId, ShownRow>,
    by_number: BTreeMap<usize, RequestId>,
    approving: Vec<RequestId>,
}

/// Handle for submitting approval decisions from a TTY prompt, external UI, or E2E test harness.
#[derive(Clone)]
pub struct Controller {
    broker: Sender<Msg>,
    state: Arc<Mutex<State>>,
}

impl Controller {
    /// Submits a decision for display row `number`. Approvals (`Once` / `Window`) arriving before
    /// `GUARD_MS` has elapsed since the row was shown are ignored; `Deny` is always accepted immediately.
    pub fn decide(&self, number: usize, choice: Choice) -> bool {
        let id = {
            let state = self.state.lock().unwrap_or_else(|e| e.into_inner());
            let Some(&id) = state.by_number.get(&number) else { return false };
            let Some(shown) = state.by_id.get(&id) else { return false };
            if choice != Choice::Deny && shown.shown_at.elapsed() < Duration::from_millis(GUARD_MS) {
                return false;
            }
            id
        };
        self.broker.send(Msg::Click { rows: vec![id], choice }).is_ok()
    }

    pub fn pending(&self) -> Vec<(usize, RowView)> {
        let state = self.state.lock().unwrap_or_else(|e| e.into_inner());
        state.by_id.values().map(|r| (r.number, r.view.clone())).collect()
    }

    pub fn unlock(&self, time: VaultTime) -> bool {
        let ticket = {
            let mut state = self.state.lock().unwrap_or_else(|e| e.into_inner());
            state.next_ticket += 1;
            state.next_ticket
        };
        self.broker.send(Msg::Manage { ticket, job: Job::Unlock { time } }).is_ok()
    }

    pub fn lock_vault(&self) -> bool {
        self.broker.send(Msg::LockVault).is_ok()
    }
}

pub type EventHook = Arc<dyn Fn(&str) + Send + Sync>;

pub struct LinuxDesktop {
    lock: Arc<dyn SessionLock>,
    state: Arc<Mutex<State>>,
    notify_desktop: bool,
    hook: Option<EventHook>,
    ui_runner: Option<keygate_unix::ui::UiRunnerHandle>,
}

impl LinuxDesktop {
    pub fn new(
        broker: Sender<Msg>,
        lock: Arc<dyn SessionLock>,
        notify_desktop: bool,
        hook: Option<EventHook>,
    ) -> (Self, Controller) {
        let state = Arc::new(Mutex::new(State::default()));
        let controller = Controller { broker, state: state.clone() };
        (Self { lock, state, notify_desktop, hook, ui_runner: None }, controller)
    }

    /// Attaches an on-demand `keygate-ui` child process runner.
    pub fn with_ui_runner(mut self, runner: keygate_unix::ui::UiRunnerHandle) -> Self {
        self.ui_runner = Some(runner);
        self
    }

    fn emit(&self, line: &str) {
        if let Some(hook) = &self.hook {
            hook(line);
        }
    }

    fn notify_os(&self, title: &str, body: &str) {
        if !self.notify_desktop {
            return;
        }
        let _ = Command::new("notify-send")
            .args(["-a", "Keygate", title, body])
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn();
    }
}

fn server_text(server: &Server) -> String {
    match server {
        Server::Pinned(s) => format!("{s} (pinned)"),
        Server::NotPinned(s) => format!("{s} (not pinned)"),
        Server::Unknown => "unknown server".into(),
    }
}

impl Desktop for LinuxDesktop {
    fn locked(&self) -> bool {
        self.lock.is_locked()
    }

    fn show_row(&self, view: RowView) {
        let number = {
            let mut state = self.state.lock().unwrap_or_else(|e| e.into_inner());
            state.next_number += 1;
            let n = state.next_number;
            state.by_number.insert(n, view.id);
            state.by_id.insert(view.id, ShownRow { number: n, view: view.clone(), shown_at: Instant::now() });
            n
        };
        if let Some(runner) = &self.ui_runner {
            runner.show_row(view.clone());
        }
        self.emit(&format!("show {number} {} {}", view.key, server_text(&view.server)));
        self.notify_os("SSH approval needed", &format!("#{number}: {} -> {}", view.key, server_text(&view.server)));
    }

    fn close_row(&self, id: RequestId) {
        let number = {
            let mut state = self.state.lock().unwrap_or_else(|e| e.into_inner());
            state.by_id.remove(&id).map(|shown| {
                state.by_number.remove(&shown.number);
                shown.number
            })
        };
        if let Some(runner) = &self.ui_runner {
            runner.close_row(id);
        }
        if let Some(n) = number {
            self.emit(&format!("close {n}"));
        }
    }

    fn approving(&self, rows: Vec<RequestId>) {
        let mut state = self.state.lock().unwrap_or_else(|e| e.into_inner());
        state.approving = rows;
    }

    fn windows(&self, _rows: Vec<WindowRow>) {}

    fn window_opened(&self, row: WindowRow) {
        self.emit(&format!("window {} {}", row.key, row.server));
    }

    fn log(&self, entry: LogEntry) {
        self.emit(&format!("log {} {} {}", entry.key, entry.server, entry.result));
    }

    fn keys(&self, _view: KeysView) {}

    fn managed(&self, _ticket: u64, news: News) {
        match news {
            News::Failed(msg) => self.emit(&format!("failed {msg}")),
            News::Warning(msg) => self.emit(&format!("warning {msg}")),
            _ => {}
        }
    }

    fn vault(&self, view: VaultView) {
        if let Some(runner) = &self.ui_runner {
            runner.set_locked(view.unlocked_until.is_none());
        }
        self.emit(if view.unlocked_until.is_some() { "vault unlocked" } else { "vault locked" });
    }

    fn scan(&self, view: Option<ScanView>) {
        if let Some(qr) = view.and_then(|v| v.qr) {
            self.emit(&format!("scan {qr}"));
        }
    }

    fn pairing(&self, view: Option<PairView>) {
        if let Some(v) = view {
            self.emit(&format!("pairing {}", v.name));
        }
    }

    fn notify(&self, notice: Notice) {
        self.emit(&format!("notice {:?}", notice));
    }
}

/// Removes `--cli` from CLI arguments before passing them to `keygate_host::cli::parse`.
pub fn strip_cli_flag(args: impl IntoIterator<Item = String>) -> (Vec<String>, bool) {
    let mut cli_only = false;
    let filtered = args
        .into_iter()
        .filter(|a| {
            if a == "--cli" {
                cli_only = true;
                false
            } else {
                true
            }
        })
        .collect();
    (filtered, cli_only)
}

/// Attaches the on-demand `keygate-ui` desktop runner when a display and binary are available.
pub fn attach_ui_runner(
    desktop: LinuxDesktop,
    tx: Sender<Msg>,
    cli_only: bool,
    clock: Arc<dyn Fn() -> Duration + Send + Sync>,
    label: &str,
) -> LinuxDesktop {
    if cfg!(feature = "fake-hello") || cli_only || !keygate_unix::ui::has_display() {
        return desktop;
    }
    match keygate_unix::ui::UiBinary::beside_this_program() {
        Ok(bin) => desktop.with_ui_runner(keygate_unix::ui::start_ui_runner(Box::new(bin), tx, clock)),
        Err(e) => {
            eprintln!("{label}: keygate-ui not found, using CLI UI: {e}");
            desktop
        }
    }
}

/// Parses a single decision line: `once <n>`, `window <n> <15m|1h|4h|8h|20h>`, or `deny <n>`.
pub fn parse_decision(line: &str) -> Option<(usize, Choice)> {
    let words: Vec<&str> = line.split_whitespace().collect();
    match words.as_slice() {
        ["once", id] => Some((id.parse().ok()?, Choice::Once)),
        ["deny", id] => Some((id.parse().ok()?, Choice::Deny)),
        ["window", id, time] => {
            let wt = match *time {
                "15m" => WindowTime::Minutes15,
                "1h" => WindowTime::Hour,
                "4h" => WindowTime::Hours4,
                "8h" => WindowTime::Hours8,
                "20h" => WindowTime::Hours20,
                _ => return None,
            };
            Some((id.parse().ok()?, Choice::Window(wt)))
        }
        _ => None,
    }
}
