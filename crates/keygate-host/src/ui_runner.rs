//! Platform-agnostic on-demand `keygate-ui` child process runner driving [`UiSupervisor`] over inherited pipes.

use std::collections::BTreeMap;
use std::io::{self, Read, Write};
use std::sync::Arc;
use std::sync::mpsc::{self, RecvTimeoutError, Sender};
use std::thread;
use std::time::Duration;

use keygate_core::machine::{RequestId, VaultTime, WindowTime};
use keygate_wire::ui::{ClickChoice, FromUi, MainUiEvent, ToUi, read_from_ui, write_to_ui};

use crate::broker::{Choice, Job, Msg, RowView, Server};
use crate::ui_supervisor::{SupervisorEffect, UiRequest, UiSupervisor};

const TICK_INTERVAL: Duration = Duration::from_millis(200);
const QUIT_REAP_GRACE: Duration = Duration::from_secs(2);
const MAX_UNSEEN_FAILURES: u32 = 3;

/// Inherited-pipe child process running `keygate-ui`.
pub struct UiChild {
    pub input: Box<dyn Write + Send>,
    pub output: Box<dyn Read + Send>,
    /// Reaps the child, waiting up to the given grace duration before killing and waiting.
    pub reap: Box<dyn FnOnce(Duration) + Send>,
}

/// Spawns a fresh `keygate-ui` process (or a test mock).
pub trait UiSpawn: Send {
    fn spawn(&mut self) -> io::Result<UiChild>;
}

/// Converts a wire `window_secs` value into a valid [`WindowTime`].
pub fn window_from_secs(secs: u32) -> Option<WindowTime> {
    WindowTime::ALL.into_iter().find(|w| w.duration().as_secs() == u64::from(secs))
}

enum UiCmd {
    ShowRow(RowView),
    CloseRow(RequestId),
    SetApproving(Vec<RequestId>),
    SetLocked(bool),
    SetVaultTime(VaultTime),
    OpenMain,
    CloseMain,
    FromChild { session_id: u64, msg: FromUi },
    ChildExited { session_id: u64 },
    Shutdown,
}

/// Thread-safe handle to send broker events into the [`UiSupervisor`] child runner.
#[derive(Clone)]
pub struct UiRunnerHandle {
    tx: Sender<UiCmd>,
}

impl UiRunnerHandle {
    pub fn show_row(&self, view: RowView) {
        let _ = self.tx.send(UiCmd::ShowRow(view));
    }

    pub fn close_row(&self, id: RequestId) {
        let _ = self.tx.send(UiCmd::CloseRow(id));
    }

    pub fn set_approving(&self, rows: Vec<RequestId>) {
        let _ = self.tx.send(UiCmd::SetApproving(rows));
    }

    pub fn set_locked(&self, locked: bool) {
        let _ = self.tx.send(UiCmd::SetLocked(locked));
    }

    pub fn set_vault_time(&self, time: VaultTime) {
        let _ = self.tx.send(UiCmd::SetVaultTime(time));
    }

    pub fn open_main(&self) {
        let _ = self.tx.send(UiCmd::OpenMain);
    }

    pub fn close_main(&self) {
        let _ = self.tx.send(UiCmd::CloseMain);
    }

    pub fn shutdown(&self) {
        let _ = self.tx.send(UiCmd::Shutdown);
    }
}

struct LiveChild {
    session_id: u64,
    input: Box<dyn Write + Send>,
    reap: Option<Box<dyn FnOnce(Duration) + Send>>,
}

impl LiveChild {
    fn terminate(mut self) {
        drop(self.input);
        if let Some(reap) = self.reap.take() {
            reap(Duration::ZERO);
        }
    }

    fn reap_gracefully(mut self) {
        drop(self.input);
        if let Some(reap) = self.reap.take() {
            thread::spawn(move || reap(QUIT_REAP_GRACE));
        }
    }
}

struct Runner {
    supervisor: UiSupervisor,
    spawn: Box<dyn UiSpawn>,
    broker: Sender<Msg>,
    self_tx: Sender<UiCmd>,
    clock: Arc<dyn Fn() -> Duration + Send + Sync>,
    on_fallback: Option<Box<dyn FnOnce() + Send>>,
    live: Option<LiveChild>,
    next_wire_id: u64,
    to_wire: BTreeMap<RequestId, u64>,
    from_wire: BTreeMap<u64, RequestId>,
    hidden_for_approving: Vec<u64>,
    vault_time: VaultTime,
    saw_visible_session: u64,
    consecutive_unseen_failures: u32,
}

impl Runner {
    fn wire_id(&mut self, id: RequestId) -> u64 {
        if let Some(&w) = self.to_wire.get(&id) {
            return w;
        }
        let w = self.next_wire_id;
        self.next_wire_id += 1;
        self.to_wire.insert(id, w);
        self.from_wire.insert(w, id);
        w
    }

    fn build_ui_request(&mut self, view: RowView) -> UiRequest {
        let request_id = self.wire_id(view.id);
        let (server, known_server) = match view.server {
            Server::Pinned(s) => (s, true),
            Server::NotPinned(s) => (s, false),
            Server::Unknown => ("unknown server".into(), false),
        };
        let window_secs = view.window.map_or(0, |w| w.duration().as_secs().min(u32::MAX as u64) as u32);
        UiRequest {
            request_id,
            until: view.until,
            session: view.session.unwrap_or_default(),
            server,
            key: view.key,
            command: view.command,
            window_secs,
            shared: view.shared,
            known_server,
        }
    }

    fn run_effects(&mut self, effects: Vec<SupervisorEffect>) {
        for effect in effects {
            match effect {
                SupervisorEffect::SpawnUi { session_id } => self.spawn_child(session_id),
                SupervisorEffect::Send(msg) => self.send_to_child(msg),
                SupervisorEffect::Accept { request_id, choice } => self.forward_accept(request_id, choice),
                SupervisorEffect::MainAction(event) => self.forward_main_action(event),
            }
        }
    }

    fn spawn_child(&mut self, session_id: u64) {
        if let Some(old) = self.live.take() {
            old.terminate();
        }
        match self.spawn.spawn() {
            Ok(child) => {
                let mut output = child.output;
                let tx = self.self_tx.clone();
                thread::spawn(move || {
                    while let Ok(Some(msg)) = read_from_ui(&mut output) {
                        if tx.send(UiCmd::FromChild { session_id, msg }).is_err() {
                            return;
                        }
                    }
                    let _ = tx.send(UiCmd::ChildExited { session_id });
                });
                self.live = Some(LiveChild { session_id, input: child.input, reap: Some(child.reap) });
            }
            Err(err) => {
                eprintln!("keygate: failed to spawn keygate-ui: {err}");
                let _ = self.self_tx.send(UiCmd::ChildExited { session_id });
            }
        }
    }

    fn send_to_child(&mut self, msg: ToUi) {
        let is_quit = matches!(msg, ToUi::Quit { .. });
        let Some(child) = self.live.as_mut() else { return };
        let session_id = child.session_id;
        let ok = write_to_ui(&mut child.input, &msg).is_ok() && child.input.flush().is_ok();
        if !ok {
            if let Some(dead) = self.live.take() {
                dead.terminate();
            }
            let _ = self.self_tx.send(UiCmd::ChildExited { session_id });
        } else if is_quit && let Some(child) = self.live.take() {
            child.reap_gracefully();
        }
    }

    fn forward_accept(&self, request_id: u64, choice: ClickChoice) {
        let msg = match choice {
            ClickChoice::Once => {
                self.from_wire.get(&request_id).copied().map(|id| Msg::Click { rows: vec![id], choice: Choice::Once })
            }
            ClickChoice::Window(secs) => match (self.from_wire.get(&request_id).copied(), window_from_secs(secs)) {
                (Some(id), Some(wt)) => Some(Msg::Click { rows: vec![id], choice: Choice::Window(wt) }),
                _ => None,
            },
            ClickChoice::Deny => {
                self.from_wire.get(&request_id).copied().map(|id| Msg::Click { rows: vec![id], choice: Choice::Deny })
            }
            ClickChoice::DenyAll => {
                let rows: Vec<RequestId> = self.from_wire.values().copied().collect();
                (!rows.is_empty()).then_some(Msg::Click { rows, choice: Choice::Deny })
            }
            ClickChoice::ApproveTicked(ids) => {
                let rows: Vec<RequestId> = ids.iter().filter_map(|id| self.from_wire.get(id).copied()).collect();
                (!rows.is_empty()).then_some(Msg::Click { rows, choice: Choice::Once })
            }
        };
        if let Some(m) = msg {
            let _ = self.broker.send(m);
        }
    }

    fn forward_main_action(&mut self, event: MainUiEvent) {
        match event {
            MainUiEvent::Unlock => {
                // Ticket 0 matches keygate-win's "vault unlock with no form" convention; Unix ignores ticket.
                let _ = self.broker.send(Msg::Manage { ticket: 0, job: Job::Unlock { time: self.vault_time } });
            }
            MainUiEvent::LockNow => {
                let _ = self.broker.send(Msg::LockVault);
            }
            MainUiEvent::Closed | MainUiEvent::SelectPage(_) => {}
        }
    }

    fn handle(&mut self, cmd: UiCmd) -> bool {
        let now = (self.clock)();
        let effects = match cmd {
            UiCmd::ShowRow(view) => {
                let req = self.build_ui_request(view);
                self.supervisor.arrive(req, now)
            }
            UiCmd::CloseRow(id) => match self.to_wire.remove(&id) {
                Some(wire_id) => {
                    self.from_wire.remove(&wire_id);
                    self.hidden_for_approving.retain(|&w| w != wire_id);
                    self.supervisor.close_external(wire_id, now)
                }
                None => Vec::new(),
            },
            UiCmd::SetApproving(rows) => {
                let target: Vec<u64> = rows.iter().filter_map(|id| self.to_wire.get(id).copied()).collect();
                let mut effects = Vec::new();
                for &wire_id in &target {
                    if !self.hidden_for_approving.contains(&wire_id) {
                        self.hidden_for_approving.push(wire_id);
                        effects.extend(self.supervisor.hide_row(wire_id, now));
                    }
                }
                let to_reshow: Vec<u64> = self.hidden_for_approving.iter().copied().filter(|w| !target.contains(w)).collect();
                self.hidden_for_approving.retain(|w| target.contains(w));
                for wire_id in to_reshow {
                    effects.extend(self.supervisor.reshow_row(wire_id, now));
                }
                effects
            }
            UiCmd::SetLocked(locked) => self.supervisor.set_locked(locked, now),
            UiCmd::SetVaultTime(time) => {
                self.vault_time = time;
                Vec::new()
            }
            UiCmd::OpenMain => self.supervisor.open_main(now),
            UiCmd::CloseMain => self.supervisor.close_main(now),
            UiCmd::FromChild { session_id, msg } => {
                if session_id != self.supervisor.live_session() {
                    Vec::new()
                } else {
                    if matches!(msg, FromUi::Visible { .. }) {
                        self.saw_visible_session = session_id;
                        self.consecutive_unseen_failures = 0;
                    }
                    self.supervisor.on_from_ui(msg, now)
                }
            }
            UiCmd::ChildExited { session_id } => {
                if session_id != 0 && self.saw_visible_session != session_id {
                    self.consecutive_unseen_failures = self.consecutive_unseen_failures.saturating_add(1);
                    if self.consecutive_unseen_failures >= MAX_UNSEEN_FAILURES
                        && let Some(cb) = self.on_fallback.take()
                    {
                        if let Some(old) = self.live.take() {
                            old.terminate();
                        }
                        cb();
                        return false;
                    }
                }
                self.supervisor.on_ui_exit(session_id, now)
            }
            UiCmd::Shutdown => {
                if let Some(old) = self.live.take() {
                    old.terminate();
                }
                return false;
            }
        };
        self.run_effects(effects);
        true
    }
}

/// Starts the background [`UiSupervisor`] child runner thread and returns its handle.
pub fn start_ui_runner(
    spawn: Box<dyn UiSpawn>,
    broker: Sender<Msg>,
    clock: Arc<dyn Fn() -> Duration + Send + Sync>,
) -> UiRunnerHandle {
    start_ui_runner_with_fallback(spawn, broker, clock, None)
}

/// Like [`start_ui_runner`], but invokes `on_fallback` and stops respawning if `keygate-ui` fails to start or exits
/// before reporting `Visible` three consecutive times.
pub fn start_ui_runner_with_fallback(
    spawn: Box<dyn UiSpawn>,
    broker: Sender<Msg>,
    clock: Arc<dyn Fn() -> Duration + Send + Sync>,
    on_fallback: Option<Box<dyn FnOnce() + Send>>,
) -> UiRunnerHandle {
    let (tx, rx) = mpsc::channel::<UiCmd>();
    let self_tx = tx.clone();
    thread::spawn(move || {
        let mut runner = Runner {
            supervisor: UiSupervisor::new(),
            spawn,
            broker,
            self_tx,
            clock,
            on_fallback,
            live: None,
            next_wire_id: 1,
            to_wire: BTreeMap::new(),
            from_wire: BTreeMap::new(),
            hidden_for_approving: Vec::new(),
            vault_time: VaultTime::Hours4,
            saw_visible_session: 0,
            consecutive_unseen_failures: 0,
        };
        loop {
            match rx.recv_timeout(TICK_INTERVAL) {
                Ok(cmd) => {
                    if !runner.handle(cmd) {
                        break;
                    }
                }
                Err(RecvTimeoutError::Timeout) => {
                    let now = (runner.clock)();
                    let effects = runner.supervisor.tick(now);
                    runner.run_effects(effects);
                }
                Err(RecvTimeoutError::Disconnected) => {
                    if let Some(old) = runner.live.take() {
                        old.terminate();
                    }
                    break;
                }
            }
        }
    });
    UiRunnerHandle { tx }
}

#[cfg(test)]
mod tests {
    use super::*;
    use keygate_core::agent::{Connection, Incoming};
    use keygate_core::machine::{Machine, ROW_TIMEOUT};
    use keygate_wire::ui::{read_to_ui, write_from_ui};
    use std::sync::Mutex;

    struct Pipe {
        buf: Arc<Mutex<std::collections::VecDeque<u8>>>,
        cv: Arc<std::sync::Condvar>,
        closed: Arc<std::sync::atomic::AtomicBool>,
    }

    impl Pipe {
        fn pair() -> (PipeWriter, PipeReader) {
            let pipe = Arc::new(Pipe {
                buf: Arc::new(Mutex::new(std::collections::VecDeque::new())),
                cv: Arc::new(std::sync::Condvar::new()),
                closed: Arc::new(std::sync::atomic::AtomicBool::new(false)),
            });
            (PipeWriter(Arc::clone(&pipe)), PipeReader(pipe))
        }
    }

    struct PipeWriter(Arc<Pipe>);
    impl Write for PipeWriter {
        fn write(&mut self, data: &[u8]) -> io::Result<usize> {
            let mut g = self.0.buf.lock().unwrap();
            g.extend(data);
            self.0.cv.notify_all();
            Ok(data.len())
        }
        fn flush(&mut self) -> io::Result<()> {
            Ok(())
        }
    }
    impl Drop for PipeWriter {
        fn drop(&mut self) {
            self.0.closed.store(true, std::sync::atomic::Ordering::SeqCst);
            self.0.cv.notify_all();
        }
    }

    struct PipeReader(Arc<Pipe>);
    impl Read for PipeReader {
        fn read(&mut self, out: &mut [u8]) -> io::Result<usize> {
            let mut g = self.0.buf.lock().unwrap();
            loop {
                if !g.is_empty() {
                    let n = out.len().min(g.len());
                    for slot in &mut out[..n] {
                        *slot = g.pop_front().unwrap();
                    }
                    return Ok(n);
                }
                if self.0.closed.load(std::sync::atomic::Ordering::SeqCst) {
                    return Ok(0);
                }
                g = self.0.cv.wait(g).unwrap();
            }
        }
    }

    struct MockSpawn {
        events: Sender<String>,
        now_ms: Arc<std::sync::atomic::AtomicU64>,
    }

    impl UiSpawn for MockSpawn {
        fn spawn(&mut self) -> io::Result<UiChild> {
            let (host_in, mut child_in) = Pipe::pair();
            let (mut child_out, host_out) = Pipe::pair();
            let events = self.events.clone();
            let now_ms = Arc::clone(&self.now_ms);
            thread::spawn(move || {
                while let Ok(Some(msg)) = read_to_ui(&mut child_in) {
                    match msg {
                        ToUi::SyncPrompt { session_id, layout_gen, deaf_ms, rows, .. } => {
                            let _ = events.send(format!("sync:{session_id}:{layout_gen}:{}", rows.len()));
                            if let Some(first) = rows.first() {
                                let _ = write_from_ui(&mut child_out, &FromUi::Visible { session_id, layout_gen });
                                let _ = events.send(format!("vis:{session_id}:{layout_gen}:{}", first.request_id));
                                // Give the runner a moment to process `Visible`, then advance past `deaf_ms`.
                                thread::sleep(Duration::from_millis(50));
                                now_ms.fetch_add(u64::from(deaf_ms) + 100, std::sync::atomic::Ordering::SeqCst);
                                let _ = write_from_ui(
                                    &mut child_out,
                                    &FromUi::Click {
                                        session_id,
                                        request_id: first.request_id,
                                        layout_gen,
                                        choice: ClickChoice::Once,
                                    },
                                );
                            }
                        }
                        ToUi::Quit { session_id } => {
                            let _ = events.send(format!("quit:{session_id}"));
                            break;
                        }
                        _ => {}
                    }
                }
            });
            let reap_events = self.events.clone();
            Ok(UiChild {
                input: Box::new(host_in),
                output: Box::new(host_out),
                reap: Box::new(move |grace| {
                    let _ = reap_events.send(format!("reap:{}", grace.as_millis()));
                }),
            })
        }
    }

    fn make_request_id() -> RequestId {
        fn put(out: &mut Vec<u8>, s: &[u8]) {
            out.extend((s.len() as u32).to_be_bytes());
            out.extend_from_slice(s);
        }
        let key_blob = {
            let mut b = Vec::new();
            put(&mut b, b"ssh-ed25519");
            put(&mut b, &[1u8; 32]);
            b
        };
        let mut msg = vec![13u8]; // SSH_AGENTC_SIGN_REQUEST
        put(&mut msg, &key_blob);
        put(&mut msg, b"data");
        msg.extend(0u32.to_be_bytes());
        let mut conn = Connection::new();
        let req = match conn.handle(&msg) {
            Incoming::Sign(req) => req,
            other => panic!("expected Sign, got {other:?}"),
        };
        let mut m = Machine::new(BTreeMap::new(), Duration::from_secs(10), false);
        let (id, _) = m.arrive(Duration::from_secs(10), 100, req, None, [0u8; 32]);
        id
    }

    fn sample_row(id: RequestId) -> RowView {
        RowView {
            id,
            key: "id_ed25519".into(),
            server: Server::Pinned("prod-01".into()),
            session: Some("deploy".into()),
            command: "uptime".into(),
            window: Some(WindowTime::Hour),
            shared: false,
            until: Duration::from_secs(10) + ROW_TIMEOUT,
        }
    }

    #[test]
    fn window_from_secs_matches_known_values() {
        assert_eq!(window_from_secs(900), Some(WindowTime::Minutes15));
        assert_eq!(window_from_secs(3600), Some(WindowTime::Hour));
        assert_eq!(window_from_secs(14_400), Some(WindowTime::Hours4));
        assert_eq!(window_from_secs(28_800), Some(WindowTime::Hours8));
        assert_eq!(window_from_secs(72_000), Some(WindowTime::Hours20));
        assert_eq!(window_from_secs(123), None);
    }

    fn atomic_clock(initial_ms: u64) -> (Arc<std::sync::atomic::AtomicU64>, Arc<dyn Fn() -> Duration + Send + Sync>) {
        let now_ms = Arc::new(std::sync::atomic::AtomicU64::new(initial_ms));
        let clock_ms = Arc::clone(&now_ms);
        let clock = Arc::new(move || Duration::from_millis(clock_ms.load(std::sync::atomic::Ordering::SeqCst)));
        (now_ms, clock)
    }

    #[test]
    fn runner_spawns_sends_sync_forwards_click_and_quits_on_close() {
        let (broker_tx, broker_rx) = mpsc::channel();
        let (ev_tx, ev_rx) = mpsc::channel();
        let (now_ms, clock) = atomic_clock(10_000);
        let handle = start_ui_runner(Box::new(MockSpawn { events: ev_tx, now_ms }), broker_tx, clock);

        let id = make_request_id();
        handle.show_row(sample_row(id));

        let ev = ev_rx.recv_timeout(Duration::from_secs(2)).expect("expected sync event");
        assert!(ev.starts_with("sync:1:"), "got {ev}");

        match broker_rx.recv_timeout(Duration::from_secs(2)).expect("expected Msg::Click on broker_rx") {
            Msg::Click { rows, choice } => {
                assert_eq!(rows, vec![id]);
                assert!(matches!(choice, Choice::Once), "expected Choice::Once, got {choice:?}");
            }
            _ => panic!("expected Msg::Click on broker_rx"),
        }

        handle.close_row(id);
        let mut saw_quit = false;
        let mut saw_reap = false;
        while let Ok(e) = ev_rx.recv_timeout(Duration::from_millis(500)) {
            if e.starts_with("quit:") {
                saw_quit = true;
            }
            if e == "reap:2000" {
                saw_reap = true;
            }
            if saw_quit && saw_reap {
                break;
            }
        }
        assert!(saw_quit, "expected UI to quit after closing last row");
        assert!(saw_reap, "expected UI child to be reaped gracefully after quit");
        handle.shutdown();
    }

    struct PassiveSpawn {
        events: Sender<String>,
    }

    impl UiSpawn for PassiveSpawn {
        fn spawn(&mut self) -> io::Result<UiChild> {
            let (host_in, mut child_in) = Pipe::pair();
            let (mut child_out, host_out) = Pipe::pair();
            let events = self.events.clone();
            thread::spawn(move || {
                while let Ok(Some(msg)) = read_to_ui(&mut child_in) {
                    match msg {
                        ToUi::SyncPrompt { session_id, layout_gen, rows, .. } => {
                            let _ = events.send(format!("sync:{session_id}:{layout_gen}:{}", rows.len()));
                            let _ = write_from_ui(&mut child_out, &FromUi::Visible { session_id, layout_gen });
                        }
                        ToUi::HidePrompt { session_id, layout_gen } => {
                            let _ = events.send(format!("hide:{session_id}:{layout_gen}"));
                        }
                        ToUi::Quit { session_id } => {
                            let _ = events.send(format!("quit:{session_id}"));
                            break;
                        }
                        _ => {}
                    }
                }
            });
            Ok(UiChild { input: Box::new(host_in), output: Box::new(host_out), reap: Box::new(|_| {}) })
        }
    }

    #[test]
    fn approving_hides_prompt_during_hello_and_reshows_after() {
        let (broker_tx, _broker_rx) = mpsc::channel();
        let (ev_tx, ev_rx) = mpsc::channel();
        let (_now_ms, clock) = atomic_clock(10_000);
        let handle = start_ui_runner(Box::new(PassiveSpawn { events: ev_tx }), broker_tx, clock);

        let id = make_request_id();
        handle.show_row(sample_row(id));
        assert!(ev_rx.recv_timeout(Duration::from_secs(2)).unwrap().starts_with("sync:1:"));

        handle.set_approving(vec![id]);
        assert!(ev_rx.recv_timeout(Duration::from_secs(2)).unwrap().starts_with("quit:1"));

        handle.set_approving(vec![]);
        assert!(ev_rx.recv_timeout(Duration::from_secs(2)).unwrap().starts_with("sync:2:"));
        handle.shutdown();
    }

    struct FailingSpawn {
        attempts: Arc<std::sync::atomic::AtomicU32>,
    }

    impl UiSpawn for FailingSpawn {
        fn spawn(&mut self) -> io::Result<UiChild> {
            self.attempts.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            Err(io::Error::other("simulated spawn failure"))
        }
    }

    #[test]
    fn repeated_failures_before_visible_trigger_fallback_and_stop_respawning() {
        let (broker_tx, _broker_rx) = mpsc::channel();
        let (fb_tx, fb_rx) = mpsc::channel();
        let attempts = Arc::new(std::sync::atomic::AtomicU32::new(0));
        let start = std::time::Instant::now();
        let clock = Arc::new(move || Duration::from_secs(10) + start.elapsed() * 10);
        let handle = start_ui_runner_with_fallback(
            Box::new(FailingSpawn { attempts: Arc::clone(&attempts) }),
            broker_tx,
            clock,
            Some(Box::new(move || {
                let _ = fb_tx.send(());
            })),
        );

        let id = make_request_id();
        handle.show_row(sample_row(id));

        fb_rx.recv_timeout(Duration::from_secs(3)).expect("expected fallback after 3 unseen failures");
        assert_eq!(attempts.load(std::sync::atomic::Ordering::SeqCst), MAX_UNSEEN_FAILURES);
        handle.shutdown();
    }
}
