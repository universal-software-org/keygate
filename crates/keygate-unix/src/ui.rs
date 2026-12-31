//! On-demand `keygate-ui` child process runner driving [`UiSupervisor`] over inherited stdin/stdout pipes.

use std::collections::BTreeMap;
use std::io::{self, Read, Write};
use std::path::PathBuf;
use std::process::Stdio;
use std::sync::mpsc::{self, RecvTimeoutError, Sender};
use std::sync::Arc;
use std::thread;
use std::time::Duration;

use keygate_core::machine::{RequestId, VaultTime, WindowTime};
use keygate_host::broker::{Choice, Job, Msg, RowView, Server};
use keygate_host::ui_supervisor::{SupervisorEffect, UiRequest, UiSupervisor};
use keygate_wire::ui::{ClickChoice, FromUi, MainUiEvent, ToUi, read_from_ui, write_to_ui};

const TICK_INTERVAL: Duration = Duration::from_millis(200);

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

/// Spawns the `keygate-ui` binary located beside the current executable.
pub struct UiBinary(pub PathBuf);

impl UiBinary {
    pub fn beside_this_program() -> io::Result<UiBinary> {
        let path = std::env::current_exe()?.with_file_name("keygate-ui");
        if path.is_file() {
            Ok(UiBinary(path))
        } else {
            Err(io::Error::new(io::ErrorKind::NotFound, format!("keygate-ui not found at {}", path.display())))
        }
    }
}

impl UiSpawn for UiBinary {
    fn spawn(&mut self) -> io::Result<UiChild> {
        let (input, output, mut child) = crate::child::spawn_piped_child(&self.0, Stdio::inherit())?;
        let reap = Box::new(move |grace: Duration| {
            let deadline = std::time::Instant::now() + grace;
            loop {
                match child.try_wait() {
                    Ok(Some(_)) => return,
                    Ok(None) if std::time::Instant::now() < deadline => {
                        thread::sleep(Duration::from_millis(25));
                    }
                    _ => {
                        let _ = child.kill();
                        let _ = child.wait();
                        return;
                    }
                }
            }
        });
        Ok(UiChild { input: Box::new(input), output: Box::new(output), reap })
    }
}

/// Returns true when a graphical desktop display is likely available.
pub fn has_display() -> bool {
    if cfg!(target_os = "macos") {
        return true;
    }
    std::env::var_os("WAYLAND_DISPLAY").is_some_and(|v| !v.is_empty())
        || std::env::var_os("DISPLAY").is_some_and(|v| !v.is_empty())
}

/// Converts a wire `window_secs` value into a valid [`WindowTime`].
pub fn window_from_secs(secs: u32) -> Option<WindowTime> {
    WindowTime::ALL.into_iter().find(|w| w.duration().as_secs() == u64::from(secs))
}

enum UiCmd {
    ShowRow(RowView),
    CloseRow(RequestId),
    SetLocked(bool),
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

    pub fn set_locked(&self, locked: bool) {
        let _ = self.tx.send(UiCmd::SetLocked(locked));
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

const QUIT_REAP_GRACE: Duration = Duration::from_secs(2);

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
    live: Option<LiveChild>,
    next_wire_id: u64,
    to_wire: BTreeMap<RequestId, u64>,
    from_wire: BTreeMap<u64, RequestId>,
    next_ticket: u64,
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
        } else if is_quit
            && let Some(child) = self.live.take()
        {
            child.reap_gracefully();
        }
    }

    fn forward_accept(&self, request_id: u64, choice: ClickChoice) {
        let msg = match choice {
            ClickChoice::Once => self.from_wire.get(&request_id).copied().map(|id| Msg::Click { rows: vec![id], choice: Choice::Once }),
            ClickChoice::Window(secs) => match (self.from_wire.get(&request_id).copied(), window_from_secs(secs)) {
                (Some(id), Some(wt)) => Some(Msg::Click { rows: vec![id], choice: Choice::Window(wt) }),
                _ => None,
            },
            ClickChoice::Deny => self.from_wire.get(&request_id).copied().map(|id| Msg::Click { rows: vec![id], choice: Choice::Deny }),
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
                self.next_ticket += 1;
                let _ = self.broker.send(Msg::Manage { ticket: self.next_ticket, job: Job::Unlock { time: VaultTime::Hours4 } });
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
                    self.supervisor.close_external(wire_id, now)
                }
                None => Vec::new(),
            },
            UiCmd::SetLocked(locked) => self.supervisor.set_locked(locked, now),
            UiCmd::OpenMain => self.supervisor.open_main(now),
            UiCmd::CloseMain => self.supervisor.close_main(now),
            UiCmd::FromChild { session_id, msg } => {
                if session_id != self.supervisor.live_session() {
                    Vec::new()
                } else {
                    self.supervisor.on_from_ui(msg, now)
                }
            }
            UiCmd::ChildExited { session_id } => self.supervisor.on_ui_exit(session_id, now),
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
    let (tx, rx) = mpsc::channel::<UiCmd>();
    let self_tx = tx.clone();
    thread::spawn(move || {
        let mut runner = Runner {
            supervisor: UiSupervisor::new(),
            spawn,
            broker,
            self_tx,
            clock,
            live: None,
            next_wire_id: 1,
            to_wire: BTreeMap::new(),
            from_wire: BTreeMap::new(),
            next_ticket: 0,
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
    use std::sync::Mutex;
    use keygate_core::agent::{Connection, Incoming};
    use keygate_core::machine::{Machine, ROW_TIMEOUT};
    use keygate_wire::ui::{read_to_ui, write_from_ui};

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

    #[test]
    fn window_from_secs_matches_known_values() {
        assert_eq!(window_from_secs(900), Some(WindowTime::Minutes15));
        assert_eq!(window_from_secs(3600), Some(WindowTime::Hour));
        assert_eq!(window_from_secs(14_400), Some(WindowTime::Hours4));
        assert_eq!(window_from_secs(28_800), Some(WindowTime::Hours8));
        assert_eq!(window_from_secs(72_000), Some(WindowTime::Hours20));
        assert_eq!(window_from_secs(123), None);
    }

    #[test]
    fn runner_spawns_sends_sync_forwards_click_and_quits_on_close() {
        let (broker_tx, broker_rx) = mpsc::channel();
        let (ev_tx, ev_rx) = mpsc::channel();
        let now_ms = Arc::new(std::sync::atomic::AtomicU64::new(10_000));
        let clock_ms = Arc::clone(&now_ms);
        let clock = Arc::new(move || Duration::from_millis(clock_ms.load(std::sync::atomic::Ordering::SeqCst)));
        let handle = start_ui_runner(Box::new(MockSpawn { events: ev_tx, now_ms }), broker_tx, clock);

        let id = make_request_id();
        handle.show_row(RowView {
            id,
            key: "id_ed25519".into(),
            server: Server::Pinned("prod-01".into()),
            session: Some("deploy".into()),
            command: "uptime".into(),
            window: Some(WindowTime::Hour),
            shared: false,
            until: Duration::from_secs(10) + ROW_TIMEOUT,
        });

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
}
