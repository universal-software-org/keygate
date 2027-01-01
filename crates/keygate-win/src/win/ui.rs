//! The hidden window that owns the tray icon and hears about lock and sleep, the broker's way to the screen and the log,
//! and the message loop. What the user sees is in `prompt` and `window`.
//!
//! Everything here runs on the main thread. Win32 calls can call back into the window procedures before they return, so
//! the shared state is only borrowed between such calls, never across one.

use std::cell::RefCell;
use std::collections::VecDeque;
use std::path::PathBuf;
use std::process::Child;
use std::sync::mpsc::Sender;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use keygate_core::machine::RequestId;
use keygate_host::ui_runner::{UiRunnerHandle, start_ui_runner_with_fallback};
use keygate_win::broker::{
    Clock, Desktop, Job, KeysView, LogEntry, Msg, News, Notice, PairView, RowView, ScanView, VaultView, WindowRow,
};
use keygate_win::files::LogKeeper;
use keygate_win::forms::{Copied, Forms, Kind, Open};
use keygate_win::main_window::Page;
use keygate_win::text;
use keygate_win::update::{Manifest, UpdateDecision, UpdateState};
use keygate_win::version;
use keygate_win::waiting::Waiting;
use windows::Win32::Foundation::{HWND, LPARAM, LRESULT, POINT, WPARAM};
use windows::Win32::System::LibraryLoader::GetModuleHandleW;
use windows::Win32::System::Power::RegisterSuspendResumeNotification;
use windows::Win32::System::RemoteDesktop::{NOTIFY_FOR_THIS_SESSION, WTSRegisterSessionNotification};
use windows::Win32::UI::HiDpi::{DPI_AWARENESS_CONTEXT_PER_MONITOR_AWARE_V2, SetProcessDpiAwarenessContext};
use windows::Win32::UI::Shell::{
    NIF_ICON, NIF_INFO, NIF_MESSAGE, NIF_TIP, NIIF_INFO, NIM_ADD, NIM_DELETE, NIM_MODIFY, NOTIFYICONDATAW, Shell_NotifyIconW,
};
use windows::Win32::UI::WindowsAndMessaging::*;
use windows::core::{PCWSTR, w};

use super::form::{self, FormView};
use super::paint;
use super::prompt::{self, PromptView, Raise};
use super::sys::{self, SystemClock, wide};
use super::window::{self, Show, View};

const WM_COMMANDS: u32 = WM_APP;
const WM_TRAY: u32 = WM_APP + 1;
/// The icon's number in `keygate.rc`.
pub const ICON: PCWSTR = PCWSTR(std::ptr::without_provenance(1));

const ID_OPEN: usize = 200;
const ID_END_ALL: usize = 201;
const ID_QUIT: usize = 202;
const ID_TRAY_UNLOCK: usize = 203;
const ID_TRAY_LOCK: usize = 204;
const ID_TRAY_HARD_LOCK: usize = 208;
const ID_TRAY_PAIR: usize = 206;
const ID_TRAY_ABOUT: usize = 207;
/// The tray's message for a click on a notification.
const NIN_BALLOONUSERCLICK: u32 = WM_USER + 5;
/// How often it is checked whether the log is due for trimming.
const TRIM_CHECK: Duration = Duration::from_secs(3600);
/// Startup delay before the first automatic update check.
const UPDATE_START_DELAY_MS: u32 = 60_000;
const TIMER_TRIM: usize = 1;
const TIMER_UPDATE_START: usize = 2;
/// Window messages for the session and power notifications.
const WTS_CONSOLE_CONNECT: usize = 1;
const WTS_CONSOLE_DISCONNECT: usize = 2;
const WTS_REMOTE_CONNECT: usize = 3;
const WTS_REMOTE_DISCONNECT: usize = 4;
const WTS_SESSION_LOCK: usize = 7;
const WTS_SESSION_UNLOCK: usize = 8;
const PBT_SUSPEND: usize = 4;
const PBT_RESUME_SUSPEND: usize = 7;
const PBT_RESUME_AUTOMATIC: usize = 18;

/// What the broker thread asks of the windows.
enum UiCommand {
    ShowRow(RowView),
    CloseRow(RequestId),
    Approving(Vec<RequestId>),
    Rows(Vec<WindowRow>),
    Opened(WindowRow),
    Logged,
    Keys(KeysView),
    Managed(u64, News),
    Vault(VaultView),
    Pairing(Option<PairView>),
    Scan(Option<ScanView>),
    Notify(Notice),
    /// The file dialog number this ended.
    Picked(u64, Option<String>),
    UpdateChecked {
        manual: bool,
        result: Result<UpdateDecision, String>,
    },
    UpdateDownloaded {
        result: Result<(), String>,
    },
    /// Automatic fallback to Win32 `prompt` after repeated `keygate-ui.exe` failures before `Visible`.
    FallbackWin32,
    Finished,
}

#[derive(Clone, Debug)]
pub struct UpdateUi {
    pub prefs: UpdateState,
    pub checking: bool,
    pub downloading: bool,
    pub status: Option<String>,
    pub available: Option<Manifest>,
}

type Queue = Arc<Mutex<VecDeque<UiCommand>>>;
/// Shared by the thread that writes the log and the one that trims it on time.
type Log = Arc<Mutex<LogKeeper>>;

pub struct State {
    broker: Sender<Msg>,
    queue: Queue,
    log: Log,
    pub dir: PathBuf,
    /// The open windows.
    pub rows: Vec<WindowRow>,
    pub keys: KeysView,
    pub waiting: Waiting,
    pub view: Option<View>,
    pub prompt: Option<PromptView>,
    /// The broker has said which keys there are, so none of them means none.
    pub keys_known: bool,
    pub forms: Forms,
    pub form: Option<FormView>,
    /// The process that shows the file dialog, and its number.
    pub picker: Option<(u64, Child)>,
    /// Which key's public line the Keys tab copied last.
    pub copied: Copied,
    /// The vault and the paired phone, as the broker last said.
    pub vault: Option<VaultView>,
    /// Hello is asked for the vault from the window or the tray.
    pub vault_busy: bool,
    /// A click on the last notification opens the window.
    balloon_opens: bool,
    /// A click on the last notification opens the About page.
    balloon_about: bool,
    pub update: UpdateUi,
    /// The way for other threads back to this one.
    link: Option<Link>,
    /// Optional out-of-process Slint UI runner; `None` falls back to Win32 `prompt`.
    pub(super) slint_ui: Option<UiRunnerHandle>,
    taskbar_created: u32,
}

thread_local! {
    static STATE: RefCell<Option<State>> = const { RefCell::new(None) };
}

/// A short look at the shared state. `f` must not call anything that can send a window message.
pub fn state<T>(f: impl FnOnce(&mut State) -> T) -> Option<T> {
    STATE.with(|s| s.try_borrow_mut().ok()?.as_mut().map(f))
}

pub fn tell(msg: Msg) {
    // The broker may already have gone, when quitting.
    state(|s| s.broker.send(msg).ok());
}

pub fn window_from(id: isize) -> HWND {
    HWND(id as *mut _)
}

fn trim(log: &Log) {
    log.lock().unwrap_or_else(|e| e.into_inner()).trim_if_due(SystemClock.wall());
}

/// The broker's way to the windows, the log and the lock state.
#[derive(Clone)]
pub struct Link {
    queue: Queue,
    window: isize,
    log: Log,
}

impl Link {
    pub fn picked(&self, number: u64, path: Option<String>) {
        self.post(UiCommand::Picked(number, path));
    }

    fn post(&self, command: UiCommand) {
        self.queue.lock().unwrap_or_else(|e| e.into_inner()).push_back(command);
        // SAFETY: posting is safe from any thread, also to a window that has gone.
        let _ = unsafe { PostMessageW(Some(window_from(self.window)), WM_COMMANDS, WPARAM(0), LPARAM(0)) };
    }

    /// The broker has ended; close everything.
    pub fn finished(&self) {
        self.post(UiCommand::Finished);
    }
}

impl Desktop for Link {
    fn locked(&self) -> bool {
        super::setup::locked()
    }
    fn show_row(&self, view: RowView) {
        self.post(UiCommand::ShowRow(view));
    }
    fn close_row(&self, id: RequestId) {
        self.post(UiCommand::CloseRow(id));
    }
    fn approving(&self, rows: Vec<RequestId>) {
        self.post(UiCommand::Approving(rows));
    }
    fn windows(&self, rows: Vec<WindowRow>) {
        self.post(UiCommand::Rows(rows));
    }
    fn window_opened(&self, row: WindowRow) {
        self.post(UiCommand::Opened(row));
    }
    fn log(&self, entry: LogEntry) {
        let written = self.log.lock().unwrap_or_else(|e| e.into_inner()).append(&text::utc(SystemClock.wall()), &entry);
        if let Err(e) = written {
            eprintln!("keygate: could not write the log: {e}");
        }
        trim(&self.log);
        self.post(UiCommand::Logged);
    }
    fn keys(&self, view: KeysView) {
        self.post(UiCommand::Keys(view));
    }
    fn managed(&self, ticket: u64, news: News) {
        self.post(UiCommand::Managed(ticket, news));
    }
    fn vault(&self, view: VaultView) {
        self.post(UiCommand::Vault(view));
    }
    fn scan(&self, view: Option<ScanView>) {
        self.post(UiCommand::Scan(view));
    }
    fn pairing(&self, view: Option<PairView>) {
        self.post(UiCommand::Pairing(view));
    }
    fn notify(&self, notice: Notice) {
        self.post(UiCommand::Notify(notice));
    }
}

/// Finds the keygate that already serves this pipe (if it is this same program file) and opens its window when `show`.
pub fn open_running(pipe: &str, show: bool) -> bool {
    let title = wide(pipe);
    let mut last = None;
    // SAFETY: the strings live through the calls, which only look for windows and post to one.
    unsafe {
        while let Ok(window) = FindWindowExW(None, last, w!("keygate"), PCWSTR(title.as_ptr())) {
            let mut process = 0;
            GetWindowThreadProcessId(window, Some(&mut process));
            if sys::same_program(process) {
                if !show {
                    return true;
                }
                // The user started this process, so it may hand the front to the other one.
                let _ = AllowSetForegroundWindow(process);
                return PostMessageW(Some(window), WM_COMMAND, WPARAM(ID_OPEN), LPARAM(0)).is_ok();
            }
            last = Some(window);
        }
    }
    false
}

pub struct MainWindow {
    window: HWND,
    queue: Queue,
    log: Log,
}

impl MainWindow {
    /// `dir` holds the log. `pipe` tells this keygate from others, for [`open_running`].
    pub fn new(broker: Sender<Msg>, dir: PathBuf, pipe: &str) -> windows::core::Result<MainWindow> {
        let queue = Queue::default();
        let log: Log = Arc::new(Mutex::new(LogKeeper::new(dir.clone())));
        // SAFETY: the class name is a constant, the procedure has the required signature, and the window handle used for
        // the registrations is the one just made.
        unsafe {
            let _ = SetProcessDpiAwarenessContext(DPI_AWARENESS_CONTEXT_PER_MONITOR_AWARE_V2);
            let instance = GetModuleHandleW(None)?.into();
            let class = WNDCLASSW {
                lpfnWndProc: Some(main_procedure),
                hInstance: instance,
                lpszClassName: w!("keygate"),
                ..Default::default()
            };
            if RegisterClassW(&class) == 0 {
                return Err(windows::core::Error::from_thread());
            }
            // A top-level window that is never shown: message-only windows get no power broadcasts.
            let window = CreateWindowExW(
                WINDOW_EX_STYLE(0),
                w!("keygate"),
                PCWSTR(wide(pipe).as_ptr()),
                WS_OVERLAPPED,
                0,
                0,
                0,
                0,
                None,
                None,
                Some(instance),
                None,
            )?;
            let taskbar_created = RegisterWindowMessageW(w!("TaskbarCreated"));
            let view = window::create()?;
            let prompt = prompt::create()?;
            // Locked until the broker says otherwise.
            let mut waiting = Waiting::default();
            waiting.set_locked(true, SystemClock.now());
            let prefs = UpdateState::load(&dir);
            let slint_ui = if std::env::var_os("KEYGATE_WIN32_UI").is_none() {
                super::child::UiBinary::beside_this_program().ok().map(|bin| {
                    let fb_link = Link { queue: queue.clone(), window: window.0 as isize, log: log.clone() };
                    let runner = start_ui_runner_with_fallback(
                        Box::new(bin),
                        broker.clone(),
                        Arc::new(|| SystemClock.now()),
                        Some(Box::new(move || fb_link.post(UiCommand::FallbackWin32))),
                    );
                    runner.set_locked(true);
                    runner
                })
            } else {
                None
            };
            STATE.with(|s| {
                *s.borrow_mut() = Some(State {
                    broker,
                    queue: queue.clone(),
                    log: log.clone(),
                    dir,
                    rows: vec![],
                    keys: KeysView::default(),
                    waiting,
                    view: Some(view),
                    prompt: Some(prompt),
                    keys_known: false,
                    forms: Forms::default(),
                    form: None,
                    picker: None,
                    copied: Copied::default(),
                    vault: None,
                    vault_busy: false,
                    balloon_opens: false,
                    balloon_about: false,
                    update: UpdateUi { prefs, checking: false, downloading: false, status: None, available: None },
                    link: Some(Link { queue: queue.clone(), window: window.0 as isize, log: log.clone() }),
                    slint_ui,
                    taskbar_created,
                });
            });
            WTSRegisterSessionNotification(window, NOTIFY_FOR_THIS_SESSION)?;
            RegisterSuspendResumeNotification(window.into(), DEVICE_NOTIFY_WINDOW_HANDLE)?;
            SetTimer(Some(window), TIMER_TRIM, TRIM_CHECK.as_millis() as u32, None);
            SetTimer(Some(window), TIMER_UPDATE_START, UPDATE_START_DELAY_MS, None);
            add_icon(window);
            // So that the first start is known before the window is opened.
            tell(Msg::Refresh);
            Ok(MainWindow { window, queue, log })
        }
    }

    pub fn id(&self) -> isize {
        self.window.0 as isize
    }

    pub fn desktop(&self) -> Link {
        Link { queue: self.queue.clone(), window: self.id(), log: self.log.clone() }
    }

    pub fn trim_log(&self) {
        trim(&self.log);
    }

    /// Queues opening the main window once the message loop starts.
    pub fn open(&self) {
        // SAFETY: our own message window.
        let _ = unsafe { PostMessageW(Some(self.window), WM_COMMAND, WPARAM(ID_OPEN), LPARAM(0)) };
    }

    /// Runs the message loop until the broker has ended.
    pub fn run(&self) {
        let mut message = MSG::default();
        loop {
            // SAFETY: `message` is a local the system fills in before it is used.
            unsafe {
                if GetMessageW(&mut message, None, 0, 0).0 <= 0 {
                    return;
                }
                // Gives the windows Tab and Esc.
                let shown = state(|s| s.view.as_ref().filter(|_| s.waiting.main.visible()).map(|v| v.window)).flatten();
                let form = state(|s| s.form.as_ref().map(|f| f.window)).flatten();
                if [prompt::handle(), shown, form].into_iter().flatten().any(|w| IsDialogMessageW(w, &message).as_bool()) {
                    continue;
                }
                let _ = TranslateMessage(&message);
                DispatchMessageW(&message);
            }
        }
    }
}

fn icon_data(window: HWND) -> NOTIFYICONDATAW {
    NOTIFYICONDATAW { cbSize: size_of::<NOTIFYICONDATAW>() as u32, hWnd: window, uID: 1, ..Default::default() }
}

/// Copies as much as fits, keeping the NUL.
fn put(target: &mut [u16], text: &str) {
    let room = target.len() - 1;
    for (slot, unit) in target.iter_mut().zip(text.encode_utf16().take(room).chain(std::iter::repeat(0))) {
        *slot = unit;
    }
    target[room] = 0;
}

/// The tray icon for the taskbar's theme: outlined while the vault is locked.
fn tray_icon() -> HICON {
    let locked = state(|s| s.waiting.locked()) == Some(true);
    // Numbers in `keygate.rc`.
    let number = match (sys::taskbar_light(), locked) {
        (true, false) => 1,
        (true, true) => 2,
        (false, false) => 3,
        (false, true) => 4,
    };
    // SAFETY: this program's own icon, which the system keeps and shares.
    unsafe {
        let (w, h) = (GetSystemMetrics(SM_CXSMICON), GetSystemMetrics(SM_CYSMICON));
        let name = PCWSTR(std::ptr::without_provenance(number));
        GetModuleHandleW(None)
            .and_then(|own| LoadImageW(Some(own.into()), name, IMAGE_ICON, w, h, LR_SHARED))
            .map_or_else(|_| HICON::default(), |icon| HICON(icon.0))
    }
}

fn add_icon(window: HWND) {
    let mut data = icon_data(window);
    data.uFlags = NIF_MESSAGE | NIF_ICON | NIF_TIP;
    data.uCallbackMessage = WM_TRAY;
    put(&mut data.szTip, "Keygate SSH agent");
    data.hIcon = tray_icon();
    // SAFETY: a fully initialised structure of the stated size.
    if !unsafe { Shell_NotifyIconW(NIM_ADD, &data) }.as_bool() {
        eprintln!("keygate: could not add the tray icon");
    }
}

fn update_icon(window: HWND) {
    let mut data = icon_data(window);
    data.uFlags = NIF_ICON;
    data.hIcon = tray_icon();
    // SAFETY: a fully initialised structure of the stated size.
    let _ = unsafe { Shell_NotifyIconW(NIM_MODIFY, &data) };
}

/// `opens`: a click on it opens keygate's window, and nothing else.
fn notify(window: HWND, title: &str, body: &str, opens: bool) {
    state(|s| {
        s.balloon_opens = opens;
        s.balloon_about = false;
    });
    let mut data = icon_data(window);
    data.uFlags = NIF_INFO;
    data.dwInfoFlags = NIIF_INFO;
    put(&mut data.szInfoTitle, title);
    put(&mut data.szInfo, body);
    // SAFETY: a fully initialised structure of the stated size.
    let _ = unsafe { Shell_NotifyIconW(NIM_MODIFY, &data) };
}

fn menu(window: HWND) {
    let rows = state(|s| s.rows.clone()).unwrap_or_default();
    let now = SystemClock.now();
    // SAFETY: the menu is made, shown and destroyed here, and the strings live through the calls that copy them.
    unsafe {
        let Ok(menu) = CreatePopupMenu() else { return };
        let _ = AppendMenuW(menu, MF_STRING, ID_OPEN, w!("Open Keygate"));
        // In bold: what a click on the icon does.
        let _ = SetMenuDefaultItem(menu, ID_OPEN as u32, 0);
        let _ = AppendMenuW(menu, MF_SEPARATOR, 0, PCWSTR::null());
        for row in &rows {
            // An ampersand would underline the next letter instead of showing.
            let line = wide(&text::menu_row(row, now).replace('&', "&&"));
            let _ = AppendMenuW(menu, MF_STRING | MF_GRAYED, 0, PCWSTR(line.as_ptr()));
        }
        if rows.is_empty() {
            let _ = AppendMenuW(menu, MF_STRING | MF_GRAYED, ID_END_ALL, w!("Nothing allowed"));
        } else {
            let _ = AppendMenuW(menu, MF_STRING, ID_END_ALL, w!("End all"));
        }
        let _ = AppendMenuW(menu, MF_SEPARATOR, 0, PCWSTR::null());
        if let Some((vault, busy)) = state(|s| s.vault.clone().map(|v| (v, s.vault_busy || s.forms.hello()))).flatten() {
            let grayed = if busy { MF_GRAYED } else { MENU_ITEM_FLAGS(0) };
            // Another time is picked in the window, beside its Unlock.
            let unlock = wide(&text::unlock_label(&vault));
            let _ = AppendMenuW(menu, MF_STRING | grayed, ID_TRAY_UNLOCK, PCWSTR(unlock.as_ptr()));
            let unlocked = vault.unlocked_until.is_some();
            if unlocked {
                let _ = AppendMenuW(menu, MF_STRING, ID_TRAY_LOCK, w!("Lock now"));
            }
            if vault.phone.as_ref().is_some_and(|p| p.warm_until.is_some()) {
                let _ = AppendMenuW(menu, MF_STRING, ID_TRAY_HARD_LOCK, w!("Lock until Windows Hello"));
            }
            if vault.phone.is_none() {
                let locked = if unlocked { MENU_ITEM_FLAGS(0) } else { MF_GRAYED };
                let _ = AppendMenuW(menu, MF_STRING | locked, ID_TRAY_PAIR, w!("Pair a phone"));
            }
            let _ = AppendMenuW(menu, MF_SEPARATOR, 0, PCWSTR::null());
        }
        let _ = AppendMenuW(menu, MF_STRING, ID_TRAY_ABOUT, w!("About Keygate"));
        let _ = AppendMenuW(menu, MF_STRING, ID_QUIT, w!("Quit"));
        let mut at = POINT::default();
        let _ = GetCursorPos(&mut at);
        // Without this the menu does not close when the user clicks elsewhere.
        let _ = SetForegroundWindow(window);
        let _ = TrackPopupMenu(menu, TPM_RIGHTBUTTON, at.x, at.y, None, window, None);
        let _ = DestroyMenu(menu);
    }
}

fn run_commands(window: HWND) {
    loop {
        let command = state(|s| s.queue.lock().unwrap_or_else(|e| e.into_inner()).pop_front()).flatten();
        let now = SystemClock.now();
        match command {
            None => return,
            Some(UiCommand::ShowRow(view)) => {
                if let Some(runner) = state(|s| s.slint_ui.clone()).flatten() {
                    runner.show_row(view.clone());
                }
                let raise = state(|s| match s.waiting.arrive(view, now) {
                    true if s.forms.hello() => Raise::Quiet,
                    _ => Raise::Keep,
                });
                sync_both(raise.unwrap_or(Raise::Keep));
            }
            Some(UiCommand::CloseRow(id)) => {
                if let Some(runner) = state(|s| s.slint_ui.clone()).flatten() {
                    runner.close_row(id);
                }
                state(|s| s.waiting.remove(id, now));
                sync_both(Raise::Keep);
            }
            Some(UiCommand::Approving(rows)) => {
                if let Some(runner) = state(|s| s.slint_ui.clone()).flatten() {
                    runner.set_approving(rows.clone());
                }
                let front = state(|s| s.waiting.approving(rows, now)) == Some(true);
                sync_both(if front { Raise::Front } else { Raise::Keep });
            }
            Some(UiCommand::Rows(rows)) => {
                state(|s| s.rows = rows);
                window::sync(Show::Keep);
            }
            Some(UiCommand::Opened(row)) => {
                let (title, body) = text::allowed_notice(&row, now);
                notify(window, &title, &body, false);
            }
            Some(UiCommand::Logged) => {
                let reads = state(|s| {
                    if let Some(view) = &mut s.view {
                        view.stale = true;
                    }
                    s.waiting.main.visible() && s.waiting.main.page() == Page::History
                });
                if reads == Some(true) {
                    window::sync(Show::Keep);
                }
            }
            Some(UiCommand::Keys(keys)) => {
                state(|s| {
                    // The first start's buttons go when there turn out to be keys.
                    let empty = |k: &KeysView| k.keys.is_empty() && k.removed.is_empty();
                    if !s.keys_known || empty(&s.keys) != empty(&keys) {
                        s.waiting.main.shifted(now);
                    }
                    (s.keys, s.keys_known) = (keys, true);
                });
                window::sync(Show::Keep);
            }
            // Ticket 0: the vault, from the window or the tray, with no form.
            Some(UiCommand::Managed(0, news)) => {
                let back = state(|s| {
                    s.vault_busy = news == News::Waiting;
                    s.waiting.managing(s.vault_busy || s.forms.hello(), now)
                });
                sync_both(if back == Some(true) { Raise::Front } else { Raise::Keep });
                if let News::Failed(why) = news {
                    notify(window, "Keygate: not unlocked", &why, true);
                }
            }
            Some(UiCommand::Managed(ticket, news)) => {
                let back = state(|s| {
                    // News of a job that no form waits for changes nothing.
                    let mine = s.forms.news(ticket, news, &s.keys, now);
                    mine.then(|| s.waiting.managing(s.vault_busy || s.forms.hello(), now))
                });
                if let Some(back) = back.flatten() {
                    sync_both(if back { Raise::Front } else { Raise::Keep });
                    form::sync();
                }
            }
            Some(UiCommand::Vault(vault)) => {
                let locked = vault.unlocked_until.is_none();
                let time = vault.time;
                let slint_ui = state(|s| {
                    // Buttons that come, go or change under the pointer do not count at once.
                    let shape = |v: &VaultView| (v.unlocked_until.is_some(), v.phone.is_some(), v.time);
                    if s.vault.as_ref().map(shape) != Some(shape(&vault)) {
                        s.waiting.shifted(now);
                        s.waiting.main.shifted(now);
                    }
                    s.waiting.set_locked(locked, now);
                    s.forms.lock(locked);
                    s.vault = Some(vault);
                    s.slint_ui.clone()
                })
                .flatten();
                if let Some(runner) = slint_ui {
                    runner.set_locked(locked);
                    runner.set_vault_time(time);
                }
                update_icon(window);
                sync_both(Raise::Keep);
                form::sync();
            }
            Some(UiCommand::Pairing(Some(offer))) => {
                let what = Open::Pair { offer: offer.offer, name: offer.name, code: offer.code };
                form::open(what.clone());
                // Another form is in the way.
                if state(|s| s.forms.sheet().is_some_and(|f| *f.opened_for() == what)) != Some(true) {
                    tell(Msg::RefusePairing { offer: offer.offer });
                }
            }
            Some(UiCommand::Scan(view)) => {
                // Open the form if not already open for Scan (e.g. direct broker StartPairing).
                if view.is_some() && state(|s| s.forms.sheet().is_some_and(|f| f.kind == Kind::Scan)) != Some(true) {
                    form::open(Open::Scan);
                    if state(|s| s.forms.sheet().is_some_and(|f| f.kind == Kind::Scan)) != Some(true) {
                        tell(Msg::CancelPairing);
                    }
                }
                state(|s| s.forms.scan(view));
                form::rebuild();
            }
            Some(UiCommand::Pairing(None)) => {
                state(|s| s.forms.offer_gone());
                form::sync();
            }
            Some(UiCommand::Notify(notice)) => {
                if let Some(vault) = state(|s| s.vault.clone()).flatten() {
                    let until = vault.unlocked_until.map(paint::time_of_day);
                    let (title, body) = text::notice_text(&notice, &vault, until.as_deref());
                    notify(window, &title, &body, true);
                }
            }
            Some(UiCommand::Picked(number, path)) => form::picked(number, path),
            Some(UiCommand::UpdateChecked { manual, result }) => {
                let now_unix = SystemClock.wall();
                let mut show_balloon: Option<String> = None;
                state(|s| {
                    s.update.checking = false;
                    match result {
                        Ok(decision) => {
                            s.update.prefs.last_check_unix = now_unix;
                            match decision {
                                UpdateDecision::Available(m) => {
                                    let ver = m.version.to_string();
                                    s.update.status = Some(format!("Keygate {ver} is available."));
                                    s.update.available = Some(m);
                                    let no_waiting = s.waiting.rows().is_empty();
                                    if !manual && no_waiting && s.update.prefs.notified_version.as_deref() != Some(&ver) {
                                        s.update.prefs.notified_version = Some(ver.clone());
                                        show_balloon = Some(ver);
                                    }
                                }
                                UpdateDecision::UpToDate { current, .. } => {
                                    s.update.available = None;
                                    s.update.status = Some(format!("Keygate {current} is up to date."));
                                }
                                UpdateDecision::WaitingForStable { current, latest_stable } => {
                                    s.update.available = None;
                                    s.update.status = Some(format!(
                                        "Keygate {current} is ahead of Stable {latest_stable}; waiting for Stable to catch up."
                                    ));
                                }
                            }
                            let _ = s.update.prefs.save(&s.dir);
                        }
                        Err(e) => {
                            if manual {
                                s.update.status = Some(format!("Update check failed: {e}"));
                            }
                        }
                    }
                });
                if let Some(ver) = show_balloon {
                    notify(window, "Keygate update available", &format!("Keygate {ver} is ready. Click to open About."), true);
                    state(|s| s.balloon_about = true);
                }
                window::sync(Show::Keep);
            }
            Some(UiCommand::UpdateDownloaded { result }) => {
                state(|s| {
                    s.update.downloading = false;
                    match result {
                        Ok(()) => {
                            s.update.status = Some("Installer started…".into());
                        }
                        Err(e) => {
                            s.update.status = Some(format!("Update failed: {e}"));
                        }
                    }
                });
                window::sync(Show::Keep);
            }
            Some(UiCommand::FallbackWin32) => {
                state(|s| {
                    if let Some(runner) = s.slint_ui.take() {
                        runner.shutdown();
                    }
                });
                sync_both(Raise::Front);
            }
            Some(UiCommand::Finished) => {
                if let Some(runner) = state(|s| s.slint_ui.take()).flatten() {
                    runner.shutdown();
                }
                form::stop_picker();
                let view = state(|s| s.view.take()).flatten();
                let prompt = state(|s| s.prompt.take()).flatten();
                let form = state(|s| s.form.take()).flatten();
                // SAFETY: our own windows, no longer in the state.
                unsafe {
                    if let Some(view) = view {
                        let _ = DestroyWindow(view.window);
                    }
                    if let Some(prompt) = prompt {
                        let _ = DestroyWindow(prompt.window);
                    }
                    if let Some(form) = form {
                        let _ = DestroyWindow(form.window);
                    }
                    let _ = DestroyWindow(window);
                }
            }
        }
    }
}

/// The main window first, so that the prompt is what ends up in front.
fn sync_both(raise: Raise) {
    window::sync(Show::Keep);
    prompt::sync(raise);
}

/// The user asked for the window.
fn open() {
    let now = SystemClock.now();
    let show = state(|s| {
        let hidden = !s.waiting.main.visible();
        s.waiting.main.open(now);
        // Not over Hello's prompt.
        if hidden || !s.waiting.blocked() { Show::Open } else { Show::Keep }
    });
    window::sync(show.unwrap_or(Show::Keep));
    if state(|s| s.waiting.main.page()) == Some(Page::Keys) || state(|s| s.keys_known) == Some(false) {
        tell(Msg::Refresh);
    }
}

/// Opens the main window directly on the About page.
pub fn open_about() {
    let now = SystemClock.now();
    let show = state(|s| {
        let hidden = !s.waiting.main.visible();
        s.waiting.main.open(now);
        s.waiting.main.select(Page::About, now);
        if hidden || !s.waiting.blocked() { Show::Open } else { Show::Keep }
    });
    window::sync(show.unwrap_or(Show::Keep));
}

pub fn toggle_auto_check() {
    state(|s| {
        s.update.prefs.auto_check = !s.update.prefs.auto_check;
        let _ = s.update.prefs.save(&s.dir);
    });
    window::sync(Show::Keep);
}

pub fn start_update_check(manual: bool) {
    let Some((link, channel)) = state(|s| {
        if s.update.checking || s.update.downloading {
            return None;
        }
        s.update.checking = true;
        if manual {
            s.update.status = Some("Checking for updates…".into());
        }
        Some((s.link.clone()?, s.update.prefs.channel))
    })
    .flatten() else {
        return;
    };
    window::sync(Show::Keep);
    std::thread::spawn(move || {
        let result = super::update::check_update(channel);
        link.post(UiCommand::UpdateChecked { manual, result });
    });
}

pub fn start_update_download() {
    let Some((link, dir, manifest)) = state(|s| {
        if s.update.checking
            || s.update.downloading
            || !s.waiting.rows().is_empty()
            || s.waiting.blocked()
            || s.vault_busy
            || s.forms.hello()
        {
            return None;
        }
        let manifest = s.update.available.clone()?;
        s.update.downloading = true;
        s.update.status = Some(format!("Downloading Keygate {}…", manifest.version));
        Some((s.link.clone()?, s.dir.clone(), manifest))
    })
    .flatten() else {
        return;
    };
    window::sync(Show::Keep);
    std::thread::spawn(move || {
        let sha512 = manifest.sha512.clone();
        let result = super::update::download_update(&dir, &manifest)
            .and_then(|staged| super::update::run_launch_update_helper(&staged, &sha512));
        link.post(UiCommand::UpdateDownloaded { result });
    });
}

fn maybe_auto_check() {
    let now_unix = SystemClock.wall();
    let due = state(|s| s.update.prefs.is_due(now_unix, version::is_official_build())).unwrap_or(false);
    if due {
        start_update_check(false);
    }
}

pub fn link() -> Option<Link> {
    state(|s| s.link.clone()).flatten()
}

// SAFETY: registered as a window procedure, so the system calls it with valid arguments.
unsafe extern "system" fn main_procedure(window: HWND, message: u32, wparam: WPARAM, lparam: LPARAM) -> LRESULT {
    match message {
        WM_COMMANDS => run_commands(window),
        WM_TRAY => match lparam.0 as u32 {
            WM_LBUTTONUP => open(),
            WM_RBUTTONUP => menu(window),
            NIN_BALLOONUSERCLICK if state(|s| s.balloon_about) == Some(true) => open_about(),
            NIN_BALLOONUSERCLICK if state(|s| s.balloon_opens) == Some(true) => open(),
            _ => {}
        },
        WM_COMMAND => match wparam.0 & 0xffff {
            ID_OPEN => open(),
            ID_END_ALL => tell(Msg::EndAll),
            ID_TRAY_ABOUT => open_about(),
            ID_QUIT => tell(Msg::Quit),
            ID_TRAY_UNLOCK => {
                if let Some(time) = state(|s| s.vault.as_ref().map(|v| v.time)).flatten() {
                    tell(Msg::Manage { ticket: 0, job: Job::Unlock { time } });
                }
            }
            ID_TRAY_LOCK => tell(Msg::LockVault),
            ID_TRAY_HARD_LOCK => tell(Msg::HardLockVault),
            ID_TRAY_PAIR => form::pair_phone(),
            _ => {}
        },
        WM_TIMER => match wparam.0 {
            TIMER_UPDATE_START => {
                // SAFETY: our own window's one-shot startup timer.
                let _ = unsafe { KillTimer(Some(window), TIMER_UPDATE_START) };
                maybe_auto_check();
            }
            _ => {
                if let Some(log) = state(|s| s.log.clone()) {
                    trim(&log);
                }
                // Removed keys are deleted on time also while nothing happens.
                tell(Msg::Refresh);
                maybe_auto_check();
            }
        },
        WM_WTSSESSION_CHANGE => match wparam.0 {
            WTS_SESSION_LOCK => tell(Msg::Lock),
            WTS_CONSOLE_DISCONNECT | WTS_REMOTE_DISCONNECT => tell(Msg::Suspend),
            WTS_SESSION_UNLOCK => tell(Msg::Unlock),
            WTS_CONSOLE_CONNECT | WTS_REMOTE_CONNECT => tell(Msg::Resume),
            _ => {}
        },
        WM_POWERBROADCAST => {
            match wparam.0 {
                PBT_SUSPEND => tell(Msg::Suspend),
                PBT_RESUME_SUSPEND | PBT_RESUME_AUTOMATIC => tell(Msg::Resume),
                _ => {}
            }
            return LRESULT(1);
        }
        // The theme or the high contrast setting.
        WM_SETTINGCHANGE | WM_THEMECHANGED | WM_SYSCOLORCHANGE => {
            update_icon(window);
            prompt::retheme();
            window::retheme();
        }
        WM_CLOSE => tell(Msg::Quit),
        WM_ENDSESSION => {
            if wparam.0 != 0 {
                tell(Msg::Quit);
                // The process may be ended when this returns; give the broker time to close Hello's prompt.
                std::thread::sleep(Duration::from_secs(1));
            }
        }
        WM_DESTROY => {
            // SAFETY: removing our own icon and ending our own message loop.
            unsafe {
                let _ = Shell_NotifyIconW(NIM_DELETE, &icon_data(window));
                PostQuitMessage(0);
            }
        }
        other if state(|s| s.taskbar_created) == Some(other) => add_icon(window),
        // SAFETY: passing on the arguments we were given.
        _ => return unsafe { DefWindowProcW(window, message, wparam, lparam) },
    }
    LRESULT(0)
}
