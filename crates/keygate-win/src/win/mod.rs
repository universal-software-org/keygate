//! The Windows program: the commands, and `run`, which puts the pipe, the broker and the windows together.

mod child;
mod controls;
mod draw;
mod form;
mod harden;
#[cfg(not(feature = "fake-hello"))]
mod hello;
mod keys;
mod paint;
mod pick;
mod pipe;
mod prompt;
mod sys;
mod times;
mod ui;
mod update;
mod window;

#[cfg(feature = "fake-hello")]
mod fake;

use std::io::{IsTerminal, Read};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicIsize, Ordering};
use std::sync::mpsc::{Sender, channel};

use keygate_win::bridge::{Bridge, Timing};
use keygate_win::broker::{Broker, MAX_KEY_TEXT, Msg};
use keygate_win::cli::{self, Command};
use keygate_win::commands::{self, HELLO_WAIT, Outside};
use keygate_win::files;
use windows::Win32::Foundation::{LPARAM, WPARAM};
use windows::Win32::System::Console::{CTRL_C_EVENT, SetConsoleCtrlHandler};
use windows::Win32::UI::WindowsAndMessaging::{
    IDYES, MB_DEFBUTTON2, MB_ICONWARNING, MB_OK, MB_SETFOREGROUND, MB_TOPMOST, MB_YESNO, MessageBoxW, PostMessageW, WM_CLOSE,
};
use windows::core::{BOOL, PCWSTR, w};
use zeroize::Zeroizing;

/// The window that `run` owns, for Ctrl+C.
static MAIN_WINDOW: AtomicIsize = AtomicIsize::new(0);

type TheBroker = Broker<setup::TheHello, ui::Link, sys::SystemClock>;

/// Where keys, log and known_hosts are.
struct Places {
    dir: PathBuf,
    known_hosts: PathBuf,
}

#[cfg(not(feature = "fake-hello"))]
mod setup {
    use super::*;

    pub type TheHello = hello::WindowsHello;

    fn variable(name: &str) -> Result<PathBuf, String> {
        std::env::var_os(name).map(PathBuf::from).ok_or_else(|| format!("{name} is not set"))
    }

    pub fn places() -> Result<Places, String> {
        Ok(Places {
            dir: variable("LOCALAPPDATA")?.join("keygate"),
            known_hosts: variable("USERPROFILE")?.join(".ssh").join("known_hosts"),
        })
    }

    pub fn hello(places: &Places) -> TheHello {
        hello::WindowsHello::new(hello::CREDENTIAL, Some(places.dir.clone()))
    }

    pub fn create_credential(hello: &TheHello) -> Result<(), String> {
        hello.create(HELLO_WAIT)
    }

    pub fn check_pipe(_name: &str) -> Result<(), String> {
        Ok(())
    }

    pub fn leave() {
        hello::cancel_active();
    }

    /// The way to the phone is the bridge, which runs only while there is a phone or a pairing.
    pub fn connect_phone(broker: TheBroker, places: &Path, sender: Sender<Msg>) -> TheBroker {
        connect_bridge(broker, places, sender)
    }

    pub fn dark_mode() -> bool {
        sys::dark_mode()
    }

    pub fn locked() -> bool {
        sys::session_locked()
    }

    pub fn selftest() -> Result<(), String> {
        super::selftest::run()
    }
}

/// The test build: a fake Hello, only the test folder, never the real pipe, and it stops by itself.
#[cfg(feature = "fake-hello")]
mod setup {
    use super::*;

    pub type TheHello = fake::FakeHello;

    pub fn places() -> Result<Places, String> {
        let dir = PathBuf::from(std::env::var_os("KEYGATE_TEST_DIR").ok_or("test build: KEYGATE_TEST_DIR is not set")?);
        Ok(Places { known_hosts: dir.join("known_hosts"), dir })
    }

    pub fn hello(places: &Places) -> TheHello {
        fake::FakeHello { dir: places.dir.clone() }
    }

    pub fn create_credential(_hello: &TheHello) -> Result<(), String> {
        Ok(())
    }

    pub fn check_pipe(name: &str) -> Result<(), String> {
        if !name.starts_with("keygate-test") {
            return Err("test build: only keygate-test pipes".into());
        }
        let seconds = std::env::var("KEYGATE_TEST_SECONDS").ok().and_then(|s| s.parse().ok()).unwrap_or(60);
        std::thread::spawn(move || {
            std::thread::sleep(std::time::Duration::from_secs(seconds));
            std::process::exit(3);
        });
        Ok(())
    }

    pub fn leave() {}

    /// `fake-screen.txt` in the test folder stands in for the screen: `locked` or `unlocked`. Without it, the real one
    /// counts. So the tests also run while the PC is locked, and can lock a screen of their own.
    pub fn locked() -> bool {
        let file = std::env::var_os("KEYGATE_TEST_DIR").map(|d| PathBuf::from(d).join("fake-screen.txt"));
        match file.and_then(|f| std::fs::read_to_string(f).ok()).as_deref() {
            Some("locked") => true,
            Some("unlocked") => false,
            _ => sys::session_locked(),
        }
    }

    /// A phone played by files in the test folder, or with `KEYGATE_TEST_BRIDGE` set the real bridge.
    pub fn connect_phone(broker: TheBroker, places: &Path, sender: Sender<Msg>) -> TheBroker {
        if std::env::var_os("KEYGATE_TEST_BRIDGE").is_some() {
            return connect_bridge(broker, places, sender);
        }
        broker.with_phone(Box::new(fake::FakePhone::start(places.to_path_buf(), sender)))
    }

    /// Lets a test see the light theme without changing the user's setting.
    pub fn dark_mode() -> bool {
        std::env::var_os("KEYGATE_TEST_LIGHT").is_none() && sys::dark_mode()
    }

    pub fn selftest() -> Result<(), String> {
        Err("test build: there is no Windows Hello here".into())
    }
}

#[cfg(not(feature = "fake-hello"))]
mod selftest;

fn connect_bridge(broker: TheBroker, places: &Path, sender: Sender<Msg>) -> TheBroker {
    let Ok(program) = child::Bridge::beside_this_program() else { return broker };
    let bridge = Bridge::start(program, places.to_path_buf(), sys::SystemClock, sender, Timing::default());
    broker.with_phone(Box::new(bridge))
}

// SAFETY: the system calls this with the signature of PHANDLER_ROUTINE, on a thread of its own.
unsafe extern "system" fn on_console_end(event: u32) -> BOOL {
    let window = MAIN_WINDOW.load(Ordering::SeqCst);
    if window == 0 {
        // A command: close Hello's prompt, then let the default end the process.
        setup::leave();
        return false.into();
    }
    // SAFETY: posting a message is safe from any thread, also to a window that has gone.
    let _ = unsafe { PostMessageW(Some(ui::window_from(window)), WM_CLOSE, WPARAM(0), LPARAM(0)) };
    if event != CTRL_C_EVENT {
        // The process is ended when this returns, so give the program time to leave properly.
        std::thread::sleep(std::time::Duration::from_secs(4));
    }
    true.into()
}

fn confirm(text: &str) -> bool {
    let text = sys::wide(text);
    let style = MB_YESNO | MB_ICONWARNING | MB_DEFBUTTON2 | MB_TOPMOST | MB_SETFOREGROUND;
    // SAFETY: both strings are NUL-terminated and live through the call.
    unsafe { MessageBoxW(None, PCWSTR(text.as_ptr()), w!("Keygate"), style) == IDYES }
}

fn read_key() -> Result<Zeroizing<String>, String> {
    let input = std::io::stdin();
    if input.is_terminal() {
        return Err("pipe the private key into this command; it is never taken as an argument or a path".into());
    }
    // Room up front, so no copy of the key is left behind by a reallocation.
    let mut bytes = Zeroizing::new(Vec::with_capacity(MAX_KEY_TEXT as usize + 64));
    input.lock().take(MAX_KEY_TEXT).read_to_end(&mut bytes).map_err(|e| format!("could not read the key: {e}"))?;
    let text = std::str::from_utf8(&bytes).map_err(|_| "that is not a key file")?;
    Ok(Zeroizing::new(text.trim_start_matches('\u{feff}').to_owned()))
}

fn serve(name: &str, tray: bool, places: Places) -> Result<(), String> {
    setup::check_pipe(name)?;
    if ui::open_running(name, !tray) {
        eprintln!(
            "{}",
            if tray { "keygate: already running" } else { "keygate: already running; its window was opened" }
        );
        return Ok(());
    }
    let (records, bad) = files::load(&places.dir).map_err(|e| format!("could not read the keys: {e}"))?;
    bad.iter().for_each(|b| eprintln!("keygate: skipped {b}"));
    let count = records.len();

    let (sender, receiver) = channel();
    // The window and its lock notifications come first, so no lock is missed between the first look and the events.
    let window =
        ui::MainWindow::new(sender.clone(), places.dir.clone(), name).map_err(|e| format!("could not make the window: {e}"))?;
    MAIN_WINDOW.store(window.id(), Ordering::SeqCst);
    let desktop = window.desktop();
    let finished = window.desktop();
    let hello = setup::hello(&places);
    let known_hosts = Box::new(files::watch(places.known_hosts));
    let dir = places.dir.clone();
    let broker = Broker::new(places.dir, records, known_hosts, hello, desktop, sys::SystemClock, sender.clone());
    let mut broker = setup::connect_phone(broker, &dir, sender.clone());
    let answer = broker.identities();
    let broker = std::thread::spawn(move || {
        broker.run(receiver);
        finished.finished();
    });
    pipe::start(name, answer, sender)?;
    // Only now: it is certain that no other keygate is writing the log.
    window.trim_log();
    update::cleanup_old_updates(&dir);
    eprintln!("keygate: serving {count} key(s) on \\\\.\\pipe\\{name}");
    if !tray {
        window.open();
    }
    window.run();
    MAIN_WINDOW.store(0, Ordering::SeqCst);
    let _ = broker.join();
    Ok(())
}

fn command(command: Command) -> Result<(), String> {
    if command == Command::SelftestHello {
        return setup::selftest();
    }
    if command == Command::Version {
        println!("{}", keygate_win::version::cli_line("keygate"));
        return Ok(());
    }
    if command == Command::CheckUpdate {
        let places = setup::places()?;
        let state = keygate_win::update::UpdateState::load(&places.dir);
        match update::check_update(state.channel)? {
            keygate_win::update::UpdateDecision::Available(m) => {
                println!("Update available: {} -> {} ({})", keygate_win::version::current(), m.version, m.release_url);
            }
            keygate_win::update::UpdateDecision::UpToDate { current, .. } => {
                println!("Keygate {current} is up to date.");
            }
            keygate_win::update::UpdateDecision::WaitingForStable { current, latest_stable } => {
                println!("Keygate {current} is ahead of latest Stable ({latest_stable}); waiting for Stable to catch up.");
            }
        }
        return Ok(());
    }
    if command == Command::Update {
        let places = setup::places()?;
        let state = keygate_win::update::UpdateState::load(&places.dir);
        match update::check_update(state.channel)? {
            keygate_win::update::UpdateDecision::Available(m) => {
                eprintln!("Downloading Keygate {} ...", m.version);
                let staged = update::download_update(&places.dir, &m)?;
                eprintln!("Verified SHA-256. Starting installer (UAC prompt will appear; vault will lock) ...");
                update::run_launch_update_helper(&staged, &m.sha512)?;
            }
            keygate_win::update::UpdateDecision::UpToDate { current, .. } => {
                println!("Keygate {current} is already up to date.");
            }
            keygate_win::update::UpdateDecision::WaitingForStable { current, latest_stable } => {
                println!("Keygate {current} is ahead of latest Stable ({latest_stable}); waiting for Stable to catch up.");
            }
        }
        return Ok(());
    }
    let places = setup::places()?;
    let known_hosts = std::fs::read_to_string(&places.known_hosts).unwrap_or_default();
    let hello = setup::hello(&places);
    let create = || setup::create_credential(&hello);
    let outside = Outside {
        dir: &places.dir,
        known_hosts: &known_hosts,
        hello: &hello,
        locked: &setup::locked,
        confirm: &confirm,
        create_credential: &create,
        wait: HELLO_WAIT,
    };
    let said = match command {
        Command::Run { pipe, tray } => return serve(&pipe, tray, places),
        Command::Import(args) => commands::import(&outside, read_key()?, &args)?,
        Command::List => commands::list(&places.dir)?,
        Command::Policy { key, changes } => commands::policy(&outside, &key, &changes)?,
        Command::SelftestHello
        | Command::PickKeyFile
        | Command::Version
        | Command::CheckUpdate
        | Command::Update
        | Command::OpenUrl(_)
        | Command::OpenNotices
        | Command::LaunchUpdate { .. } => unreachable!("handled above"),
    };
    println!("{}", said.trim_end());
    Ok(())
}

/// `windowed`: there is no console, so an error is shown in a box.
pub fn main(windowed: bool) -> std::process::ExitCode {
    let args: Vec<String> = std::env::args_os().skip(1).map(|a| a.to_string_lossy().into_owned()).collect();
    // Before anything else: these helpers only invoke Windows shell dialogs/ShellExecute, into which other programs'
    // shell extensions can load. They read no key and open no pipe.
    match cli::parse(&args) {
        Ok(Command::PickKeyFile) => return pick::run(),
        Ok(Command::OpenUrl(url)) => return update::run_open_url(&url),
        Ok(Command::OpenNotices) => return update::run_open_notices(),
        Ok(Command::LaunchUpdate { file, sha512 }) => return update::run_launch_update(&file, &sha512),
        _ => {}
    }
    let hardening_failed = harden::apply();
    for failed in &hardening_failed {
        eprintln!("keygate: could not apply {failed}");
    }
    if windowed && !hardening_failed.is_empty() {
        let why = format!("Keygate could not apply all process protections:\n\n{}", hardening_failed.join("\n"));
        let text = sys::wide(&why);
        // SAFETY: both strings are NUL-terminated and live through the call.
        unsafe { MessageBoxW(None, PCWSTR(text.as_ptr()), w!("Keygate"), MB_OK | MB_ICONWARNING | MB_SETFOREGROUND) };
    }
    // SAFETY: the handler is a function with the right signature that stays for the life of the process.
    let _ = unsafe { SetConsoleCtrlHandler(Some(on_console_end), true) };
    let parsed = if windowed && args.is_empty() {
        Ok(Command::Run { pipe: "openssh-ssh-agent".into(), tray: false })
    } else {
        cli::parse(&args)
    };
    let result = match parsed {
        Ok(parsed) => command(parsed),
        Err(why) => Err(format!("{why}\n\n{}", cli::USAGE)),
    };
    match result {
        Ok(()) => std::process::ExitCode::SUCCESS,
        Err(why) => {
            if windowed {
                let text = sys::wide(&why);
                // SAFETY: both strings are NUL-terminated and live through the call.
                unsafe { MessageBoxW(None, PCWSTR(text.as_ptr()), w!("Keygate"), MB_OK | MB_ICONWARNING | MB_SETFOREGROUND) };
            } else {
                eprintln!("keygate: {why}");
            }
            std::process::ExitCode::FAILURE
        }
    }
}
