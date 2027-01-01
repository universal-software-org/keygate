//! Linux CLI and SSH agent daemon for Keygate.
#![forbid(unsafe_code)]

use std::io::{IsTerminal, Read};
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::sync::Arc;
use std::sync::mpsc::{Sender, channel};

use keygate_host::bridge::{Bridge, Timing};
use keygate_host::broker::{Broker, Clock, MAX_KEY_TEXT, Msg};
use keygate_host::cli::{self, Command};
use keygate_host::commands::{self, HELLO_WAIT, Outside};
use keygate_host::files;
use keygate_linux::lock::SessionLock;
use keygate_linux::ui::LinuxDesktop;
use keygate_unix::child::Bridge as UnixBridge;
use keygate_unix::clock::UnixClock;
use keygate_unix::session::SessionStore;
use keygate_unix::socket::Server;
use zeroize::Zeroizing;

struct Places {
    dir: PathBuf,
    runtime_dir: PathBuf,
    known_hosts: PathBuf,
}

#[cfg(not(feature = "fake-hello"))]
mod setup {
    use super::*;
    use keygate_linux::fido2::Fido2Gate;
    use keygate_linux::lock::LogindLock;

    pub type TheHello = Fido2Gate;

    pub fn places() -> Result<Places, String> {
        let home = std::env::var_os("HOME").map(PathBuf::from).ok_or("HOME is not set")?;
        let data = std::env::var_os("XDG_DATA_HOME").map(PathBuf::from).unwrap_or_else(|| home.join(".local/share"));
        let runtime = std::env::var_os("XDG_RUNTIME_DIR").map(PathBuf::from).ok_or("XDG_RUNTIME_DIR is not set")?;
        Ok(Places { dir: data.join("keygate"), runtime_dir: runtime.join("keygate"), known_hosts: home.join(".ssh/known_hosts") })
    }

    pub fn hello(places: &Places) -> TheHello {
        Fido2Gate::new(places.dir.clone())
    }

    pub fn create_credential(hello: &TheHello) -> Result<(), String> {
        hello.create_credential()
    }

    pub fn lock(_places: &Places) -> Arc<dyn SessionLock> {
        Arc::new(LogindLock)
    }

    pub fn hook(_places: &Places) -> Option<keygate_linux::ui::EventHook> {
        Some(Arc::new(|line: &str| eprintln!("keygate: {line}")))
    }

    pub fn start_ui(_places: &Places, controller: keygate_linux::ui::Controller) {
        if std::io::stdin().is_terminal() {
            std::thread::spawn(move || {
                let mut line = String::new();
                while std::io::stdin().read_line(&mut line).is_ok_and(|n| n > 0) {
                    let trimmed = line.trim();
                    if trimmed.is_empty() {
                        line.clear();
                        continue;
                    }
                    if trimmed.eq_ignore_ascii_case("unlock") {
                        controller.unlock(keygate_core::machine::VaultTime::Hours4);
                    } else if trimmed.eq_ignore_ascii_case("lock") {
                        controller.lock_vault();
                    } else if let Some((id, choice)) = keygate_linux::ui::parse_decision(trimmed) {
                        if !controller.decide(id, choice) {
                            eprintln!("keygate: ignored (wait 500 ms or unknown request id)");
                        }
                    } else {
                        eprintln!("keygate: commands: unlock | lock | once <id> | window <id> <15m|1h|4h|8h|20h> | deny <id>");
                    }
                    line.clear();
                }
            });
        }
    }

    pub fn notify_desktop() -> bool {
        true
    }
}

#[cfg(feature = "fake-hello")]
mod setup {
    use super::*;
    use keygate_linux::fake::{FakeHello, FakeScreen, event_logger, start_fake_ui};

    pub type TheHello = FakeHello;

    pub fn places() -> Result<Places, String> {
        let dir = PathBuf::from(std::env::var_os("KEYGATE_TEST_DIR").ok_or("test build: KEYGATE_TEST_DIR is not set")?);
        Ok(Places { runtime_dir: dir.join("run"), known_hosts: dir.join("known_hosts"), dir })
    }

    pub fn hello(places: &Places) -> TheHello {
        FakeHello { dir: places.dir.clone() }
    }

    pub fn create_credential(_hello: &TheHello) -> Result<(), String> {
        Ok(())
    }

    pub fn lock(places: &Places) -> Arc<dyn SessionLock> {
        Arc::new(FakeScreen { dir: places.dir.clone() })
    }

    pub fn hook(places: &Places) -> Option<keygate_linux::ui::EventHook> {
        Some(event_logger(places.dir.clone()))
    }

    pub fn start_ui(places: &Places, controller: keygate_linux::ui::Controller) {
        start_fake_ui(places.dir.clone(), controller);
    }

    pub fn notify_desktop() -> bool {
        false
    }
}

fn connect_bridge<H, D, C>(broker: Broker<H, D, C>, dir: &Path, sender: Sender<Msg>) -> Broker<H, D, C>
where
    H: keygate_host::broker::Hello,
    D: keygate_host::broker::Desktop,
    C: keygate_host::broker::Clock,
{
    match UnixBridge::beside_this_program() {
        Ok(spawn) => broker.with_phone(Box::new(Bridge::start(spawn, dir.to_path_buf(), UnixClock, sender, Timing::default()))),
        Err(e) => {
            eprintln!("keygate: bridge not found beside executable: {e}");
            broker
        }
    }
}

fn read_stdin_key() -> Result<Zeroizing<String>, String> {
    if std::io::stdin().is_terminal() {
        return Err(
            "import reads the private key from stdin (redirect a file, e.g. keygate-linux import --comment work < id_ed25519)"
                .into(),
        );
    }
    let mut text = Zeroizing::new(String::new());
    let mut limited = std::io::stdin().take(MAX_KEY_TEXT + 1);
    limited.read_to_string(&mut text).map_err(|e| format!("could not read stdin: {e}"))?;
    if text.len() as u64 > MAX_KEY_TEXT {
        return Err("key text is too large".into());
    }
    Ok(text)
}

fn confirm_tty(prompt: &str) -> bool {
    if cfg!(feature = "fake-hello") {
        return true;
    }
    eprintln!("{prompt}\nType 'yes' to confirm:");
    let mut answer = String::new();
    let ok = match std::fs::File::open("/dev/tty") {
        Ok(tty) => std::io::BufRead::read_line(&mut std::io::BufReader::new(tty), &mut answer).is_ok(),
        Err(_) => std::io::stdin().read_line(&mut answer).is_ok(),
    };
    ok && answer.trim().eq_ignore_ascii_case("yes")
}

fn run_agent(places: &Places, socket_name: &str, cli_only: bool) -> Result<(), String> {
    files::purge_removed(&places.dir, UnixClock.wall());
    let (tx, rx) = channel::<Msg>();
    let lock = setup::lock(places);
    let (desktop, controller) = LinuxDesktop::new(tx.clone(), lock, setup::notify_desktop(), setup::hook(places));
    let desktop = keygate_linux::ui::attach_ui_runner(desktop, tx.clone(), cli_only, Arc::new(|| UnixClock.now()), "keygate");
    setup::start_ui(places, controller);

    let (records, bad) = files::load(&places.dir).map_err(|e| format!("could not load keys: {e}"))?;
    for why in bad {
        eprintln!("keygate-linux: skipped: {why}");
    }
    let kh_path = places.known_hosts.clone();
    let known_hosts = Box::new(move || std::fs::read_to_string(&kh_path).ok());
    let broker = Broker::new(places.dir.clone(), records, known_hosts, setup::hello(places), desktop, UnixClock, tx.clone());
    let identities = broker.identities();
    let mut broker = connect_bridge(broker, &places.dir, tx.clone());
    let sessions = Arc::new(SessionStore::default());

    let _server = Server::start(&places.runtime_dir, socket_name, identities, tx, sessions)
        .map_err(|e| format!("could not listen on {}/{socket_name}: {e}", places.runtime_dir.display()))?;
    eprintln!("keygate-linux listening on {}", places.runtime_dir.join(socket_name).display());
    broker.run(rx);
    Ok(())
}

fn main() -> ExitCode {
    if let Err(e) = keygate_unix::sys::harden() {
        eprintln!("keygate-linux: process hardening failed: {e}");
        return ExitCode::FAILURE;
    }
    let (args, cli_only) = keygate_linux::ui::strip_cli_flag(std::env::args().skip(1));
    let cmd = match cli::parse(&args) {
        Ok(Command::Version) => {
            println!("{}", keygate_host::version::cli_line("keygate-linux"));
            return ExitCode::SUCCESS;
        }
        Ok(c) => c,
        Err(e) => {
            eprintln!("{e}\n\n{}", cli::USAGE);
            return ExitCode::FAILURE;
        }
    };
    let places = match setup::places() {
        Ok(p) => p,
        Err(e) => {
            eprintln!("keygate-linux: {e}");
            return ExitCode::FAILURE;
        }
    };

    let result = match cmd {
        Command::Run { pipe, .. } => run_agent(&places, &pipe, cli_only).map(|()| String::new()),
        Command::List => commands::list(&places.dir),
        Command::Import(import_args) => {
            let hello = setup::hello(&places);
            let lock = setup::lock(&places);
            let known_hosts = std::fs::read_to_string(&places.known_hosts).unwrap_or_default();
            let outside = Outside {
                dir: &places.dir,
                known_hosts: &known_hosts,
                hello: &hello,
                locked: &|| lock.is_locked(),
                confirm: &confirm_tty,
                create_credential: &|| setup::create_credential(&hello),
                wait: HELLO_WAIT,
            };
            read_stdin_key().and_then(|key| commands::import(&outside, key, &import_args))
        }
        Command::Policy { key, changes } => {
            let hello = setup::hello(&places);
            let lock = setup::lock(&places);
            let known_hosts = std::fs::read_to_string(&places.known_hosts).unwrap_or_default();
            let outside = Outside {
                dir: &places.dir,
                known_hosts: &known_hosts,
                hello: &hello,
                locked: &|| lock.is_locked(),
                confirm: &confirm_tty,
                create_credential: &|| setup::create_credential(&hello),
                wait: HELLO_WAIT,
            };
            commands::policy(&outside, &key, &changes)
        }
        Command::SelftestHello => {
            let hello = setup::hello(&places);
            setup::create_credential(&hello).map(|()| "FIDO2 credential ready".into())
        }
        Command::PickKeyFile
        | Command::CheckUpdate
        | Command::Update
        | Command::OpenUrl(_)
        | Command::OpenNotices
        | Command::LaunchUpdate { .. } => Err("this command is Windows-only".into()),
        Command::Version => unreachable!("handled above"),
    };

    match result {
        Ok(out) => {
            if !out.is_empty() {
                println!("{out}");
            }
            ExitCode::SUCCESS
        }
        Err(e) => {
            eprintln!("keygate-linux: {e}");
            ExitCode::FAILURE
        }
    }
}
