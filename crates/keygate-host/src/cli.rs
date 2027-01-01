//! The command line of keygate.exe.

use keygate_core::machine::WindowTime;

pub const DEFAULT_PIPE: &str = "keygate-test";

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ImportArgs {
    pub comment: String,
    pub time: WindowTime,
    pub hosts: Vec<String>,
    pub end_on_lock: bool,
    pub replace: bool,
}

/// What `policy` changes; `None` leaves it.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Changes {
    pub comment: Option<String>,
    pub time: Option<WindowTime>,
    pub hosts: Option<Vec<String>>,
    pub end_on_lock: Option<bool>,
    pub shared: Option<bool>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Command {
    /// `pipe` is the name after `\\.\pipe\`. `tray`: start hidden in the notification area instead of opening the window.
    Run {
        pipe: String,
        tray: bool,
    },
    Import(ImportArgs),
    List,
    Policy {
        key: String,
        changes: Changes,
    },
    SelftestHello,
    Version,
    CheckUpdate,
    Update,
    /// The system's file dialog, in a process of its own, for the import form.
    PickKeyFile,
    /// Opens an allowlisted Keygate HTTPS URL in the browser, in a process of its own.
    OpenUrl(String),
    /// Opens the bundled THIRD-PARTY-NOTICES.txt (or GitHub fallback), in a process of its own.
    OpenNotices,
    /// Verifies a staged installer under a locked file handle and launches it via UAC, in a process of its own.
    LaunchUpdate {
        file: String,
        sha512: String,
    },
}

pub const USAGE: &str = "\
keygate run [--pipe NAME] [--tray]
                                 serve the pipe (default keygate-test; the real one is openssh-ssh-agent)
keygate import --comment TEXT [--time TIME] [--host NAME]... [--end-on-lock] [--replace] < private-key
keygate list
keygate policy KEY [--comment TEXT] [--time TIME] [--host NAME]... [--no-hosts] [--end-on-lock yes|no] [--shared yes|no]
                                 KEY is a comment or a SHA256: fingerprint; TIME, for the approval
                                 button, is 15m, 1h (default), 4h, 8h or 20h
keygate check-update             check whether a newer Keygate release is available
keygate update                   download, verify, and install the latest Keygate release
keygate --version | -V           print the Keygate version
keygate selftest-hello           checks Windows Hello with a throwaway credential (you must be there)
keygate pick-key-file            (internal) shows the open dialog and prints the chosen path";

/// Only official Keygate GitHub URLs may be opened by `open-url`.
pub const REPO_URL: &str = "https://github.com/universal-software-org/keygate";

pub fn is_allowed_url(url: &str) -> bool {
    if url == REPO_URL {
        return true;
    }
    let Some(rest) = url.strip_prefix(REPO_URL) else {
        return false;
    };
    rest.starts_with('/')
        && !rest.contains("..")
        && !rest.contains('%')
        && !rest.contains('\\')
        && !url.chars().any(|c| c.is_whitespace() || c.is_control())
}

pub fn parse(args: &[String]) -> Result<Command, String> {
    let mut args = args.iter().map(String::as_str);
    match args.next() {
        Some("run") => {
            let mut pipe = DEFAULT_PIPE;
            let mut tray = false;
            while let Some(arg) = args.next() {
                match arg {
                    "--pipe" => pipe = value(arg, args.next())?,
                    "--tray" => tray = true,
                    _ => return Err(unknown(arg)),
                }
            }
            let plain = !pipe.is_empty() && pipe.len() <= 100 && !pipe.contains(['\\', '/']) && !pipe.starts_with('-');
            if !plain {
                return Err("--pipe takes a name, without \\\\.\\pipe\\".into());
            }
            Ok(Command::Run { pipe: pipe.into(), tray })
        }
        Some("import") => {
            let mut comment = None;
            let mut import =
                ImportArgs { comment: String::new(), time: WindowTime::Hour, hosts: vec![], end_on_lock: false, replace: false };
            while let Some(arg) = args.next() {
                match arg {
                    "--comment" => comment = Some(value(arg, args.next())?.into()),
                    "--time" => import.time = parse_time(value(arg, args.next())?)?,
                    "--host" => import.hosts.push(value(arg, args.next())?.into()),
                    "--end-on-lock" => import.end_on_lock = true,
                    "--replace" => import.replace = true,
                    _ => return Err(unknown(arg)),
                }
            }
            import.comment = comment.ok_or("import needs --comment")?;
            Ok(Command::Import(import))
        }
        Some("policy") => {
            let key = args.next().filter(|k| !k.starts_with("--")).ok_or("policy needs a key")?.to_owned();
            let mut changes = Changes::default();
            let (mut hosts, mut no_hosts) = (vec![], false);
            while let Some(arg) = args.next() {
                match arg {
                    "--comment" => changes.comment = Some(value(arg, args.next())?.into()),
                    "--time" => changes.time = Some(parse_time(value(arg, args.next())?)?),
                    "--host" => hosts.push(value(arg, args.next())?.to_owned()),
                    "--no-hosts" => no_hosts = true,
                    "--end-on-lock" => changes.end_on_lock = Some(yes_no(arg, args.next())?),
                    "--shared" => changes.shared = Some(yes_no(arg, args.next())?),
                    _ => return Err(unknown(arg)),
                }
            }
            if no_hosts && !hosts.is_empty() {
                return Err("--host and --no-hosts exclude each other".into());
            }
            changes.hosts = (no_hosts || !hosts.is_empty()).then_some(hosts);
            if changes == Changes::default() {
                return Err("policy needs something to change".into());
            }
            Ok(Command::Policy { key, changes })
        }
        Some(
            name
            @ ("list" | "selftest-hello" | "pick-key-file" | "--version" | "-V" | "check-update" | "update" | "open-notices"),
        ) => match args.next() {
            Some(arg) => Err(unknown(arg)),
            None if name == "list" => Ok(Command::List),
            None if name == "selftest-hello" => Ok(Command::SelftestHello),
            None if name == "pick-key-file" => Ok(Command::PickKeyFile),
            None if name == "--version" || name == "-V" => Ok(Command::Version),
            None if name == "check-update" => Ok(Command::CheckUpdate),
            None if name == "update" => Ok(Command::Update),
            None => Ok(Command::OpenNotices),
        },
        Some("open-url") => {
            let url = value("open-url", args.next())?;
            if let Some(extra) = args.next() {
                return Err(unknown(extra));
            }
            if !is_allowed_url(url) {
                return Err("open-url only allows official Keygate GitHub URLs".into());
            }
            Ok(Command::OpenUrl(url.into()))
        }
        Some("launch-update") => {
            let mut file = None;
            let mut sha512 = None;
            while let Some(arg) = args.next() {
                match arg {
                    "--file" => file = Some(value(arg, args.next())?.to_owned()),
                    "--sha512" => sha512 = Some(value(arg, args.next())?.to_ascii_lowercase()),
                    _ => return Err(unknown(arg)),
                }
            }
            let file = file.ok_or("launch-update needs --file")?;
            let sha512 = sha512.ok_or("launch-update needs --sha512")?;
            if sha512.len() != 128 || !sha512.bytes().all(|b| b.is_ascii_hexdigit()) {
                return Err("--sha512 must be 128 hex characters".into());
            }
            Ok(Command::LaunchUpdate { file, sha512 })
        }
        Some(other) => Err(unknown(other)),
        None => Err("no command".into()),
    }
}

fn yes_no(arg: &str, next: Option<&str>) -> Result<bool, String> {
    match value(arg, next)? {
        "yes" => Ok(true),
        "no" => Ok(false),
        other => Err(format!("{arg} takes yes or no, not {other}")),
    }
}

fn unknown(arg: &str) -> String {
    format!("unknown argument: {arg}")
}

fn value<'a>(option: &str, next: Option<&'a str>) -> Result<&'a str, String> {
    next.ok_or_else(|| format!("{option} needs a value"))
}

fn parse_time(text: &str) -> Result<WindowTime, String> {
    match text {
        "15m" => Ok(WindowTime::Minutes15),
        "1h" => Ok(WindowTime::Hour),
        "4h" => Ok(WindowTime::Hours4),
        "8h" => Ok(WindowTime::Hours8),
        "20h" => Ok(WindowTime::Hours20),
        other => Err(format!("--time takes 15m, 1h, 4h, 8h or 20h, not {other}")),
    }
}
