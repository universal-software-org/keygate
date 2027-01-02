//! The words in the prompt, the tray and the log.

use std::time::Duration;

use keygate_core::machine::{VaultTime, WindowTime};

use keygate_wire::ipc::{NetHint, Reach, Transport};

use crate::broker::{KeyView, KeysView, Notice, RowView, ScanView, Server, VaultView, WindowRow};
use crate::files::Past;

/// A request, as the prompt says it: who wants to log in to SERVER with the key KEY, then the command.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Request {
    /// The title and the sentence of the red box on top. With it, no time is offered and "Deny" is the main button.
    pub warning: Option<(&'static str, &'static str)>,
    /// The session, by the name it chose itself and the start of its key.
    pub who: String,
    pub server: String,
    pub key: String,
    pub command: String,
    /// The label of the time button, if there is one.
    pub allow: Option<String>,
}

pub const WANTS: &str = "wants to log in to";
pub const WITH_KEY: &str = "with the key";
pub const COMMAND_LABEL: &str = "Command, as the program reports it";
pub const LOCKED_REQUEST: &str = "Keygate is locked. Unlock it first, then decide: unlocking alone allows nothing.";
/// Under a request that can be allowed for a time.
pub const TIME_COVERS: &str = "Allowing for a time covers every login by this session to this server with this key.";
pub const SHARED_COVERS: &str =
    "This key is shared: allowing for a time covers every session on this PC that logs in to this server with this key.";
/// Why a key without a pinned server cannot be shared.
pub const NOT_SHARED: &str = "Needs a server: without one, this key is only ever allowed once.";
/// Who a shared key's window is for, and its badge.
pub const ALL_SESSIONS: &str = "All sessions";
pub const WAITING_HELLO: &str = "Waiting for Windows Hello";
const NO_SESSION: &str = "An unknown program";
const UNKNOWN: &str = "Unknown server";
const NOT_PINNED: &str = "Not the server for this key";

/// A window time, on buttons and in menus.
pub fn time_label(time: WindowTime) -> &'static str {
    match time {
        WindowTime::Minutes15 => "15 min",
        WindowTime::Hour => "1 hour",
        WindowTime::Hours4 => "4 hours",
        WindowTime::Hours8 => "8 hours",
        WindowTime::Hours20 => "20 hours",
    }
}

pub fn allow_label(time: WindowTime) -> String {
    format!("Allow for {}", time_label(time))
}

fn who(view: &RowView) -> String {
    view.session.clone().unwrap_or_else(|| NO_SESSION.into())
}

pub fn request(view: &RowView) -> Request {
    let (warning, server) = match &view.server {
        Server::Pinned(name) => (None, name.clone()),
        Server::NotPinned(name) => (
            Some((NOT_PINNED, "This key is not meant for this server. Deny it unless you expected exactly this login.")),
            name.clone(),
        ),
        Server::Unknown => (
            Some((UNKNOWN, "This server did not prove who it is. Deny it unless you expected exactly this login.")),
            "a server Keygate doesn\u{2019}t know".into(),
        ),
    };
    Request {
        // No time where it could not be opened, whatever the row says.
        allow: view.window.filter(|_| warning.is_none()).map(allow_label),
        warning,
        who: who(view),
        server,
        key: view.key.clone(),
        command: view.command.clone(),
    }
}

/// What a time allowed for the request covers.
pub fn covers(view: &RowView) -> &'static str {
    if view.shared { SHARED_COVERS } else { TIME_COVERS }
}

/// The request in one piece, for screen readers and for tests. `also`: what is said under the command.
pub fn sentence(view: &RowView, also: Option<&str>) -> String {
    let r = request(view);
    let warning = r.warning.map(|(title, body)| format!("{title}. {body} ")).unwrap_or_default();
    let mut said = format!("{warning}{} {WANTS} {} {WITH_KEY} {}. {COMMAND_LABEL}: {}", r.who, r.server, r.key, r.command);
    if let Some(also) = also {
        said.push_str(&format!(" {also}"));
    }
    said
}

/// A row of the list: the server first, then who and with which key.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Listed {
    pub server: String,
    pub who: String,
    pub key: String,
    pub command: String,
    /// In red.
    pub warning: Option<&'static str>,
}

pub fn listed(view: &RowView) -> Listed {
    let (server, warning) = match &view.server {
        Server::Pinned(name) => (name.clone(), None),
        Server::NotPinned(name) => (name.clone(), Some(NOT_PINNED)),
        Server::Unknown => (UNKNOWN.into(), Some("Did not prove who it is")),
    };
    Listed { server, who: who(view), key: format!("key {}", view.key), command: view.command.clone(), warning }
}

/// The seconds a row still waits.
pub fn countdown(until: Duration, now: Duration) -> String {
    format!("{} s", until.saturating_sub(now).as_millis().div_ceil(1000))
}

/// What a row of the list is called, for screen readers and for tests.
pub fn row_name(view: &RowView, ticked: bool) -> String {
    let server = match &view.server {
        Server::Pinned(name) => name.clone(),
        Server::NotPinned(name) => format!("{NOT_PINNED} | {name}"),
        Server::Unknown => UNKNOWN.into(),
    };
    let ticked = if ticked { "ticked" } else { "unticked" };
    format!("{ticked} | {server} | {} | {} | {}", view.key, who(view), view.command)
}

/// How long a time still lasts.
pub fn time_left(until: Duration, now: Duration) -> String {
    let minutes = until.saturating_sub(now).as_secs().div_ceil(60);
    match (minutes / 60, minutes % 60) {
        (0, m) => format!("{m} min"),
        (h, 0) => format!("{h} h"),
        (h, m) => format!("{h} h {m} min"),
    }
}

/// What is allowed now, in the tray menu.
pub fn menu_row(row: &WindowRow, now: Duration) -> String {
    format!("{}, {} left", row.server, time_left(row.until, now))
}

/// The second line of an entry of "Allowed now", under the server.
pub fn window_row(row: &WindowRow, now: Duration) -> String {
    let left = time_left(row.until, now);
    let Some(uses) = row.shared else { return format!("{} \u{b7} key {} \u{b7} {left} left", row.session, row.key) };
    let times = if uses.times == 1 { "once".into() } else { format!("{} times", uses.times) };
    let sessions = if uses.sessions == 1 { "session" } else { "sessions" };
    format!("{ALL_SESSIONS} \u{b7} key {} \u{b7} used {times} by {} {sessions} \u{b7} {left} left", row.key, uses.sessions)
}

/// The notification when a time starts.
pub fn allowed_notice(row: &WindowRow, now: Duration) -> (String, String) {
    let minutes = row.until.saturating_sub(now).as_secs().div_ceil(60);
    let lasts = |t: WindowTime| match t {
        WindowTime::Minutes15 => 15,
        WindowTime::Hour => 60,
        WindowTime::Hours4 => 240,
        WindowTime::Hours8 => 480,
        WindowTime::Hours20 => 1200,
    };
    let known = WindowTime::ALL.into_iter().find(|&t| lasts(t) == minutes);
    let long = known.map_or_else(|| time_left(row.until, now), |t| time_label(t).into());
    let by = if row.shared.is_some() { "for all sessions".into() } else { format!("by {}", row.session) };
    (format!("Allowed for {long}"), format!("{}, {by}, with the key {}", row.server, row.key))
}

/// What a log line's result is called. The log keeps its own words, so that old entries read the same.
pub fn history_words(result: &str) -> String {
    let known = match result {
        "signed once" => "Allowed once",
        "signed once, from the phone" => "Allowed once, on the phone",
        "signed, new window" => "Allowed for a time",
        "signed, new window, from the phone" => "Allowed for a time, on the phone",
        "signed, open window" => "Allowed by an earlier choice",
        "signed, shared window" => "Allowed by a shared time",
        "denied" => "Denied",
        "denied from the phone" => "Denied on the phone",
        "client gone" => "The program gave up",
        "locked" => "Refused: locked",
        "refused: vault locked" => "Refused: Keygate was locked",
        "refused: key not in the vault" => "Refused: key not ready for the phone",
        "vault locked" => "Keygate locked",
        "vault unlocked" => "Keygate unlocked",
        other => {
            let mut chars = other.chars();
            return chars.next().map(|c| c.to_uppercase().collect::<String>() + chars.as_str()).unwrap_or_default();
        }
    };
    known.into()
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct HistoryLine {
    pub title: String,
    pub about: String,
    /// Empty where the title says it.
    pub outcome: String,
}

pub fn history_line(past: &Past) -> HistoryLine {
    let outcome = history_words(&past.result);
    // What happened to a key, the phone or the vault has no server.
    if past.server == "-" {
        let about = if past.key == "-" { String::new() } else { past.key.clone() };
        return HistoryLine { title: outcome, about, outcome: String::new() };
    }
    let title = if past.server == "unknown" { UNKNOWN.into() } else { past.server.clone() };
    let session = if past.session == "none" { NO_SESSION.into() } else { past.session.clone() };
    HistoryLine { title, about: format!("{session} \u{b7} key {}", past.key), outcome }
}

/// Format a 24-hour `HH:MM` clock time as 12-hour `H:MM AM/PM`.
pub fn format_time_12h(hhmm: &str) -> String {
    let Some((h, m)) = hhmm.split_once(':') else {
        return hhmm.into();
    };
    let (Ok(hour), Ok(min)) = (h.parse::<u8>(), m.parse::<u8>()) else {
        return hhmm.into();
    };
    if hour > 23 || min > 59 {
        return hhmm.into();
    }
    let (hour12, suffix) = match hour {
        0 => (12, "AM"),
        1..=11 => (hour, "AM"),
        12 => (12, "PM"),
        _ => (hour - 12, "PM"),
    };
    format!("{hour12}:{min:02} {suffix}")
}

/// The time of day, and the day too if it is not today. Both arguments are `YYYY-MM-DD HH:MM` of this PC.
pub fn history_when(then: &str, now: &str) -> String {
    match (then.split_once(' '), now.split_once(' ')) {
        (Some((day, time)), Some((today, _))) if day == today => format_time_12h(time),
        (Some((day, time)), _) => format!("{day} {}", format_time_12h(time)),
        _ => then.into(),
    }
}

/// `YYYY-MM-DDTHH:MM:SSZ`
pub fn utc(unix: u64) -> String {
    let (days, second) = (unix / 86400, unix % 86400);
    // Howard Hinnant's days-to-civil, for dates from 1970.
    let z = days + 719_468;
    let era = z / 146_097;
    let doe = z - era * 146_097;
    let yoe = (doe - doe / 1460 + doe / 36524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let day = doy - (153 * mp + 2) / 5 + 1;
    let month = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = yoe + era * 400 + u64::from(month <= 2);
    format!("{year:04}-{month:02}-{day:02}T{:02}:{:02}:{:02}Z", second / 3600, second / 60 % 60, second % 60)
}

/// The reverse of [`utc`], for its exact form only.
pub fn parse_utc(text: &str) -> Option<u64> {
    let bytes = text.as_bytes();
    let shape = b"0000-00-00T00:00:00Z";
    let fits = |(b, s): (&u8, &u8)| if *s == b'0' { b.is_ascii_digit() } else { b == s };
    if bytes.len() != shape.len() || !bytes.iter().zip(shape).all(fits) {
        return None;
    }
    let number = |from: usize, to: usize| bytes[from..to].iter().fold(0u64, |n, b| n * 10 + u64::from(b - b'0'));
    let (year, month, day) = (number(0, 4), number(5, 7), number(8, 10));
    let (hour, minute, second) = (number(11, 13), number(14, 16), number(17, 19));
    if year < 1970 || !(1..=12).contains(&month) || day < 1 || hour > 23 || minute > 59 || second > 59 {
        return None;
    }
    // Howard Hinnant's days-from-civil.
    let y = year - u64::from(month <= 2);
    let (era, yoe) = (y / 400, y % 400);
    let doy = (153 * ((month + 9) % 12) + 2) / 5 + day - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    let unix = (era * 146_097 + doe - 719_468) * 86400 + hour * 3600 + minute * 60 + second;
    // A day that the month does not have comes out as another date.
    (utc(unix) == text).then_some(unix)
}

/// A time the vault can be unlocked for.
pub fn vault_time(time: VaultTime) -> &'static str {
    match time {
        VaultTime::Hour => "1 hour",
        VaultTime::Hours4 => "4 hours",
        VaultTime::Hours8 => "8 hours",
        VaultTime::Hours20 => "20 hours",
    }
}

/// The button that unlocks or refreshes, naming the time it will use.
pub fn unlock_label(view: &VaultView) -> String {
    let what = if view.unlocked_until.is_some() { "Refresh" } else { "Unlock" };
    format!("{what} for {}", vault_time(view.time))
}

/// The first line of the vault's card. `left`: how long the unlocked vault remains open (e.g. `"4 h"`).
pub fn vault_title(left: Option<&str>) -> String {
    match left {
        None => "Keygate is locked".into(),
        Some(left) => format!("Unlocked \u{00b7} {left} left"),
    }
}

/// The second line: where requests go, or what went wrong.
pub fn vault_sub(view: &VaultView, until: Option<&str>) -> String {
    if let Some(problem) = &view.problem {
        return problem.clone();
    }
    match (until, &view.phone) {
        (None, _) => "Nothing is signed until you unlock it, and then you are still asked.".into(),
        (Some(_), Some(phone)) => format!("Requests also go to {}", phone.name),
        (Some(_), None) => "Requests come to this PC".into(),
    }
}

/// Keys that the phone cannot use before the next Unlock or Refresh.
pub fn missing_keys(missing: usize) -> Option<String> {
    match missing {
        0 => None,
        1 => Some("1 key is not ready for the phone".into()),
        n => Some(format!("{n} keys are not ready for the phone")),
    }
}

fn transport_summary(transports: &[Transport]) -> String {
    let mut parts: Vec<&'static str> = Vec::new();
    for &t in transports {
        let label = match t {
            Transport::Lan => "Local network",
            Transport::Tailscale => "Tailscale",
            Transport::Vpn => "VPN",
            Transport::Mdns => continue, // implied by Local network
            Transport::Manual => "Custom address",
        };
        if !parts.contains(&label) {
            parts.push(label);
        }
    }
    if parts.is_empty() { "Local network".into() } else { parts.join(" + ") }
}

/// What the QR code's page says, and an optional copyable PowerShell command if a VPN adapter is set to Public.
pub fn scan_words(view: &ScanView) -> (String, Option<String>) {
    let port = keygate_wire::PORT;
    let public_vpn_cmd = view.hints.iter().find_map(|h| match h {
        NetHint::PublicVpn { if_index } => {
            Some(format!("Set-NetConnectionProfile -InterfaceIndex {if_index} -NetworkCategory Private"))
        }
        _ => None,
    });
    let (mut text, cmd) = match view.reach {
        None => ("Starting the phone bridge...".into(), None),
        Some(Reach::Ready) => {
            let via = transport_summary(&view.transports);
            let mut text =
                format!("Listening on {via}. Scan this code with the Keygate app on your phone. It works for two minutes.");
            if view.hints.contains(&NetHint::EndpointsTruncated) {
                text.push_str(" (Some extra interfaces were omitted; max 4 endpoints.)");
            }
            if public_vpn_cmd.is_some() {
                text.push_str(" A VPN adapter is marked Public in Windows; to include it, run in an admin PowerShell:");
            }
            (text, public_vpn_cmd)
        }
        Some(Reach::NeedsSetup) => {
            if let Some(cmd) = public_vpn_cmd {
                (
                    "Your VPN adapter is set to Public in Windows, so Windows Firewall blocks it. Run this in an admin PowerShell, then scan the code:".into(),
                    Some(cmd),
                )
            } else if view.hints.contains(&NetHint::PublicLan) {
                (
                    "Your Wi-Fi or Ethernet network is set to Public in Windows. Switch your home network to Private in Windows Settings, connect a private VPN, or click Change connection to enter a custom address.".into(),
                    None,
                )
            } else if view.hints.contains(&NetHint::DomainLan) {
                (
                    "This PC is on a Domain (work) network, which Keygate blocks by default. Connect a private VPN or click Change connection to enter a custom address.".into(),
                    None,
                )
            } else if view.hints.contains(&NetHint::TailscaleConflict) {
                (
                    format!(
                        "Tailscale serve on port {port} is forwarding elsewhere or terminating TLS. Remove that serve rule, use a Private LAN, or click Change connection to enter a custom address."
                    ),
                    None,
                )
            } else {
                (
                    "No Private local network or VPN found. Connect to a Private Wi-Fi/Ethernet network, start a VPN, or click Change connection to enter a custom address.".into(),
                    None,
                )
            }
        }
        Some(Reach::ManualInvalid) => {
            let line = view.hints.iter().find_map(|h| match h {
                NetHint::ManualInvalid { line } if *line > 0 => Some(*line),
                _ => None,
            });
            let msg = match line {
                Some(n) => format!("endpoints.txt has an invalid entry on line {n}. Click Change connection to enter a valid custom address or switch to Automatic."),
                None => "endpoints.txt could not be read or has no valid endpoints. Click Change connection to enter a valid custom address or switch to Automatic.".into(),
            };
            (msg, None)
        }
        Some(Reach::PortTaken) => {
            (format!("Another program listens on 127.0.0.1:{port}. Close it; the code appears then."), None)
        }
    };
    if let Some(err) = &view.manual_error {
        text = format!("{err}\n{text}");
    }
    (text, cmd)
}

/// The title and the text of a tray notification. `until`: when the vault locks, on this PC's clock.
pub fn notice_text(notice: &Notice, vault: &VaultView, until: Option<&str>) -> (String, String) {
    let (title, body) = match notice {
        Notice::VaultClosed => ("Keygate is locked".into(), "Open Keygate to unlock it again.".into()),
        Notice::Morning => ("Keygate is locked".into(), "Open Keygate to unlock it for the day.".into()),
        Notice::ClosesToday => (
            until.map_or_else(|| "Keygate locks today".into(), |at| format!("Keygate locks today at {at}")),
            format!("Refresh it to keep it unlocked for another {}.", vault_time(vault.time)),
        ),
        Notice::NotInVault(key) => ("Keygate refused a request".into(), format!("{key} is not ready for the phone.")),
        Notice::RefusedLocked(key) => ("Keygate refused a request".into(), format!("Keygate was locked, so {key} did not sign.")),
    };
    (title, body)
}

/// Shown on the Keys page when there is nothing to list.
pub const NO_KEYS: &str = "No keys yet. Make a new one or import one.";

/// The servers of a key, and the time its approval button offers.
pub fn key_servers(key: &KeyView) -> String {
    let names: Vec<&str> = key.servers.iter().map(|s| s.name.as_str()).collect();
    let shared = if key.shared { " \u{b7} shared" } else { "" };
    match names.is_empty() {
        true => "No server \u{b7} can only be allowed once at a time".into(),
        false => format!("{} \u{b7} {}{shared}", names.join(", "), time_label(key.time)),
    }
}

/// `day`: a date and time of this PC, `YYYY-MM-DD HH:MM`.
pub fn deleted_on(day: &str) -> String {
    format!("Will be deleted on {}", day.split(' ').next().unwrap_or_default())
}

/// The Keys page as text, for screen readers and tests. `local` writes a Unix time on this PC's clock.
pub fn keys_listed(view: &KeysView, local: impl Fn(u64) -> String) -> String {
    let keys = view.keys.iter().map(|k| format!("{} | {} | {}", k.name, key_servers(k), k.fingerprint));
    let removed = view.removed.iter().map(|r| format!("Recently removed | {} | {}", r.name, deleted_on(&local(r.until))));
    let lines: Vec<String> = keys.chain(removed).collect();
    match lines.is_empty() {
        true => NO_KEYS.into(),
        false => lines.join("\r\n"),
    }
}
