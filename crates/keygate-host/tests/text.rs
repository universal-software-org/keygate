use keygate_core::machine::{VaultTime, WindowTime};
mod common;

use std::time::Duration;

use common::*;
use keygate_host::broker::ScanView;
use keygate_host::broker::*;
use keygate_host::files::Past;
use keygate_host::text::*;
use keygate_wire::ipc::Reach;

fn view() -> RowView {
    let mut rig = Rig::new();
    rig.sign(1, login(0, 0, 1), Some(tag(0, 1, WALL)));
    rig.world(|w| w.shown[0].clone())
}

#[test]
fn a_request_is_a_sentence() {
    let r = request(&view());
    assert_eq!(r.warning, None);
    assert!(r.who.starts_with("session 0 ["), "{}", r.who);
    assert_eq!((r.server.as_str(), r.key.as_str()), ("server0", "key 0"));
    assert_eq!(r.command, "ssh.exe host");
    assert_eq!(r.allow, Some("Allow for 1 hour".into()));
    let said = sentence(&view(), None);
    assert!(said.starts_with("session 0 ["), "{said}");
    assert!(said.contains("wants to log in to server0 with the key key 0."), "{said}");
    assert!(said.ends_with("Command, as the program reports it: ssh.exe host"), "{said}");
    assert!(sentence(&view(), Some(LOCKED_REQUEST)).ends_with(LOCKED_REQUEST));
    assert_eq!(covers(&view()), TIME_COVERS);
    assert_eq!(covers(&RowView { shared: true, ..view() }), SHARED_COVERS);
}

#[test]
fn warnings() {
    let unknown = RowView { server: Server::Unknown, session: None, window: None, ..view() };
    let r = request(&unknown);
    let (title, body) = r.warning.unwrap();
    assert_eq!(title, "Unknown server");
    assert!(body.contains("did not prove who it is") && body.contains("Deny it unless"), "{body}");
    assert_eq!(r.who, "An unknown program");
    assert_eq!(r.server, "a server Keygate doesn\u{2019}t know");
    assert_eq!(r.allow, None);
    let other = RowView { server: Server::NotPinned("evil".into()), ..view() };
    let r = request(&other);
    let (title, body) = r.warning.unwrap();
    assert_eq!(title, "Not the server for this key");
    assert!(body.contains("Deny it unless"), "{body}");
    assert_eq!(r.server, "evil");
    // No time for it, though the row would have one.
    assert!(other.window.is_some());
    assert_eq!(r.allow, None);
    assert!(sentence(&other, None).starts_with("Not the server for this key. "));
    let long = RowView { window: Some(WindowTime::Hours20), ..view() };
    assert_eq!(request(&long).allow, Some("Allow for 20 hours".into()));
}

#[test]
fn a_row_of_the_list() {
    let v = view();
    let row = listed(&v);
    assert_eq!((row.server.as_str(), row.key.as_str(), row.warning), ("server0", "key key 0", None));
    assert!(row.who.starts_with("session 0 ["));
    let unknown = RowView { server: Server::Unknown, session: None, ..v.clone() };
    let row = listed(&unknown);
    assert_eq!(
        (row.server.as_str(), row.who.as_str(), row.warning),
        ("Unknown server", "An unknown program", Some("Did not prove who it is"))
    );
    let other = RowView { server: Server::NotPinned("evil".into()), ..v };
    assert_eq!(listed(&other).warning, Some("Not the server for this key"));
}

#[test]
fn tray_rows_and_times() {
    let until = Duration::from_secs(5000);
    let row = WindowRow { session: "t [1]".into(), key: "k".into(), server: "tower".into(), until, shared: None };
    // The tray menu is short; "Allowed now" says the rest.
    assert_eq!(menu_row(&row, Duration::from_secs(1400)), "tower, 1 h left");
    assert_eq!(window_row(&row, Duration::from_secs(1400)), "t [1] \u{b7} key k \u{b7} 1 h left");
    assert_eq!(window_row(&row, Duration::from_secs(4990)), "t [1] \u{b7} key k \u{b7} 1 min left");
    assert_eq!(window_row(&row, Duration::from_secs(1)), "t [1] \u{b7} key k \u{b7} 1 h 24 min left");
    let shared = |times, sessions| WindowRow { shared: Some(Uses { times, sessions }), ..row.clone() };
    let at = Duration::from_secs(1400);
    assert_eq!(window_row(&shared(1, 1), at), "All sessions \u{b7} key k \u{b7} used once by 1 session \u{b7} 1 h left");
    assert_eq!(window_row(&shared(3, 2), at), "All sessions \u{b7} key k \u{b7} used 3 times by 2 sessions \u{b7} 1 h left");
    assert_eq!(utc(0), "1970-01-01T00:00:00Z");
    assert_eq!(utc(1_800_000_000), "2027-01-15T08:00:00Z");
    assert_eq!(utc(951_827_696), "2000-02-29T12:34:56Z");
}

#[test]
fn the_notification_of_a_time_that_started() {
    let row = |secs| WindowRow {
        session: "t [1]".into(),
        key: "GitHub".into(),
        server: "github.com".into(),
        until: Duration::from_secs(secs),
        shared: None,
    };
    let (title, body) = allowed_notice(&row(4 * 3600), Duration::from_millis(200));
    assert_eq!(title, "Allowed for 4 hours");
    assert_eq!(body, "github.com, by t [1], with the key GitHub");
    assert_eq!(allowed_notice(&row(900), Duration::ZERO).0, "Allowed for 15 min");
    // Cut short, for example by the vault locking: say what is left.
    assert_eq!(allowed_notice(&row(5000), Duration::ZERO).0, "Allowed for 1 h 24 min");
    let shared = WindowRow { shared: Some(Uses::default()), ..row(900) };
    assert_eq!(allowed_notice(&shared, Duration::ZERO).1, "github.com, for all sessions, with the key GitHub");
}

#[test]
fn countdown_and_what_a_row_is_called() {
    let ms = Duration::from_millis;
    assert_eq!(countdown(ms(100_000), ms(0)), "100 s");
    assert_eq!(countdown(ms(100_000), ms(98_001)), "2 s");
    assert_eq!(countdown(ms(100_000), ms(100_000)), "0 s");
    assert_eq!(countdown(ms(100_000), ms(200_000)), "0 s");
    let v = view();
    let name = row_name(&v, true);
    assert!(name.starts_with("ticked | server0 | key 0 | session 0 [") && name.ends_with("| ssh.exe host"), "{name}");
    let unknown = RowView { server: Server::Unknown, session: None, ..v };
    assert_eq!(row_name(&unknown, false), "unticked | Unknown server | key 0 | An unknown program | ssh.exe host");
}

#[test]
fn history_says_in_words_what_the_log_recorded() {
    for (recorded, shown) in [
        ("signed once", "Allowed once"),
        ("signed once, from the phone", "Allowed once, on the phone"),
        ("signed, new window", "Allowed for a time"),
        ("signed, new window, from the phone", "Allowed for a time, on the phone"),
        ("signed, open window", "Allowed by an earlier choice"),
        ("signed, shared window", "Allowed by a shared time"),
        ("denied", "Denied"),
        ("denied from the phone", "Denied on the phone"),
        ("no answer in time", "No answer in time"),
        ("client gone", "The program gave up"),
        ("locked", "Refused: locked"),
        ("refused: vault locked", "Refused: Keygate was locked"),
        ("refused: key not in the vault", "Refused: key not ready for the phone"),
        ("vault locked", "Keygate locked"),
        ("vault unlocked", "Keygate unlocked"),
        ("key created", "Key created"),
        ("something newer", "Something newer"),
    ] {
        assert_eq!(history_words(recorded), shown);
        assert!(!history_words(recorded).contains("window"), "{recorded}");
    }
}

#[test]
fn a_line_of_history() {
    let past = |key: &str, server: &str, session: &str, result: &str| Past {
        time: 0,
        key: key.into(),
        server: server.into(),
        session: session.into(),
        result: result.into(),
    };
    let line = history_line(&past("GitHub", "github.com", "fix [1]", "signed once"));
    assert_eq!(
        (line.title.as_str(), line.about.as_str(), line.outcome.as_str()),
        ("github.com", "fix [1] \u{b7} key GitHub", "Allowed once")
    );
    let line = history_line(&past("Home", "unknown", "none", "denied"));
    assert_eq!((line.title.as_str(), line.about.as_str()), ("Unknown server", "An unknown program \u{b7} key Home"));
    // What happened to a key, the phone or the vault has no server.
    let line = history_line(&past("laptop", "-", "-", "key created"));
    assert_eq!((line.title.as_str(), line.about.as_str(), line.outcome.as_str()), ("Key created", "laptop", ""));
    let line = history_line(&past("-", "-", "-", "vault locked"));
    assert_eq!((line.title.as_str(), line.about.as_str()), ("Keygate locked", ""));
}

#[test]
fn the_time_of_a_line_of_history() {
    assert_eq!(history_when("2027-01-15 09:12", "2027-01-15 18:00"), "9:12 AM");
    assert_eq!(history_when("2027-01-15 14:44", "2027-01-15 18:00"), "2:44 PM");
    assert_eq!(history_when("2027-01-14 09:12", "2027-01-15 18:00"), "2027-01-14 9:12 AM");
}

#[test]
fn twelve_hour_time_formats_am_pm() {
    assert_eq!(format_time_12h("00:05"), "12:05 AM");
    assert_eq!(format_time_12h("09:12"), "9:12 AM");
    assert_eq!(format_time_12h("12:00"), "12:00 PM");
    assert_eq!(format_time_12h("14:44"), "2:44 PM");
    assert_eq!(format_time_12h("23:59"), "11:59 PM");
    assert_eq!(format_time_12h("bad"), "bad");
}

fn server(name: &str) -> ServerView {
    ServerView { name: name.into(), fingerprint: "SHA256:s".into(), key: vec![1] }
}

#[test]
fn the_keys_list_in_words() {
    let day = |_| "2027-01-23 10:00".to_owned();
    let mut view = KeysView::default();
    assert_eq!(keys_listed(&view, day), NO_KEYS);
    view.keys.push(KeyView {
        key: [1; 32],
        name: "laptop".into(),
        fingerprint: "SHA256:k".into(),
        public_line: "ssh-ed25519 AAAA laptop".into(),
        servers: vec![server("tower"), server("faye")],
        time: WindowTime::Hours4,
        end_on_lock: false,
        shared: false,
    });
    view.removed.push(RemovedView { file: "f".into(), name: "old".into(), fingerprint: "SHA256:o".into(), until: 1 });
    assert_eq!(
        keys_listed(&view, day),
        "laptop | tower, faye \u{b7} 4 hours | SHA256:k\r\nRecently removed | old | Will be deleted on 2027-01-23"
    );
    view.keys[0].shared = true;
    assert_eq!(key_servers(&view.keys[0]), "tower, faye \u{b7} 4 hours \u{b7} shared");
    view.keys[0].servers.clear();
    assert_eq!(key_servers(&view.keys[0]), "No server \u{b7} can only be allowed once at a time");
}

fn vault() -> VaultView {
    VaultView { unlocked_until: None, time: VaultTime::Hours20, problem: None, phone: None }
}

fn phone() -> PhoneView {
    PhoneView { name: "Pixel".into(), missing: 0, notifications: true, warm_enabled: false, warm_until: None }
}

#[test]
fn the_vault_card() {
    let card = |v: &VaultView, until| (vault_title(until), vault_sub(v, until));
    assert_eq!(
        card(&vault(), None),
        ("Keygate is locked".into(), "Nothing is signed until you unlock it, and then you are still asked.".into())
    );
    assert_eq!(
        card(&vault(), Some("3 h 10 min")),
        ("Unlocked \u{00b7} 3 h 10 min left".into(), "Requests come to this PC".into())
    );
    let failed = VaultView { problem: Some("Windows Hello was cancelled.".into()), ..vault() };
    assert_eq!(card(&failed, None).1, "Windows Hello was cancelled.");
    let paired = VaultView { phone: Some(phone()), ..vault() };
    assert_eq!(card(&paired, Some("03:10")).1, "Requests also go to Pixel");
    assert_eq!(card(&paired, None).1, "Nothing is signed until you unlock it, and then you are still asked.");
}

#[test]
fn what_the_phone_page_says() {
    assert_eq!(missing_keys(0), None);
    assert_eq!(missing_keys(1).unwrap(), "1 key is not ready for the phone");
    assert_eq!(missing_keys(2).unwrap(), "2 keys are not ready for the phone");
}

#[test]
fn the_button_names_the_time_it_will_use() {
    let labels = VaultTime::ALL.map(|time| unlock_label(&VaultView { time, ..vault() }));
    assert_eq!(labels, ["Unlock for 1 hour", "Unlock for 4 hours", "Unlock for 8 hours", "Unlock for 20 hours"]);
    let open = VaultView { unlocked_until: Some(Duration::from_secs(9)), time: VaultTime::Hours4, ..vault() };
    assert_eq!(unlock_label(&open), "Refresh for 4 hours");
}

#[test]
fn the_notices() {
    let all = [
        Notice::VaultClosed,
        Notice::Morning,
        Notice::ClosesToday,
        Notice::NotInVault("key 0".into()),
        Notice::RefusedLocked("key 0".into()),
    ];
    for notice in all {
        let (title, body) = notice_text(&notice, &vault(), None);
        assert!(title.starts_with("Keygate") && !body.is_empty());
    }
    let open = VaultView { time: VaultTime::Hours20, ..vault() };
    let (title, body) = notice_text(&Notice::ClosesToday, &open, Some("17:43"));
    assert_eq!(title, "Keygate locks today at 17:43");
    assert_eq!(body, "Refresh it to keep it unlocked for another 20 hours.");
    assert!(notice_text(&Notice::NotInVault("key 0".into()), &vault(), None).1.contains("key 0"));
    let locked = notice_text(&Notice::RefusedLocked("key 0".into()), &vault(), None).1;
    assert!(locked.contains("key 0") && locked.contains("locked"), "{locked}");
}

#[test]
fn the_qr_page_says_what_is_missing_and_gives_the_one_command_to_run() {
    use keygate_wire::ipc::{NetHint, Transport};
    assert_eq!(scan_words(&ScanView::starting()), ("Starting the phone bridge...".into(), None));

    let ready = ScanView {
        qr: Some("code".into()),
        reach: Some(Reach::Ready),
        transports: vec![Transport::Lan, Transport::Tailscale],
        hints: vec![],
        manual_error: None,
    };
    let (text, run) = scan_words(&ready);
    assert!(text.contains("Listening on Local network + Tailscale") && text.contains("Scan") && run.is_none(), "{text}");

    let public_vpn = ScanView {
        qr: None,
        reach: Some(Reach::NeedsSetup),
        transports: vec![],
        hints: vec![NetHint::PublicVpn { if_index: 23 }],
        manual_error: None,
    };
    let (text, run) = scan_words(&public_vpn);
    assert!(text.contains("Public"), "{text}");
    assert_eq!(run.as_deref(), Some("Set-NetConnectionProfile -InterfaceIndex 23 -NetworkCategory Private"));

    let public_lan = ScanView { hints: vec![NetHint::PublicLan], ..public_vpn.clone() };
    let (text, run) = scan_words(&public_lan);
    assert!(
        text.contains("Public")
            && text.contains("Private")
            && text.contains("Change connection")
            && !text.contains("below")
            && run.is_none(),
        "{text}"
    );

    let domain_lan = ScanView { hints: vec![NetHint::DomainLan], ..public_vpn.clone() };
    let (text, run) = scan_words(&domain_lan);
    assert!(text.contains("Domain") && text.contains("Change connection") && !text.contains("below") && run.is_none(), "{text}");

    let bad_manual = ScanView {
        qr: None,
        reach: Some(Reach::ManualInvalid),
        transports: vec![],
        hints: vec![NetHint::ManualInvalid { line: 4 }],
        manual_error: None,
    };
    let (text, run) = scan_words(&bad_manual);
    assert!(text.contains("line 4") && text.contains("Change connection") && !text.contains("below") && run.is_none(), "{text}");

    let taken = ScanView { reach: Some(Reach::PortTaken), ..ScanView::starting() };
    let (text, run) = scan_words(&taken);
    assert!(text.contains("127.0.0.1:7390") && run.is_none(), "{text}");
}
