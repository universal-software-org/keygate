//! The log as History reads it, and how long it is kept.
use std::fs;
use std::path::PathBuf;

use keygate_host::broker::LogEntry;
use keygate_host::files::*;
use keygate_host::text::{parse_utc, utc};

const NOW: u64 = 1_800_000_000;
const DAY: u64 = 86_400;

fn dir(name: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!("keygate-history-{name}-{}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap();
    dir
}

fn line(at: u64, key: &str) -> String {
    format!("{}\t{key}\ttower\tt [00]\tsigned once\n", utc(at))
}

fn keys(dir: &std::path::Path) -> Vec<String> {
    history(dir, NOW).into_iter().map(|p| p.key).collect()
}

#[test]
fn times_parse_back() {
    for at in [0, 951_827_696, NOW, NOW + 59] {
        assert_eq!(parse_utc(&utc(at)), Some(at));
    }
    for bad in [
        "",
        "2027-01-15 08:00:00Z",
        "2027-13-15T08:00:00Z",
        "2027-02-30T08:00:00Z",
        "2027-01-15T24:00:00Z",
        "x027-01-15T08:00:00Z",
    ] {
        assert_eq!(parse_utc(bad), None, "{bad}");
    }
}

#[test]
fn newest_first_from_both_files() {
    let d = dir("order");
    assert!(history(&d, NOW).is_empty());
    fs::write(d.join("log.old.txt"), line(NOW - 30, "a") + &line(NOW - 20, "b")).unwrap();
    fs::write(d.join("log.txt"), line(NOW - 10, "c") + "junk\nnot a time\tx\ty\tz\tw\n" + &line(NOW, "d")).unwrap();
    assert_eq!(keys(&d), ["d", "c", "b", "a"]);
    let first = &history(&d, NOW)[0];
    assert_eq!(
        (first.time, first.server.as_str(), first.session.as_str(), first.result.as_str()),
        (NOW, "tower", "t [00]", "signed once")
    );
}

#[test]
fn an_entry_has_no_command() {
    let d = dir("command");
    let entry = LogEntry { key: "k".into(), server: "tower".into(), session: "none".into(), result: "denied" };
    append_log(&d, &utc(NOW), &entry).unwrap();
    assert_eq!(fs::read_to_string(d.join("log.txt")).unwrap().split('\t').count(), 5);
}

#[test]
fn ninety_days_and_unreadable_lines_stay() {
    let d = dir("trim");
    let old = line(NOW - KEEP - 1, "old");
    let edge = line(NOW - KEEP, "edge");
    fs::write(d.join("log.old.txt"), old.clone() + "no time here\n" + &edge).unwrap();
    fs::write(d.join("log.txt"), old.clone() + &line(NOW, "new")).unwrap();
    assert_eq!(keys(&d), ["new", "edge"], "too old ones are not shown even before trimming");
    trim_log(&d, NOW).unwrap();
    assert_eq!(fs::read_to_string(d.join("log.old.txt")).unwrap(), "no time here\n".to_owned() + &edge);
    assert_eq!(fs::read_to_string(d.join("log.txt")).unwrap(), line(NOW, "new"));
    assert_eq!(KEEP, 90 * DAY);
    assert_eq!(fs::read_dir(&d).unwrap().count(), 2, "no temporary file left");
}

#[test]
fn nothing_to_trim_is_fine() {
    let d = dir("none");
    trim_log(&d, NOW).unwrap();
    trim_log(&d.join("missing"), NOW).unwrap();
    assert_eq!(fs::read_dir(&d).unwrap().count(), 0);
}

#[test]
fn a_failed_trim_leaves_the_file() {
    let d = dir("fail");
    let text = line(NOW - 100 * DAY, "old") + &line(NOW, "new");
    fs::write(d.join("log.txt"), &text).unwrap();
    // A folder where the temporary file would go.
    fs::create_dir(d.join(format!("log.txt.tmp{}", std::process::id()))).unwrap();
    assert!(trim_log(&d, NOW).is_err());
    assert_eq!(fs::read_to_string(d.join("log.txt")).unwrap(), text);
}

#[test]
fn what_is_read_is_bounded() {
    let d = dir("big");
    // A file that is larger than keygate ever makes: its end is shown, and it is not rewritten.
    let one = line(NOW - 100 * DAY, "old");
    let big = one.repeat(MAX_LOG as usize / one.len() + 100) + &line(NOW, "new");
    fs::write(d.join("log.txt"), &big).unwrap();
    assert_eq!(keys(&d), ["new"]);
    trim_log(&d, NOW).unwrap();
    assert_eq!(fs::metadata(d.join("log.txt")).unwrap().len(), big.len() as u64);
    assert_eq!(MAX_LOG, 5 * 1024 * 1024);
}

#[test]
fn trimmed_at_start_and_then_daily() {
    let d = dir("daily");
    let mut log = LogKeeper::new(d.clone());
    let fill = || fs::write(d.join("log.txt"), line(NOW - 100 * DAY, "old")).unwrap();
    let size = || fs::metadata(d.join("log.txt")).unwrap().len();
    fill();
    log.trim_if_due(NOW);
    assert_eq!(size(), 0);
    fill();
    log.trim_if_due(NOW + DAY - 1);
    assert!(size() > 0);
    log.trim_if_due(NOW + DAY);
    assert_eq!(size(), 0);
    // A clock that was set back does not stop it for good.
    fill();
    log.trim_if_due(NOW - DAY);
    assert_eq!(size(), 0);
}
