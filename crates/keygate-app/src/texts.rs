//! The words of the screens. Short, and never more certain than what is known.

use icu_properties::CodePointMapData;
use icu_properties::props::GeneralCategory;
use serde::{Deserialize, Serialize};

pub const UNLOCK_TITLE: &str = "Unlock Keygate on the PC";
pub const UNLOCK_DETAIL: &str = "A request waits there. It cannot be allowed until Keygate is unlocked with Windows Hello.";
pub const UNLOCK_DETAIL_WARM: &str =
    "A request waits there. Unlock Keygate here with your fingerprint or on the PC with Windows Hello.";
pub const VAULT_LOCKED: &str = "Locked. Nothing can be allowed until you unlock Keygate on the PC.";
pub const VAULT_LOCKED_WARM: &str = "Locked. Unlock Keygate here with your fingerprint or on the PC.";
pub const UNLOCK_OVER: &str = "The unlock time is over.";
pub const NOT_KNOWN: &str = "The PC has not answered yet.";
pub const NOT_WAITING: &str = "This phone can’t answer it any more: it was answered elsewhere, ran out, or Keygate was locked.";
pub const UNKNOWN: &str = "The PC did not answer, so it may or may not have signed. Look at History on the PC.";
pub const NOT_WAITING_TITLE: &str = "No longer open";
pub const NOT_KNOWN_TITLE: &str = "No answer from the PC";

const MARKS: usize = 2;

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum Outcome {
    Signed,
    Refused,
    Gone,
    NotAccepted,
    NoAnswer,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum Trouble {
    Unreachable,
    WrongCertificate,
    Removed,
    Unreadable,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Ending {
    pub title: String,
    pub text: String,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Refusal {
    pub key: String,
    pub locked: bool,
    #[serde(rename = "secondsAgo")]
    pub seconds_ago: u32,
}

pub fn duration(seconds: u32) -> String {
    if seconds == 0 {
        "Once".into()
    } else if seconds.is_multiple_of(3600) {
        let h = seconds / 3600;
        if seconds == 3600 { format!("{h} hour") } else { format!("{h} hours") }
    } else {
        format!("{} min", seconds / 60)
    }
}

/// How long an unlocked vault still lasts, rounded up to whole minutes.
pub fn time_left(seconds: u32) -> String {
    let minutes = seconds.div_ceil(60);
    match (minutes / 60, minutes % 60) {
        (0, m) => format!("{m} min"),
        (h, 0) => format!("{h} h"),
        (h, m) => format!("{h} h {m} min"),
    }
}

pub fn allow(choice: u32) -> String {
    if choice == 0 { "Allow once".into() } else { format!("Allow for {}", duration(choice)) }
}

pub fn more(count: usize) -> String {
    if count == 1 { "1 more request waits.".into() } else { format!("{count} more requests wait.") }
}

pub fn waiting(count: usize) -> String {
    match count {
        0 => "No requests".into(),
        1 => "1 request waits".into(),
        n => format!("{n} requests wait"),
    }
}

/// Text that a program or the PC chose, as one line: nothing that reorders or hides, no run of spaces to push other
/// words out of sight and no tower of marks over the lines around it. `breaks`: what a line break becomes.
pub fn one_line(text: &str, breaks: &str) -> String {
    let mut out = String::new();
    let mut space = false;
    let mut broken = false;
    let mut marks = 0usize;
    let categories = CodePointMapData::<GeneralCategory>::new();
    for c in text.chars() {
        let cat = categories.get(c);
        if matches!(c, '\n' | '\r' | '\u{85}' | '\u{2028}' | '\u{2029}') {
            broken = true;
        } else if c == '\t' || cat == GeneralCategory::SpaceSeparator {
            space = true;
        } else if matches!(
            cat,
            GeneralCategory::Control
                | GeneralCategory::Format
                | GeneralCategory::Surrogate
                | GeneralCategory::PrivateUse
                | GeneralCategory::Unassigned
        ) {
            // drop
        } else {
            let is_mark = matches!(cat, GeneralCategory::NonspacingMark | GeneralCategory::EnclosingMark);
            marks = if is_mark && !space && !broken { marks + 1 } else { 0 };
            if marks > MARKS {
                continue;
            }
            if !out.is_empty() && (broken || space) {
                out.push_str(if broken { breaks } else { " " });
            }
            space = false;
            broken = false;
            out.push(c);
        }
    }
    out
}

/// The start and the end of a text that is too long.
pub fn cut(text: &str, head: usize, tail: usize) -> String {
    let count = text.chars().count();
    if count <= head + tail + 8 {
        return text.into();
    }
    let start: String = text.chars().take(head).collect();
    let end: String = text.chars().skip(count - tail).collect();
    format!("{start}…{end}")
}

pub fn trouble(trouble: Trouble) -> &'static str {
    match trouble {
        Trouble::Unreachable => {
            "PC not reachable. Is your network or VPN (such as Tailscale) on here and on the PC, and the PC awake? The pairing may also have been removed on the PC."
        }
        Trouble::WrongCertificate => {
            "This is not the PC you paired with, so nothing was sent. If you paired the PC again, unpair here and pair again. If you did not, do not pair: something may be in between."
        }
        Trouble::Removed => "The PC does not know this phone. The pairing was removed there. Unpair here and pair again.",
        Trouble::Unreadable => "The PC sent something this app cannot read.",
    }
}

pub fn outcome(outcome: Outcome, approving: bool, choice: u32, server: &str) -> Ending {
    match outcome {
        Outcome::Signed => {
            Ending { title: "Signed".into(), text: format!("The PC signed the login to {server}. {}", allowed(choice)) }
        }
        Outcome::Refused => {
            if approving {
                Ending { title: NOT_WAITING_TITLE.into(), text: format!("{NOT_WAITING} Your answer signed nothing.") }
            } else {
                Ending {
                    title: "Denial sent".into(),
                    text: "Your denial was sent. The PC signed nothing for this request.".into(),
                }
            }
        }
        Outcome::Gone => Ending { title: NOT_WAITING_TITLE.into(), text: format!("{NOT_WAITING} Your answer did nothing.") },
        Outcome::NotAccepted => Ending {
            title: "Not accepted".into(),
            text: "Not accepted by Keygate. Nothing was signed, and the request still waits.".into(),
        },
        Outcome::NoAnswer => Ending { title: NOT_KNOWN_TITLE.into(), text: UNKNOWN.into() },
    }
}

fn allowed(choice: u32) -> String {
    if choice == 0 { "Allowed once.".into() } else { format!("Allowed for {}.", duration(choice)) }
}

pub fn lost(t: Trouble) -> Ending {
    Ending {
        title: NOT_KNOWN_TITLE.into(),
        text: if t == Trouble::Unreachable { format!("{UNKNOWN} {}", trouble(t)) } else { trouble(t).into() },
    }
}

pub fn refusal(r: &Refusal) -> String {
    let why = if r.locked {
        "Keygate and the screen were locked"
    } else {
        "this key is not ready for the phone. Refresh Keygate on the PC"
    };
    format!("Refused {}: a request for {}, because {why}.", ago(r.seconds_ago), r.key)
}

fn ago(seconds: u32) -> String {
    if seconds < 60 {
        "just now".into()
    } else if seconds < 3600 {
        format!("{} min ago", seconds / 60)
    } else {
        format!("{} h ago", seconds / 3600)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn one_line_strips_bidi_controls_spaces_and_stacked_marks() {
        assert_eq!(one_line(&format!("a\u{202e}b\u{200f}\n\n\nc{}d [0badcafe]", " ".repeat(300)), " "), "ab c d [0badcafe]");
        assert_eq!(
            one_line("ssh git@github.com\nAllow once\u{2028}Deny\u{2067}x\u{0007}", " ⏎ "),
            "ssh git@github.com ⏎ Allow once ⏎ Denyx"
        );
        assert_eq!(one_line(&format!("e{}f", "\u{0301}".repeat(50)), " "), "e\u{0301}\u{0301}f");
        assert_eq!(one_line("😀\u{00a0}\u{3000}ok", " "), "😀 ok");
    }

    #[test]
    fn cut_keeps_head_and_tail() {
        let long = format!("{} [0badcafe]", "x".repeat(200));
        assert_eq!(cut(&long, 24, 11), format!("{}… [0badcafe]", "x".repeat(24)));
        assert_eq!(cut("short", 24, 11), "short");
    }

    #[test]
    fn outcomes_and_lost_match_expected_copy() {
        let s = outcome(Outcome::Signed, true, 3600, "github.com");
        assert_eq!(s.title, "Signed");
        assert_eq!(s.text, "The PC signed the login to github.com. Allowed for 1 hour.");
        let d = outcome(Outcome::Refused, false, 0, "github.com");
        assert_eq!(d.title, "Denial sent");
        assert_eq!(d.text, "Your denial was sent. The PC signed nothing for this request.");
        assert_eq!(lost(Trouble::Unreachable).title, NOT_KNOWN_TITLE);
    }
}
