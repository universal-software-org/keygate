//! What the screens say about a request: warnings, labels, buttons, and home cards.

use serde::{Deserialize, Serialize};

use crate::data::Request;
use crate::texts;

const ADVICE: &str = "Deny it unless you expected exactly this login.";
const COVERS: &str = "Allowing for a time covers every login by this session to this server with this key.";
const COVERS_SHARED: &str =
    "This key is shared: allowing for a time covers every session on your PC that logs in to this server with this key.";

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum Tone {
    Main,
    Second,
    Plain,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum Press {
    Allow { choice: u32 },
    OtherTimes,
    Deny,
    Done,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Act {
    pub press: Press,
    pub label: String,
    pub tone: Tone,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Warning {
    pub title: String,
    pub text: String,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Card {
    pub title: String,
    pub detail: String,
}

pub fn warning(request: &Request, elsewhere: bool) -> Option<Warning> {
    if let Some(invalid) = &request.invalid {
        return Some(Warning {
            title: "Did not pass the check".into(),
            text: format!("{} It can only be denied.", texts::one_line(invalid, " ")),
        });
    }
    if request.server.is_some() {
        return None;
    }
    if elsewhere {
        return Some(Warning {
            title: "Not the server for this key".into(),
            text: format!("This server is on your list, but not for this key. {ADVICE}"),
        });
    }
    if request.fingerprint.is_none() {
        return Some(Warning { title: "Unknown server".into(), text: format!("This server did not prove who it is. {ADVICE}") });
    }
    Some(Warning { title: "Unknown server".into(), text: format!("This server is not on your list. {ADVICE}") })
}

pub fn server(request: &Request, elsewhere: bool) -> String {
    if let Some(s) = &request.server {
        texts::one_line(s, " ")
    } else if elsewhere {
        "a server this key is not for".into()
    } else {
        "a server Keygate doesn’t know".into()
    }
}

pub fn who(request: &Request) -> String {
    request.session.as_deref().map_or_else(|| "An unknown program".into(), |s| texts::cut(&texts::one_line(s, " "), 24, 11))
}

pub fn command(request: &Request) -> String {
    let line = texts::one_line(&request.command, " ⏎ ");
    if line.is_empty() { "(none)".into() } else { line }
}

/// The buttons of a request that can still be answered. A time is offered only for a server that is the key's: for
/// any other, and for a request that did not pass the check, Deny is the coloured button. The other times come above
/// the buttons that were there, so that none of those moves.
pub fn buttons(request: &Request, others: bool) -> Vec<Act> {
    let allow = |choice: u32, tone: Tone| Act { press: Press::Allow { choice }, label: texts::allow(choice), tone };
    let deny = |tone: Tone| Act { press: Press::Deny, label: "Deny".into(), tone };
    if request.invalid.is_some() {
        return vec![deny(Tone::Main)];
    }
    if request.server.is_none() {
        return vec![deny(Tone::Main), allow(0, Tone::Plain)];
    }
    let Some(window) = request.window.filter(|w| request.choices.contains(w)) else {
        return vec![allow(0, Tone::Main), deny(Tone::Plain)];
    };
    let more: Vec<Act> = if others {
        request.choices.iter().copied().filter(|&c| c != 0 && c != window).map(|c| allow(c, Tone::Plain)).collect()
    } else {
        vec![Act { press: Press::OtherTimes, label: "Other times".into(), tone: Tone::Plain }]
    };
    let there = vec![allow(window, Tone::Main), allow(0, Tone::Second)];
    let mut out = Vec::new();
    if others {
        out.extend(more);
        out.extend(there);
    } else {
        out.extend(there);
        out.extend(more);
    }
    out.push(deny(Tone::Plain));
    out
}

pub fn covers(request: &Request) -> Option<String> {
    let has_other_times = buttons(request, false).iter().any(|b| b.press == Press::OtherTimes);
    if has_other_times { Some(if request.shared { COVERS_SHARED } else { COVERS }.into()) } else { None }
}

pub fn done() -> Vec<Act> {
    vec![Act { press: Press::Done, label: "Done".into(), tone: Tone::Main }]
}

pub fn card(request: &Request, elsewhere: bool) -> Card {
    if request.invalid.is_some() {
        return Card { title: "A request that did not pass the check".into(), detail: "It can only be denied".into() };
    }
    let title = if let Some(s) = &request.server {
        texts::one_line(s, " ")
    } else if elsewhere {
        "Not the server for this key".into()
    } else {
        "Unknown server".into()
    };
    Card { title, detail: format!("{} · key {}", who(request), texts::one_line(&request.key, " ")) }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample() -> Request {
        Request {
            id: "AQ==".into(),
            seconds_left: 100,
            invalid: None,
            handle: 7,
            server: Some("github.com".into()),
            fingerprint: Some("SHA256:abc".into()),
            key: "github".into(),
            session: Some("claude [00000000]".into()),
            command: "ssh git@github.com".into(),
            choices: vec![0, 900, 3600, 14400, 28800, 72000],
            window: Some(14400),
            shared: false,
        }
    }

    #[test]
    fn buttons_put_other_times_above_and_colour_deny_for_unknown_or_invalid() {
        let r = sample();
        let closed = buttons(&r, false);
        assert_eq!(closed[0].label, "Allow for 4 hours");
        assert_eq!(closed[0].tone, Tone::Main);
        assert_eq!(closed[1].label, "Allow once");
        assert_eq!(closed[1].tone, Tone::Second);
        let opened = buttons(&r, true);
        let labels: Vec<&str> = opened.iter().map(|b| b.label.as_str()).collect();
        assert_eq!(
            labels,
            vec![
                "Allow for 15 min",
                "Allow for 1 hour",
                "Allow for 8 hours",
                "Allow for 20 hours",
                "Allow for 4 hours",
                "Allow once",
                "Deny"
            ]
        );
        assert!(covers(&r).is_some());

        let unknown = Request { server: None, ..sample() };
        let ub = buttons(&unknown, false);
        assert_eq!(ub.len(), 2);
        assert_eq!(ub[0].press, Press::Deny);
        assert_eq!(ub[0].tone, Tone::Main);
        assert!(covers(&unknown).is_none());

        let invalid = Request { invalid: Some("bad".into()), ..sample() };
        let ib = buttons(&invalid, false);
        assert_eq!(ib.len(), 1);
        assert_eq!(ib[0].press, Press::Deny);
        assert_eq!(ib[0].tone, Tone::Main);
        assert!(covers(&invalid).is_none());
    }
}
