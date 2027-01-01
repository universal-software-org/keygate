//! What a push leads to, once the app has looked for itself. The push says nothing that is believed.

use serde::{Deserialize, Serialize};

use crate::data::{Request, Snapshot};
use crate::texts;

/// A refusal older than this is not news. The bridge's push for one is sent at once.
pub const FRESH_S: u32 = 180;
pub const WAITING: &str = "A request is waiting";
const ROW_MS: u64 = 100_000;
const REFUSAL_MS: u64 = 600_000;

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum Notice {
    None,
    Waiting {
        title: String,
        detail: String,
        #[serde(rename = "secondsLeft")]
        seconds_left: u32,
    },
    Unknown,
    Refused {
        detail: String,
    },
    Unlock {
        #[serde(rename = "secondsLeft")]
        seconds_left: u32,
    },
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct NoticeText {
    pub title: String,
    pub detail: Option<String>,
    #[serde(rename = "lockScreen")]
    pub lock_screen: String,
    #[serde(rename = "timeoutMs")]
    pub timeout_ms: u64,
}

impl Notice {
    pub fn of(snapshot: Option<&Snapshot>) -> Self {
        let Some(snapshot) = snapshot else {
            return Self::Unknown;
        };
        let waiting: Vec<&Request> = snapshot.requests.iter().filter(|r| r.seconds_left > 0).collect();
        if !waiting.is_empty() {
            let last = waiting.iter().map(|r| r.seconds_left).max().unwrap_or(0);
            if waiting.len() > 1 {
                let detail = waiting.iter().map(|r| line(r)).collect::<Vec<_>>().join("\n");
                return Self::Waiting { title: format!("{} requests wait", waiting.len()), detail, seconds_left: last };
            }
            let one = waiting[0];
            if one.invalid.is_some() {
                return Self::Waiting { title: WAITING.into(), detail: line(one), seconds_left: last };
            }
            let key = texts::one_line(&one.key, " ");
            let Some(server) = &one.server else {
                return Self::Waiting {
                    title: WAITING.into(),
                    detail: format!("Not a server this phone knows for key {key} · tap to decide"),
                    seconds_left: last,
                };
            };
            return Self::Waiting {
                title: format!("Login to {}?", texts::one_line(server, " ")),
                detail: format!("Key {key} · tap to decide"),
                seconds_left: last,
            };
        }
        if let Some(secs) = snapshot.unlock_asked.filter(|&s| s > 0) {
            return Self::Unlock { seconds_left: secs };
        }
        if let Some(refused) = snapshot.refused.as_ref().filter(|r| r.seconds_ago < FRESH_S) {
            return Self::Refused { detail: texts::refusal(refused) };
        }
        Self::None
    }

    /// Whether a push leads to this being shown. A `quiet` one says that something ended: it changes or takes away
    /// the notification that is `up`, and never brings one back.
    pub fn shown_after(&self, quiet: bool, up: bool) -> bool {
        !quiet || (up && *self != Self::Unknown)
    }

    /// Whether the notification with this title is to be changed by what the app, in front, has just been told.
    pub fn outdates(&self, title: Option<&str>) -> bool {
        *self == Self::None || (title == Some(texts::UNLOCK_TITLE) && !matches!(self, Self::Unlock { .. }))
    }

    /// The texts of a notification. `locked`: the screen is locked now, so the notification must not even carry the
    /// details.
    pub fn text(&self, locked: bool) -> Option<NoticeText> {
        match self {
            Self::None => None,
            Self::Unlock { seconds_left } => Some(NoticeText {
                title: texts::UNLOCK_TITLE.into(),
                detail: None,
                lock_screen: texts::UNLOCK_TITLE.into(),
                timeout_ms: u64::from(*seconds_left) * 1000,
            }),
            Self::Unknown => Some(NoticeText {
                title: "Something is waiting on your PC".into(),
                detail: None,
                lock_screen: "Something is waiting on your PC".into(),
                timeout_ms: ROW_MS,
            }),
            Self::Waiting { title, detail, seconds_left } => Some(NoticeText {
                title: if locked { WAITING.into() } else { title.clone() },
                detail: if locked { None } else { Some(detail.clone()) },
                lock_screen: WAITING.into(),
                timeout_ms: u64::from(*seconds_left) * 1000,
            }),
            Self::Refused { detail } => Some(NoticeText {
                title: "A request was refused".into(),
                detail: if locked { None } else { Some(detail.clone()) },
                lock_screen: "A request was refused".into(),
                timeout_ms: REFUSAL_MS,
            }),
        }
    }
}

fn line(request: &Request) -> String {
    if request.invalid.is_some() {
        "A request that did not pass the check".into()
    } else {
        let server = request.server.as_deref().map_or_else(|| "Unknown server".into(), |s| texts::one_line(s, " "));
        format!("{server} · key {}", texts::one_line(&request.key, " "))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::texts::Refusal;

    fn req() -> Request {
        Request {
            id: "AQ==".into(),
            seconds_left: 40,
            invalid: None,
            handle: 7,
            server: Some("github.com".into()),
            fingerprint: Some("SHA256:abc".into()),
            key: "github".into(),
            session: Some("claude [00000000]".into()),
            command: "ssh".into(),
            choices: vec![0, 3600],
            window: Some(3600),
            shared: false,
        }
    }

    #[test]
    fn lock_screen_redacts_waiting_and_refused_details() {
        let snap = Snapshot {
            unlocked_seconds: Some(3600),
            missing: 0,
            requests: vec![req()],
            refused: None,
            list: "LIST".into(),
            changes: vec![],
            unlock_asked: None,
            endpoints: vec![],
            warm: None,
        };
        let n = Notice::of(Some(&snap));
        let unlocked = n.text(false).unwrap();
        assert_eq!(unlocked.title, "Login to github.com?");
        assert_eq!(unlocked.detail.as_deref(), Some("Key github · tap to decide"));
        assert_eq!(unlocked.lock_screen, WAITING);
        let locked = n.text(true).unwrap();
        assert_eq!(locked.title, WAITING);
        assert!(locked.detail.is_none());
        assert!(!locked.title.contains("github"));

        let refused_snap =
            Snapshot { requests: vec![], refused: Some(Refusal { key: "github".into(), locked: true, seconds_ago: 2 }), ..snap };
        let rn = Notice::of(Some(&refused_snap));
        assert!(rn.text(true).unwrap().detail.is_none());
        assert!(!rn.text(false).unwrap().lock_screen.contains("github"));
    }

    #[test]
    fn quiet_push_never_brings_back_or_shows_unknown() {
        assert!(!Notice::Unknown.shown_after(true, true));
        assert!(!Notice::None.shown_after(true, false));
        assert!(Notice::None.shown_after(true, true));
        assert!(Notice::Unknown.shown_after(false, false));
    }
}
