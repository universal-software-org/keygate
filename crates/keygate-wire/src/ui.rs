//! Binary IPC framing between keygate-host and the on-demand desktop UI process (`keygate-ui`) over inherited pipes.
//!
//! A frame (see [`crate::read_frame`]) holds [`VERSION`], a message tag, and big-endian fields. Variable-length fields
//! carry a 4-byte big-endian length prefix, and trailing bytes are rejected. Encoding and decoding enforce the same bounds.

use std::io::{Read, Write};

use crate::codec::{Reader, Writer};
use crate::{WireError, read_frame};

pub const VERSION: u8 = 1;
pub const MAX_TO_UI: usize = 256 * 1024;
pub const MAX_FROM_UI: usize = 4096;
pub const MAX_ROWS: usize = 32;
pub const MAX_NAME: usize = 256;
pub const MAX_COMMAND: usize = 4096;
pub const MAX_BATCH: usize = 32;

const MAIN_PAGES: [MainPage; 6] = [
    MainPage::Locked,
    MainPage::Allowed,
    MainPage::History,
    MainPage::Keys,
    MainPage::Phone,
    MainPage::About,
];

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum MainPage {
    Locked,
    Allowed,
    History,
    Keys,
    Phone,
    About,
}

impl MainPage {
    fn tag(self) -> u8 {
        match self {
            MainPage::Locked => 0,
            MainPage::Allowed => 1,
            MainPage::History => 2,
            MainPage::Keys => 3,
            MainPage::Phone => 4,
            MainPage::About => 5,
        }
    }

    fn from_tag(tag: u8) -> Result<Self, WireError> {
        MAIN_PAGES.get(usize::from(tag)).copied().ok_or(WireError::Format)
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PromptRow {
    pub request_id: u64,
    pub session: String,
    pub server: String,
    pub key: String,
    pub command: String,
    pub left_ms: u32,
    pub window_secs: u32,
    pub shared: bool,
    pub known_server: bool,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ToUi {
    SyncPrompt {
        session_id: u64,
        layout_gen: u64,
        deaf_ms: u32,
        locked: bool,
        rows: Vec<PromptRow>,
    },
    HidePrompt {
        session_id: u64,
        layout_gen: u64,
    },
    ShowMain {
        session_id: u64,
        page: MainPage,
    },
    HideMain {
        session_id: u64,
    },
    Quit {
        session_id: u64,
    },
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ClickChoice {
    Once,
    Window(u32),
    Deny,
    DenyAll,
    ApproveTicked(Vec<u64>),
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum MainUiEvent {
    Closed,
    SelectPage(MainPage),
    Unlock,
    LockNow,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum FromUi {
    Visible {
        session_id: u64,
        layout_gen: u64,
    },
    Click {
        session_id: u64,
        request_id: u64,
        layout_gen: u64,
        choice: ClickChoice,
    },
    MainEvent {
        session_id: u64,
        event: MainUiEvent,
    },
}

impl ToUi {
    /// Encodes a message as a length-prefixed binary frame.
    pub fn encode(&self) -> Result<Vec<u8>, WireError> {
        let w = match self {
            ToUi::SyncPrompt { session_id, layout_gen, deaf_ms, locked, rows } => {
                let mut w = Writer::new(VERSION, 1);
                w.u64(*session_id);
                w.u64(*layout_gen);
                w.u32(*deaf_ms);
                w.u8((*locked).into());
                w.count(rows.len(), MAX_ROWS);
                for row in rows.iter().take(MAX_ROWS) {
                    w.u64(row.request_id);
                    w.text(&row.session, MAX_NAME);
                    w.text(&row.server, MAX_NAME);
                    w.text(&row.key, MAX_NAME);
                    w.text(&row.command, MAX_COMMAND);
                    w.u32(row.left_ms);
                    w.u32(row.window_secs);
                    w.u8(row.shared.into());
                    w.u8(row.known_server.into());
                }
                w
            }
            ToUi::HidePrompt { session_id, layout_gen } => {
                let mut w = Writer::new(VERSION, 2);
                w.u64(*session_id);
                w.u64(*layout_gen);
                w
            }
            ToUi::ShowMain { session_id, page } => {
                let mut w = Writer::new(VERSION, 3);
                w.u64(*session_id);
                w.u8(page.tag());
                w
            }
            ToUi::HideMain { session_id } => {
                let mut w = Writer::new(VERSION, 4);
                w.u64(*session_id);
                w
            }
            ToUi::Quit { session_id } => {
                let mut w = Writer::new(VERSION, 5);
                w.u64(*session_id);
                w
            }
        };
        w.finish(MAX_TO_UI)
    }

    /// Decodes a message from a frame payload (without the 4-byte length prefix).
    pub fn decode(payload: &[u8]) -> Result<Self, WireError> {
        let (kind, mut r) = Reader::open(payload, VERSION, MAX_TO_UI)?;
        let message = match kind {
            1 => ToUi::SyncPrompt {
                session_id: r.u64()?,
                layout_gen: r.u64()?,
                deaf_ms: r.u32()?,
                locked: r.bool()?,
                rows: r.list(MAX_ROWS, |r| {
                    Ok(PromptRow {
                        request_id: r.u64()?,
                        session: r.text(MAX_NAME)?,
                        server: r.text(MAX_NAME)?,
                        key: r.text(MAX_NAME)?,
                        command: r.text(MAX_COMMAND)?,
                        left_ms: r.u32()?,
                        window_secs: r.u32()?,
                        shared: r.bool()?,
                        known_server: r.bool()?,
                    })
                })?,
            },
            2 => ToUi::HidePrompt { session_id: r.u64()?, layout_gen: r.u64()? },
            3 => ToUi::ShowMain { session_id: r.u64()?, page: MainPage::from_tag(r.u8()?)? },
            4 => ToUi::HideMain { session_id: r.u64()? },
            5 => ToUi::Quit { session_id: r.u64()? },
            _ => return Err(WireError::Format),
        };
        r.end(message)
    }
}

impl FromUi {
    /// Encodes a message as a length-prefixed binary frame.
    pub fn encode(&self) -> Result<Vec<u8>, WireError> {
        let w = match self {
            FromUi::Visible { session_id, layout_gen } => {
                let mut w = Writer::new(VERSION, 1);
                w.u64(*session_id);
                w.u64(*layout_gen);
                w
            }
            FromUi::Click { session_id, request_id, layout_gen, choice } => {
                let mut w = Writer::new(VERSION, 2);
                w.u64(*session_id);
                w.u64(*request_id);
                w.u64(*layout_gen);
                match choice {
                    ClickChoice::Once => w.u8(0),
                    ClickChoice::Window(secs) => {
                        w.u8(1);
                        w.u32(*secs);
                    }
                    ClickChoice::Deny => w.u8(2),
                    ClickChoice::DenyAll => w.u8(3),
                    ClickChoice::ApproveTicked(ids) => {
                        w.u8(4);
                        w.count(ids.len(), MAX_BATCH);
                        for id in ids.iter().take(MAX_BATCH) {
                            w.u64(*id);
                        }
                    }
                }
                w
            }
            FromUi::MainEvent { session_id, event } => {
                let mut w = Writer::new(VERSION, 3);
                w.u64(*session_id);
                match event {
                    MainUiEvent::Closed => w.u8(0),
                    MainUiEvent::SelectPage(page) => {
                        w.u8(1);
                        w.u8(page.tag());
                    }
                    MainUiEvent::Unlock => w.u8(2),
                    MainUiEvent::LockNow => w.u8(3),
                }
                w
            }
        };
        w.finish(MAX_FROM_UI)
    }

    /// Decodes a message from a frame payload (without the 4-byte length prefix).
    pub fn decode(payload: &[u8]) -> Result<Self, WireError> {
        let (kind, mut r) = Reader::open(payload, VERSION, MAX_FROM_UI)?;
        let message = match kind {
            1 => FromUi::Visible { session_id: r.u64()?, layout_gen: r.u64()? },
            2 => {
                let session_id = r.u64()?;
                let request_id = r.u64()?;
                let layout_gen = r.u64()?;
                let choice = match r.u8()? {
                    0 => ClickChoice::Once,
                    1 => ClickChoice::Window(r.u32()?),
                    2 => ClickChoice::Deny,
                    3 => ClickChoice::DenyAll,
                    4 => ClickChoice::ApproveTicked(r.list(MAX_BATCH, Reader::u64)?),
                    _ => return Err(WireError::Format),
                };
                FromUi::Click { session_id, request_id, layout_gen, choice }
            }
            3 => {
                let session_id = r.u64()?;
                let event = match r.u8()? {
                    0 => MainUiEvent::Closed,
                    1 => MainUiEvent::SelectPage(MainPage::from_tag(r.u8()?)?),
                    2 => MainUiEvent::Unlock,
                    3 => MainUiEvent::LockNow,
                    _ => return Err(WireError::Format),
                };
                FromUi::MainEvent { session_id, event }
            }
            _ => return Err(WireError::Format),
        };
        r.end(message)
    }
}

pub fn write_to_ui(to: &mut impl Write, msg: &ToUi) -> Result<(), WireError> {
    let encoded = msg.encode()?;
    to.write_all(&encoded).map_err(|_| WireError::Format)
}

pub fn read_to_ui(from: &mut impl Read) -> Result<Option<ToUi>, WireError> {
    read_frame(from, MAX_TO_UI)?.map(|payload| ToUi::decode(&payload)).transpose()
}

pub fn write_from_ui(to: &mut impl Write, msg: &FromUi) -> Result<(), WireError> {
    let encoded = msg.encode()?;
    to.write_all(&encoded).map_err(|_| WireError::Format)
}

pub fn read_from_ui(from: &mut impl Read) -> Result<Option<FromUi>, WireError> {
    read_frame(from, MAX_FROM_UI)?.map(|payload| FromUi::decode(&payload)).transpose()
}
