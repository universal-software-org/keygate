//! What keygate draws of a request and of the main window's entries. Each function returns where it ends; with `paint`
//! false it only measures.

use keygate_win::broker::Clock as _;
use keygate_win::text::{self, HistoryLine, Listed, Request};
use windows::Win32::Foundation::{RECT, SYSTEMTIME};
use windows::Win32::Graphics::Gdi::*;
use windows::Win32::System::Time::SystemTimeToTzSpecificLocalTime;

use super::draw::{self, Fonts, Theme, px};
use super::sys::SystemClock;

/// The time on this PC's clock and zone, to the minute.
pub(super) fn local(unix: u64) -> String {
    let utc = text::utc(unix);
    let number = |from: usize, to: usize| utc[from..to].parse().unwrap_or(0);
    let time = SYSTEMTIME {
        wYear: number(0, 4),
        wMonth: number(5, 7),
        wDay: number(8, 10),
        wHour: number(11, 13),
        wMinute: number(14, 16),
        ..Default::default()
    };
    let mut here = SYSTEMTIME::default();
    // SAFETY: two local structures; no zone given means the current one.
    if unsafe { SystemTimeToTzSpecificLocalTime(None, &time, &mut here) }.is_err() {
        return utc;
    }
    format!("{:04}-{:02}-{:02} {:02}:{:02}", here.wYear, here.wMonth, here.wDay, here.wHour, here.wMinute)
}

/// The time of day of this PC, `H:MM AM/PM`, at a moment of the broker's clock.
pub(super) fn time_of_day(at: std::time::Duration) -> String {
    let wall = SystemClock.wall() + at.saturating_sub(SystemClock.now()).as_secs();
    text::format_time_12h(local(wall).split(' ').nth(1).unwrap_or_default())
}

/// The red box of a server that is unknown or not this key's.
///
/// # Safety
/// `dc` must be a valid device context.
#[allow(clippy::too_many_arguments)]
unsafe fn warning(
    dc: HDC,
    (title, body): (&str, &str),
    theme: &Theme,
    fonts: &Fonts,
    dpi: i32,
    left: i32,
    top: i32,
    right: i32,
    paint: bool,
) -> i32 {
    let (x, y) = (px(11, dpi), px(9, dpi));
    // SAFETY: the caller's context.
    unsafe {
        let lay = |paint| {
            let under = draw::wrapped(dc, &fonts.bold, theme.warn, title, left + x, top + y, right - x, paint);
            draw::wrapped(dc, &fonts.body, theme.ink, body, left + x, under, right - x, paint) + y
        };
        let bottom = lay(false);
        if paint {
            let area = RECT { left, top, right, bottom };
            let border = if theme.contrast { theme.ink } else { theme.warn };
            draw::rounded(dc, area, px(10, dpi), theme.warn_bg, Some((border, px(1, dpi).max(1))), theme.bg, draw::ROUND);
            lay(true);
        }
        bottom
    }
}

/// A server's name and, apart from it, the fingerprint that stands beside or for a name.
fn named(server: &str) -> (&str, &str) {
    match server.find(" (SHA256:") {
        Some(at) if server.ends_with(')') => (&server[..at], &server[at + 2..server.len() - 1]),
        _ if server.starts_with("SHA256:") => ("A server with no name", server),
        _ => (server, ""),
    }
}

/// A structured metadata card (`Session`, `Key`) with aligned `dim` labels and `ink` values.
///
/// # Safety
/// `dc` must be a valid device context.
#[allow(clippy::too_many_arguments)]
unsafe fn metadata_card(
    dc: HDC,
    rows: &[(&str, &str)],
    theme: &Theme,
    fonts: &Fonts,
    dpi: i32,
    left: i32,
    top: i32,
    right: i32,
    paint: bool,
) -> i32 {
    let (pad_x, pad_y) = (px(12, dpi), px(8, dpi));
    let row_gap = px(6, dpi);
    let label_col = px(62, dpi);
    let hair = px(1, dpi).max(1);
    // SAFETY: the caller's context.
    unsafe {
        let lay = |paint: bool| {
            let mut y = top + pad_y;
            for (i, &(label, value)) in rows.iter().enumerate() {
                if i > 0 {
                    y += row_gap;
                    if paint {
                        let sep = RECT { left: left + pad_x, top: y, right: right - pad_x, bottom: y + hair };
                        draw::fill(dc, sep, theme.line);
                    }
                    y += hair + row_gap;
                }
                let val_left = left + pad_x + label_col;
                let line_h = draw::size(dc, &fonts.small_bold, label).1;
                let val_bottom = draw::wrapped(dc, &fonts.bold, theme.ink, value, val_left, y, right - pad_x, paint);
                let label_bottom = y + line_h;
                if paint {
                    let label_area = RECT { left: left + pad_x, top: y, right: val_left - px(6, dpi), bottom: label_bottom };
                    draw::words(dc, &fonts.small_bold, theme.dim, label, label_area, DT_LEFT | DT_VCENTER | DT_SINGLELINE);
                }
                y = val_bottom.max(label_bottom);
            }
            y + pad_y
        };
        let bottom = lay(false);
        if paint {
            let area = RECT { left, top, right, bottom };
            let border = if theme.contrast { theme.ink } else { theme.line };
            draw::rounded(dc, area, px(10, dpi), theme.card, Some((border, hair)), theme.bg, draw::ROUND);
            lay(true);
        }
        bottom
    }
}

/// The sentence of a request: optional warning box, server hero target, and structured `Session` / `Key` metadata card.
///
/// # Safety
/// `dc` must be a valid device context.
#[allow(clippy::too_many_arguments)]
pub(super) unsafe fn request(dc: HDC, r: &Request, theme: &Theme, fonts: &Fonts, dpi: i32, width: i32, paint: bool) -> i32 {
    // SAFETY: the caller's context.
    unsafe {
        let mut y = 0;
        if let Some(words) = r.warning {
            y = warning(dc, words, theme, fonts, dpi, 0, y, width, paint) + px(12, dpi);
        }
        let (name, print) = named(&r.server);
        y = draw::wrapped(dc, &fonts.server, theme.ink, name, 0, y, width, paint);
        if !print.is_empty() {
            y = draw::wrapped(dc, &fonts.mono, theme.dim, print, 0, y + px(2, dpi), width, paint);
        }
        y += px(10, dpi);
        metadata_card(dc, &[("Session", r.who.as_str()), ("Key", r.key.as_str())], theme, fonts, dpi, 0, y, width, paint)
    }
}

/// The command in its box, from `top`.
///
/// # Safety
/// `dc` must be a valid device context.
#[allow(clippy::too_many_arguments)]
pub(super) unsafe fn command(
    dc: HDC,
    command: &str,
    theme: &Theme,
    fonts: &Fonts,
    dpi: i32,
    width: i32,
    top: i32,
    paint: bool,
) -> i32 {
    let (x, y) = (px(12, dpi), px(9, dpi));
    // SAFETY: the caller's context.
    unsafe {
        let lay = |paint| {
            let label = text::COMMAND_LABEL;
            let under = draw::wrapped(dc, &fonts.small, theme.dim, label, x, top + y, width - x, paint) + px(3, dpi);
            draw::wrapped(dc, &fonts.mono, theme.ink, command, x, under, width - x, paint) + y
        };
        let bottom = lay(false);
        if paint {
            let area = RECT { left: 0, top, right: width, bottom };
            let border = if theme.contrast { theme.ink } else { theme.line };
            draw::rounded(dc, area, px(8, dpi), theme.soft, Some((border, px(1, dpi).max(1))), theme.bg, draw::ROUND);
            lay(true);
        }
        bottom
    }
}

/// The words of one row of the list, beside its tick: from `left`, with the seconds at the right.
///
/// # Safety
/// `dc` must be a valid device context.
#[allow(clippy::too_many_arguments)]
pub(super) unsafe fn listed(
    dc: HDC,
    row: &Listed,
    countdown: &str,
    theme: &Theme,
    fonts: &Fonts,
    dpi: i32,
    left: i32,
    top: i32,
    right: i32,
    paint: bool,
) -> i32 {
    // SAFETY: the caller's context.
    unsafe {
        let (seconds, line) = draw::size(dc, &fonts.body, "100 s");
        let room = right - seconds - px(10, dpi);
        let mut y = top + px(10, dpi);
        if paint {
            let area = RECT { left: room, top: y, right, bottom: y + line };
            draw::words(dc, &fonts.body, theme.dim, countdown, area, DT_RIGHT | DT_SINGLELINE);
        }
        let (name, print) = named(&row.server);
        y = draw::clamped(dc, &fonts.bold, theme.ink, name, left, y, room, 2, paint);
        if !print.is_empty() {
            y = draw::clamped(dc, &fonts.mono, theme.dim, print, left, y, right, 2, paint);
        }
        // The key is never pushed out by a long name: the name gets what is left.
        let key = format!(" \u{b7} {}", row.key);
        let (key_width, line) = draw::size(dc, &fonts.body, &key);
        let (who_width, _) = draw::size(dc, &fonts.body, &row.who);
        let format = DT_SINGLELINE | DT_END_ELLIPSIS;
        if key_width < (right - left) * 2 / 3 {
            if paint {
                let end = (left + who_width).min(right - key_width);
                let area = |from, to| RECT { left: from, top: y, right: to, bottom: y + line };
                draw::words(dc, &fonts.body, theme.dim, &row.who, area(left, end), format);
                draw::words(dc, &fonts.body, theme.dim, &key, area(end, right), format);
            }
            y += line;
        } else {
            y = draw::clamped(dc, &fonts.body, theme.dim, &row.who, left, y, right, 1, paint);
            y = draw::clamped(dc, &fonts.body, theme.dim, &row.key, left, y, right, 2, paint);
        }
        let mono = draw::size(dc, &fonts.mono, "Ag").1;
        if paint {
            let area = RECT { left, top: y + px(1, dpi), right, bottom: y + px(1, dpi) + mono };
            draw::words(dc, &fonts.mono, theme.dim, &row.command, area, format);
        }
        y += mono + px(1, dpi);
        if let Some(warning) = row.warning {
            y = draw::wrapped(dc, &fonts.body, theme.warn, warning, left, y + px(1, dpi), right, paint);
        }
        y + px(10, dpi)
    }
}

/// An entry of two lines, with a line above it: `title` and fainter `about`, and at the right `outcome` with `when`
/// under it. `lines`: how many each of `title` and `about` may take. `room`: kept free at the right for buttons. Returns
/// where it ends.
///
/// # Safety
/// `dc` must be a valid device context.
#[allow(clippy::too_many_arguments)]
pub(super) unsafe fn entry(
    dc: HDC,
    (title, about): (&str, &str),
    (outcome, when): (&str, &str),
    theme: &Theme,
    fonts: &Fonts,
    dpi: i32,
    width: i32,
    top: i32,
    room: i32,
    lines: i32,
    paint: bool,
) -> i32 {
    // SAFETY: the caller's context.
    unsafe {
        let line = draw::size(dc, &fonts.body, "Ag").1;
        let tail = draw::size(dc, &fonts.body, outcome).0.max(draw::size(dc, &fonts.body, when).0);
        let tail = tail.min(width / 2);
        let right = width - room - if tail > 0 && !(outcome.is_empty() && when.is_empty()) { tail + px(10, dpi) } else { 0 };
        let mut y = top + px(10, dpi);
        if paint {
            draw::fill(dc, RECT { left: 0, top, right: width, bottom: top + px(1, dpi).max(1) }, theme.line);
            let area = |at| RECT { left: width - room - tail, top: at, right: width - room, bottom: at + line };
            let format = DT_RIGHT | DT_SINGLELINE | DT_END_ELLIPSIS;
            draw::words(dc, &fonts.body, theme.ink, outcome, area(y), format);
            let under = if outcome.is_empty() { y } else { y + line };
            draw::words(dc, &fonts.body, theme.dim, when, area(under), format);
        }
        y = draw::clamped(dc, &fonts.bold, theme.ink, title, 0, y, right, lines, paint);
        if !about.is_empty() {
            y = draw::clamped(dc, &fonts.body, theme.dim, about, 0, y, right, lines, paint);
        }
        let least = if outcome.is_empty() || when.is_empty() { 0 } else { top + px(10, dpi) + 2 * line };
        y.max(least) + px(10, dpi)
    }
}

/// # Safety
/// `dc` must be a valid device context.
#[allow(clippy::too_many_arguments)]
pub(super) unsafe fn history(
    dc: HDC,
    line: &HistoryLine,
    when: &str,
    theme: &Theme,
    fonts: &Fonts,
    dpi: i32,
    width: i32,
    top: i32,
    paint: bool,
) -> i32 {
    // SAFETY: the caller's context.
    unsafe {
        let words = (line.title.as_str(), line.about.as_str());
        entry(dc, words, (&line.outcome, when), theme, fonts, dpi, width, top, 0, 1, paint)
    }
}

/// The height of every line of History, so that only what can be seen has to be laid out.
///
/// # Safety
/// `dc` must be a valid device context.
pub(super) unsafe fn history_height(dc: HDC, fonts: &Fonts, dpi: i32) -> i32 {
    // SAFETY: the caller's context.
    2 * unsafe { draw::size(dc, &fonts.body, "Ag").1 } + px(20, dpi)
}
