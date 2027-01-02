//! The prompt: what waits for an answer, at the bottom right. It comes up in front but without the keyboard, so that
//! nothing the user is typing can answer it. Which layout shows and which clicks count is decided by [`Waiting`]; here it
//! is only made to look so. The same rule as in `ui` holds: the shared state is borrowed only between Win32 calls, never
//! across one.
//!
//! The buttons are made anew whenever the layout changes, each for one request, so that a button that is held down
//! cannot come to stand for another.

use keygate_core::machine::RequestId;
use keygate_win::broker::{Clock, Job, Msg, RowView, VaultView};
use keygate_win::text::{self, LOCKED_REQUEST, SHARED_COVERS};
use keygate_win::waiting::{Layout, Waiting};
use windows::Win32::Foundation::{HWND, LPARAM, LRESULT, POINT, RECT, WPARAM};
use windows::Win32::Graphics::Dwm::{DWMWA_BORDER_COLOR, DWMWA_WINDOW_CORNER_PREFERENCE, DWMWCP_ROUND, DwmSetWindowAttribute};
use windows::Win32::Graphics::Gdi::*;
use windows::Win32::System::LibraryLoader::GetModuleHandleW;
use windows::Win32::UI::Controls::{DRAWITEMSTRUCT, ODS_DISABLED, ODS_FOCUS, ODS_NOFOCUSRECT, ODS_SELECTED, SetWindowTheme};
use windows::Win32::UI::Input::KeyboardAndMouse::SetFocus;
use windows::Win32::UI::WindowsAndMessaging::*;
use windows::core::{PCWSTR, Result, w};

use super::controls::{self, button, child, destroy, enable, now, place, rect, set_text};
use super::draw::{self, Look, Press, ROUND, Sides, dpi_of, fonts, px};
use super::paint;
use super::sys::SystemClock;
use super::times;
use super::ui::{state, tell};

// The command ids, which the `scripts/e2e-*.sh` also use. Esc and the X are IDCANCEL (2).
/// The controls of the row at position `n` (0 is the oldest) are `ID_ROWS + 10 * n` plus one of those below.
const ID_ROWS: usize = 1000;
/// In the list the tick box; large, the text of the request.
const TICK: usize = 0;
const ONCE: usize = 1;
const WINDOW: usize = 2;
const DENY: usize = 3;
/// The arrow beside the time, for the other times.
const MORE: usize = 4;
/// The words of a row of the list, which show it large.
const OPEN: usize = 5;
/// Room between a row's countdown and the scroll bar, when there is one.
const BESIDE_BAR: i32 = 8;
const ID_APPROVE_TICKED: usize = 301;
const ID_DENY_ALL: usize = 302;
const ID_UNLOCK: usize = 320;
const ID_TIMES: usize = 325;
const ID_BACK: usize = 326;
/// The sentence that says the vault is locked.
const ID_LOCKED: usize = 327;
/// The sentence that says what a time is for.
const ID_COVERS: usize = 329;
/// "3 requests".
const ID_TITLE: usize = 328;
/// The scrolling area: the command, or the rows of the list.
const ID_LIST: usize = 400;
const ID_CLOSE: usize = IDCANCEL.0 as usize;

const TIMER: usize = 1;
const TICK_MS: u32 = 100;
const WM_RELAYOUT: u32 = WM_APP + 2;
/// Sizes at 96 DPI.
const WIDTH: i32 = 364;
const PAD: i32 = 16;
const INNER: i32 = WIDTH - 2 * PAD;
const HEADER: i32 = 44;
const BUTTON: i32 = 34;
const GAP: i32 = 8;
const EDGE: i32 = 12;
/// What a row's words leave free beside the tick.
const TICK_COLUMN: i32 = 30;
const SS_OWNERDRAW: u32 = 0x0d;

#[derive(Clone, Copy)]
struct Control {
    window: HWND,
    id: usize,
    /// The one request it was made for.
    row: Option<RequestId>,
}

/// What the controls were made for. When this changes, so does where things are.
#[derive(Clone, PartialEq, Eq)]
struct Shape {
    layout: Layout,
    locked: bool,
    rows: Vec<RequestId>,
    dpi: i32,
}

#[derive(Clone)]
pub struct PromptView {
    pub window: HWND,
    list: HWND,
    dark: bool,
    built: Option<Shape>,
    controls: Vec<Control>,
    content: i32,
    scroll: i32,
    /// Top and height of each row of the list, as if not scrolled.
    rows: Vec<(RequestId, i32, i32)>,
    /// What was last painted of what changes with time.
    painted: String,
}

fn view() -> Option<PromptView> {
    state(|s| s.prompt.clone()).flatten()
}

fn with_view<T>(f: impl FnOnce(&mut PromptView) -> T) -> Option<T> {
    state(|s| s.prompt.as_mut().map(f)).flatten()
}

fn waiting<T>(f: impl FnOnce(&mut Waiting) -> T) -> Option<T> {
    state(|s| f(&mut s.waiting))
}

fn row_view(id: RequestId) -> Option<RowView> {
    waiting(|w| w.rows().iter().find(|r| r.view.id == id).map(|r| r.view.clone())).flatten()
}

fn vault() -> Option<VaultView> {
    state(|s| s.vault.clone()).flatten()
}

fn unlock_label() -> String {
    let vault = vault().unwrap_or(VaultView {
        unlocked_until: None,
        time: keygate_core::machine::VaultTime::Hours20,
        problem: None,
        phone: None,
    });
    text::unlock_label(&vault)
}

/// Makes the window, hidden. It lives as long as the program.
pub fn create() -> Result<PromptView> {
    // SAFETY: our own classes, registered with procedures of the required signature; all strings are constants.
    unsafe {
        let instance = GetModuleHandleW(None)?.into();
        for (name, procedure) in [(w!("keygate-prompt"), prompt_procedure as _), (w!("keygate-scroll"), list_procedure as _)] {
            let class = WNDCLASSW {
                lpfnWndProc: Some(procedure),
                hInstance: instance,
                lpszClassName: name,
                hCursor: LoadCursorW(None, IDC_ARROW)?,
                hIcon: LoadIconW(Some(instance), super::ui::ICON)?,
                ..Default::default()
            };
            if RegisterClassW(&class) == 0 {
                return Err(windows::core::Error::from_thread());
            }
        }
        // No frame: the X is a button of ours, so that it is where the design has it.
        let window = CreateWindowExW(
            WS_EX_CONTROLPARENT,
            w!("keygate-prompt"),
            w!("Keygate"),
            WS_POPUP | WS_CLIPCHILDREN,
            0,
            0,
            100,
            100,
            None,
            None,
            Some(instance),
            None,
        )?;
        let corners = DWMWCP_ROUND;
        let _ = DwmSetWindowAttribute(
            window,
            DWMWA_WINDOW_CORNER_PREFERENCE,
            (&raw const corners).cast(),
            size_of_val(&corners) as u32,
        );
        let list = child(window, w!("keygate-scroll"), "", WS_CLIPCHILDREN.0 | WS_VSCROLL.0, WS_EX_CONTROLPARENT, ID_LIST)?;
        Ok(PromptView {
            window,
            list,
            dark: false,
            built: None,
            controls: vec![],
            content: 0,
            scroll: 0,
            rows: vec![],
            painted: String::new(),
        })
    }
}

/// How the window has to change.
#[derive(Clone, Copy, PartialEq, Eq)]
pub enum Raise {
    Keep,
    /// A new prompt while Hello is up for something else: behind the window that has the keyboard, which may be Hello's.
    Quiet,
    /// Back to the front, without the keyboard.
    Front,
}

fn shape(view: &PromptView) -> Option<Shape> {
    let dpi = dpi_of(view.window);
    waiting(|w| Shape { layout: w.layout(), locked: w.locked(), rows: w.rows().iter().map(|r| r.view.id).collect(), dpi })
}

/// Makes the window show what the state says.
pub fn sync(raise: Raise) {
    if state(|s| s.slint_ui.is_some()) == Some(true) {
        return;
    }
    let Some(view) = view() else { return };
    let Some((visible, topmost)) = waiting(|w| (w.visible(), w.topmost())) else { return };
    // SAFETY: our own windows.
    unsafe {
        if !visible {
            let _ = KillTimer(Some(view.window), TIMER);
            let _ = ShowWindow(view.window, SW_HIDE);
            clear();
            return;
        }
        let fresh = !IsWindowVisible(view.window).as_bool();
        if fresh {
            let dark = super::setup::dark_mode();
            with_view(|v| (v.dark, v.built, v.scroll) = (dark, None, 0));
            // On the screen with the mouse, first, so that the DPI is that screen's.
            let work = pointer_work_area();
            let _ = SetWindowPos(view.window, None, work.left, work.top, 0, 0, SWP_NOSIZE | SWP_NOZORDER | SWP_NOACTIVATE);
        }
        if IsIconic(view.window).as_bool() {
            waiting(|w| w.reappeared(SystemClock.now()));
            let _ = ShowWindow(view.window, SW_SHOWNOACTIVATE);
        }
        let Some(current) = self::view() else { return };
        if shape(&current) != current.built {
            build();
            layout(fresh);
        }
        // The order of windows changes only when this has to come or go from the front, so that a repaint never covers
        // Hello's prompt.
        let is_topmost = GetWindowLongW(view.window, GWL_EXSTYLE) as u32 & WS_EX_TOPMOST.0 != 0;
        let flags = SWP_NOMOVE | SWP_NOSIZE | SWP_NOACTIVATE;
        if topmost != is_topmost || raise == Raise::Front && topmost {
            let above = if topmost { HWND_TOPMOST } else { HWND_NOTOPMOST };
            let _ = SetWindowPos(view.window, Some(above), 0, 0, 0, 0, flags);
        }
        if !IsWindowVisible(view.window).as_bool() {
            // Never with the keyboard.
            let _ = ShowWindow(view.window, SW_SHOWNOACTIVATE);
        }
        // Setting it again only restarts it.
        SetTimer(Some(view.window), TIMER, TICK_MS, None);
        if raise == Raise::Quiet {
            let front = GetForegroundWindow();
            // Behind a topmost window would make this one topmost too, and it is below that anyway.
            if !front.is_invalid() && front != view.window && GetWindowLongW(front, GWL_EXSTYLE) as u32 & WS_EX_TOPMOST.0 == 0 {
                let _ = SetWindowPos(view.window, Some(front), 0, 0, 0, 0, flags);
            }
        }
        let _ = InvalidateRect(Some(view.window), None, false);
    }
    update();
}

/// The controls of the last layout go.
fn clear() {
    let old = with_view(|v| {
        v.built = None;
        std::mem::take(&mut v.controls)
    });
    for control in old.unwrap_or_default() {
        destroy(control.window);
    }
}

/// What is said between the request and the buttons, and the control that says it.
fn note(shape: &Shape) -> Option<(usize, &'static str)> {
    let timed = |id| row_view(id).filter(|row| text::request(row).allow.is_some());
    match shape.layout {
        _ if shape.locked => Some((ID_LOCKED, LOCKED_REQUEST)),
        Layout::One { id, .. } => timed(id).map(|row| (ID_COVERS, text::covers(&row))),
        _ => None,
    }
}

/// Makes the controls of the layout, in the order of the Tab key.
fn build() {
    clear();
    let Some(view) = view() else { return };
    let Some(shape) = shape(&view) else { return };
    let mut controls = vec![];
    let mut add = |parent: HWND, id: usize, row: Option<RequestId>, label: &str| {
        if let Ok(window) = button(parent, id, label) {
            controls.push(Control { window, id, row });
        }
    };
    let text =
        |parent: HWND, id: usize, label: &str| child(parent, w!("STATIC"), label, SS_OWNERDRAW, WINDOW_EX_STYLE(0), id).ok();
    let mut texts: Vec<(HWND, usize, Option<RequestId>)> = vec![];
    match shape.layout {
        Layout::Hidden => {}
        Layout::One { id, back } => {
            let at = shape.rows.iter().position(|&r| r == id).unwrap_or(0);
            let base = ID_ROWS + 10 * at;
            if back {
                add(view.window, ID_BACK, None, &format!("\u{2039} Back to the list ({})", shape.rows.len()));
            }
            let Some(row) = row_view(id) else { return };
            let request = text::request(&row);
            if let Some(words) = text(view.window, base + TICK, &text::sentence(&row, None)) {
                texts.push((words, base + TICK, Some(id)));
            }
            if shape.locked {
                add(view.window, base + DENY, Some(id), "Deny");
                add(view.window, ID_UNLOCK, None, &unlock_label());
                add(view.window, ID_TIMES, None, "Other unlock times");
            } else {
                add(view.window, base + DENY, Some(id), "Deny");
                add(view.window, base + ONCE, Some(id), "Allow once");
                if let Some(label) = &request.allow {
                    add(view.window, base + WINDOW, Some(id), label);
                    add(view.window, base + MORE, Some(id), "Other times");
                }
            }
        }
        Layout::List => {
            for (at, &id) in shape.rows.iter().enumerate() {
                let Some(row) = row_view(id) else { continue };
                let ticked = waiting(|w| w.rows().get(at).is_some_and(|r| r.ticked)) == Some(true);
                add(view.list, ID_ROWS + 10 * at + TICK, Some(id), &text::row_name(&row, ticked));
                let words = text::listed(&row);
                add(
                    view.list,
                    ID_ROWS + 10 * at + OPEN,
                    Some(id),
                    &format!("Show {}, {}, {}", words.server, words.who, words.key),
                );
            }
            if let Some(title) = text(view.window, ID_TITLE, &format!("{} requests", shape.rows.len())) {
                texts.push((title, ID_TITLE, None));
            }
            add(view.window, ID_DENY_ALL, None, "Deny all");
            if shape.locked {
                add(view.window, ID_UNLOCK, None, &unlock_label());
                add(view.window, ID_TIMES, None, "Other unlock times");
            } else {
                add(view.window, ID_APPROVE_TICKED, None, "Allow selected once (0)");
            }
        }
    }
    if let Some((id, words)) = note(&shape)
        && let Some(sentence) = text(view.window, id, words)
    {
        texts.push((sentence, id, None));
    }
    add(view.window, ID_CLOSE, None, "Close");
    controls.extend(texts.into_iter().map(|(window, id, row)| Control { window, id, row }));
    with_view(|v| (v.controls, v.built) = (controls, Some(shape)));
}

fn work_area(monitor: HMONITOR) -> RECT {
    let mut info = MONITORINFO { cbSize: size_of::<MONITORINFO>() as u32, ..Default::default() };
    // SAFETY: a structure of the stated size.
    let _ = unsafe { GetMonitorInfoW(monitor, &mut info) };
    info.rcWork
}

fn pointer_work_area() -> RECT {
    let mut cursor = POINT::default();
    // SAFETY: a local structure.
    unsafe {
        let _ = GetCursorPos(&mut cursor);
        work_area(MonitorFromPoint(cursor, MONITOR_DEFAULTTOPRIMARY))
    }
}

fn find_control(view: &PromptView, id: usize) -> Option<HWND> {
    view.controls.iter().find(|c| c.id == id).map(|c| c.window)
}

/// Measures everything and sizes the window. It is held by its bottom right corner; `corner`: that of the screen with the
/// pointer, else where it is now.
fn layout(corner: bool) {
    let Some(view) = view() else { return };
    let Some(shape) = view.built.clone() else { return };
    let dpi = shape.dpi;
    let theme = draw::theme(view.dark);
    let fonts = fonts(dpi);
    let (width, inner, left) = (px(WIDTH, dpi), px(INNER, dpi), px(PAD, dpi));
    let (tall, gap) = (px(BUTTON, dpi), px(GAP, dpi));
    // SAFETY: our own window; the device context is released after use.
    let (work, mut at) = unsafe {
        let mut at = RECT::default();
        let _ = GetWindowRect(view.window, &mut at);
        (work_area(MonitorFromWindow(view.window, MONITOR_DEFAULTTONEAREST)), at)
    };
    if corner {
        at.right = work.right - px(EDGE, dpi);
        at.bottom = work.bottom - px(EDGE, dpi);
    }
    let place_at = |id: usize, area: Option<RECT>| {
        if let Some(control) = find_control(&view, id) {
            place(control, area);
        }
    };
    // SAFETY: a context of our own window, released below.
    let dc = unsafe { GetDC(Some(view.window)) };
    let mut y = px(HEADER, dpi);
    place_at(ID_CLOSE, Some(rect(width - px(32, dpi), px(10, dpi), px(24, dpi), px(24, dpi))));
    if matches!(shape.layout, Layout::One { back: true, .. }) {
        // SAFETY: a valid context.
        let label = unsafe { draw::size(dc, &fonts.body, "\u{2039} Back to the list (16)").0 };
        place_at(ID_BACK, Some(rect(px(8, dpi), y + px(2, dpi), label + px(12, dpi), px(28, dpi))));
        y += px(32, dpi);
    }
    y += px(10, dpi);

    // What scrolls: the command of the large layout, or the rows of the list.
    let mut rows = vec![];
    let large = match shape.layout {
        Layout::One { id, .. } => Some(shape.rows.iter().position(|&r| r == id).unwrap_or(0)),
        _ => None,
    };
    let mut content = 0;
    let row_views: Vec<RowView> = shape.rows.iter().filter_map(|&id| row_view(id)).collect();
    if let Some(at_row) = large {
        if let Some(row) = row_views.get(at_row) {
            let request = text::request(row);
            // SAFETY: a valid context.
            let height = unsafe { paint::request(dc, &request, &theme, &fonts, dpi, inner, false) };
            place_at(ID_ROWS + 10 * at_row + TICK, Some(rect(left, y, inner, height)));
            y += height + px(14, dpi);
            // SAFETY: a valid context.
            content = unsafe { paint::command(dc, &request.command, &theme, &fonts, dpi, inner, 0, false) };
        }
    } else {
        // SAFETY: a valid context.
        let line = unsafe { draw::size(dc, &fonts.heading, "Ag").1 };
        place_at(ID_TITLE, Some(rect(left, y, inner, line)));
        y += line + px(6, dpi);
    }

    // What follows below, whose height decides how much room the scrolling area has.
    let note = note(&shape);
    let note_height = note.map_or(0, |(id, words)| {
        let font = if id == ID_LOCKED { &fonts.body } else { &fonts.small };
        // SAFETY: a valid context.
        (unsafe { draw::wrapped(dc, font, theme.ink, words, 0, 0, inner, false) }) + px(14, dpi)
    });
    let request = large.and_then(|n| row_views.get(n)).map(text::request);
    let lines = match &request {
        Some(r) if shape.locked || r.allow.is_some() => 2,
        Some(_) => 1,
        None if shape.locked => 2,
        None => 1,
    };
    let below = note_height + px(16, dpi) + lines * tall + (lines - 1) * gap + px(PAD, dpi);
    let room = (work.bottom - work.top - 2 * px(EDGE, dpi) - y - below).max(px(48, dpi));

    let list_width = inner;
    if large.is_none() {
        let measure = |width: i32| -> Vec<i32> {
            row_views
                .iter()
                .map(|row| {
                    let words = text::listed(row);
                    let from = px(TICK_COLUMN, dpi);
                    // SAFETY: a valid context.
                    unsafe { paint::listed(dc, &words, "", &theme, &fonts, dpi, from, 0, width, false) }
                })
                .collect()
        };
        let mut heights = measure(list_width);
        if heights.iter().sum::<i32>() > room {
            // SAFETY: takes numbers.
            let bar = unsafe { windows::Win32::UI::HiDpi::GetSystemMetricsForDpi(SM_CXVSCROLL, dpi as u32) };
            heights = measure(list_width - bar - px(BESIDE_BAR, dpi));
        }
        for (&id, height) in shape.rows.iter().zip(heights) {
            rows.push((id, content, height));
            content += height;
        }
    }
    // SAFETY: the context from above.
    unsafe { ReleaseDC(Some(view.window), dc) };

    let shown = content.min(room);
    place(view.list, Some(rect(left, y, list_width, shown)));
    let scroll = controls::scroll_bar(view.list, view.scroll, content);
    with_view(|v| (v.content, v.scroll, v.rows) = (content, scroll, rows));
    y += shown;
    if let Some((id, _)) = note {
        place_at(id, Some(rect(left, y + px(14, dpi), inner, note_height - px(14, dpi))));
        y += note_height;
    }
    y += px(16, dpi);

    // The buttons.
    // SAFETY: a context of our own window.
    let dc = unsafe { GetDC(Some(view.window)) };
    // SAFETY: a valid context.
    let fit = |label: &str| unsafe { (draw::size(dc, &fonts.body, label).0 + px(26, dpi)).max(px(68, dpi)) };
    let arrow = px(32, dpi);
    let split = |main: usize, other: usize, y: i32| {
        place_at(main, Some(rect(left, y, inner - arrow - px(1, dpi), tall)));
        place_at(other, Some(rect(left + inner - arrow, y, arrow, tall)));
    };
    let pair = |first: usize, second: usize, first_width: i32, y: i32| {
        place_at(first, Some(rect(left, y, first_width, tall)));
        place_at(second, Some(rect(left + first_width + gap, y, inner - first_width - gap, tall)));
    };
    match large {
        Some(n) => {
            let base = ID_ROWS + 10 * n;
            if shape.locked {
                place_at(base + DENY, Some(rect(left, y, fit("Deny"), tall)));
                split(ID_UNLOCK, ID_TIMES, y + tall + gap);
            } else if request.as_ref().is_some_and(|r| r.warning.is_some()) {
                pair(base + ONCE, base + DENY, (inner - gap) / 2, y);
            } else {
                pair(base + DENY, base + ONCE, fit("Deny"), y);
                split(base + WINDOW, base + MORE, y + tall + gap);
            }
        }
        None => {
            if shape.locked {
                place_at(ID_DENY_ALL, Some(rect(left, y, fit("Deny all"), tall)));
                split(ID_UNLOCK, ID_TIMES, y + tall + gap);
            } else {
                pair(ID_DENY_ALL, ID_APPROVE_TICKED, fit("Deny all"), y);
            }
        }
    }
    // SAFETY: the context from above.
    unsafe { ReleaseDC(Some(view.window), dc) };
    y += lines * tall + (lines - 1) * gap + px(PAD, dpi);

    // SAFETY: our own window.
    unsafe {
        let _ = SetWindowPos(
            view.window,
            None,
            at.right - width,
            (at.bottom - y).max(work.top),
            width,
            y,
            SWP_NOZORDER | SWP_NOACTIVATE,
        );
        let unknown = request.as_ref().is_some_and(|r| r.warning.is_some());
        let border = if theme.contrast {
            theme.ink
        } else if unknown {
            theme.warn
        } else {
            theme.line
        };
        let colour = draw::colour(border);
        let _ = DwmSetWindowAttribute(view.window, DWMWA_BORDER_COLOR, (&raw const colour).cast(), size_of_val(&colour) as u32);
        let _ = SetWindowTheme(view.list, if theme.dark { w!("DarkMode_Explorer") } else { w!("Explorer") }, PCWSTR::null());
    }
    place_rows();
}

/// Moves the list's controls to where it is scrolled to, and repaints it.
fn place_rows() {
    let Some(view) = view() else { return };
    let Some(shape) = view.built else { return };
    let dpi = shape.dpi;
    let width = controls::client(view.list).right;
    for (at, &(_, top, height)) in view.rows.iter().enumerate() {
        let top = top - view.scroll;
        let base = ID_ROWS + 10 * at;
        if let Some(tick) = view.controls.iter().find(|c| c.id == base + TICK) {
            place(tick.window, Some(rect(0, top + px(11, dpi), px(20, dpi), px(20, dpi))));
        }
        if let Some(open) = view.controls.iter().find(|c| c.id == base + OPEN) {
            let from = px(TICK_COLUMN, dpi);
            let line = px(1, dpi).max(1);
            place(open.window, Some(rect(from, top + line, width - from, height - line)));
        }
    }
    // SAFETY: our own window.
    let _ = unsafe { InvalidateRect(Some(view.list), None, false) };
}

fn scroll_to(position: i32) {
    let Some(view) = view() else { return };
    let at = controls::scroll_bar(view.list, position, view.content);
    if at != view.scroll {
        with_view(|v| v.scroll = at);
        place_rows();
        update();
    }
}

/// The requests that the user can see all of: in the scrolled area, on the screen, in a window that is shown.
fn in_view(view: &PromptView) -> Vec<RequestId> {
    // SAFETY: our own windows.
    unsafe {
        if IsIconic(view.window).as_bool() {
            waiting(|w| w.reappeared(SystemClock.now()));
        }
        if !IsWindowVisible(view.window).as_bool() || IsIconic(view.window).as_bool() {
            return vec![];
        }
        let work = work_area(MonitorFromWindow(view.window, MONITOR_DEFAULTTONEAREST));
        let mut whole = RECT::default();
        let _ = GetWindowRect(view.window, &mut whole);
        if let Some(Layout::One { id, .. }) = view.built.as_ref().map(|s| s.layout) {
            let on_screen = whole.top >= work.top && whole.bottom <= work.bottom;
            return if on_screen { vec![id] } else { vec![] };
        }
        let height = controls::client(view.list).bottom;
        let mut origin = POINT::default();
        let _ = ClientToScreen(view.list, &mut origin);
        view.rows
            .iter()
            .filter(|&&(_, top, tall)| {
                let top = top - view.scroll;
                let bottom = top + tall;
                top >= 0 && bottom <= height && origin.y + top >= work.top && origin.y + bottom <= work.bottom
            })
            .map(|&(id, ..)| id)
            .collect()
    }
}

/// What changes as time passes: which rows count as seen, the countdowns and what can be clicked.
pub fn update() {
    let Some(view) = view() else { return };
    let Some(shape) = view.built.clone() else { return };
    let now = now();
    let visible = in_view(&view);
    let Some((count, deaf, blocked, unlock)) = waiting(|w| {
        w.seen(&visible, now);
        (w.refresh(now), w.deaf(now), w.blocked(), w.may_unlock(now))
    }) else {
        return;
    };
    for control in &view.controls {
        let row = (ID_ROWS..2000).contains(&control.id).then(|| (control.id - ID_ROWS) % 10);
        match (control.id, row) {
            (ID_APPROVE_TICKED, _) => {
                set_text(control.window, &format!("Allow selected once ({count})"));
                enable(control.window, count > 0 && !blocked && !deaf);
            }
            (ID_DENY_ALL | ID_BACK, _) => enable(control.window, !deaf),
            (ID_UNLOCK | ID_TIMES, _) => {
                if control.id == ID_UNLOCK {
                    set_text(control.window, &unlock_label());
                }
                enable(control.window, unlock && !state(|s| s.vault_busy).unwrap_or(false));
            }
            (_, Some(ONCE | WINDOW | MORE)) => enable(control.window, !deaf && !blocked),
            (_, Some(DENY | OPEN)) => enable(control.window, !deaf),
            (_, Some(TICK)) if shape.layout == Layout::List => enable(control.window, !deaf && !shape.locked),
            _ => {}
        }
    }
    // The words of the list's area, for screen readers and tests.
    let said = waiting(|w| match w.layout() {
        Layout::One { id, .. } => w
            .rows()
            .iter()
            .find(|r| r.view.id == id)
            .map(|r| format!("{}: {}", text::COMMAND_LABEL, r.view.command))
            .unwrap_or_default(),
        _ => w.rows().iter().map(|r| text::row_name(&r.view, r.ticked)).collect::<Vec<_>>().join("\r\n"),
    });
    set_text(view.list, &said.unwrap_or_default());
    let painted = waiting(|w| {
        let left: Vec<String> = w.rows().iter().map(|r| text::countdown(r.view.until, now)).collect();
        format!("{} {}", left.join("/"), w.blocked())
    })
    .unwrap_or_default();
    if painted != view.painted {
        with_view(|v| v.painted = painted);
        // SAFETY: our own windows.
        unsafe {
            let _ = InvalidateRect(Some(view.window), None, false);
            for control in view.controls.iter().filter(|c| (ID_ROWS..2000).contains(&c.id) && (c.id - ID_ROWS) % 10 == OPEN) {
                let _ = InvalidateRect(Some(control.window), None, false);
            }
        }
    }
}

/// The request a command stands for: the one its control was made for. A command without a control, as a test sends it,
/// stands for the row at that position; one from a control that is gone stands for nothing.
fn row_of(id: usize, from: HWND) -> Option<RequestId> {
    let view = view()?;
    if from.is_invalid() {
        let bound = view.controls.iter().find(|c| c.id == id).and_then(|c| c.row);
        return bound.or_else(|| waiting(|w| w.rows().get((id - ID_ROWS) / 10).map(|r| r.view.id)).flatten());
    }
    view.controls.iter().find(|c| c.window == from).and_then(|c| c.row)
}

/// The menu of other times, and what is picked from it.
fn other_time(row: RequestId) {
    let Some(view) = view() else { return };
    // Not if the click came too soon after something moved.
    let Some(current) = waiting(|w| w.time_of(row, now())).flatten() else { return };
    let button = view.controls.iter().find(|c| c.row == Some(row) && (c.id - ID_ROWS) % 10 == MORE);
    let Some(button) = button.map(|c| c.window) else { return };
    let Some(time) = times::pick(button, current) else { return };
    // By the request, as the rows may have changed while the menu was open.
    if let Some((rows, choice)) = waiting(|w| w.window(row, time, now())).flatten() {
        tell(Msg::Click { rows, choice });
    }
}

fn may_unlock() -> bool {
    waiting(|w| w.may_unlock(now())) == Some(true) && state(|s| s.vault_busy || s.forms.hello()) == Some(false)
}

/// A button or a key. What it does, if anything, is up to [`Waiting`].
fn command(id: usize, from: HWND) {
    let now = now();
    let unlock = |time| tell(Msg::Manage { ticket: 0, job: Job::Unlock { time } });
    let click = match id {
        ID_APPROVE_TICKED => waiting(|w| w.approve_ticked(now)).flatten(),
        ID_DENY_ALL => waiting(|w| w.deny_all(now)).flatten(),
        // Esc arrives as IDCANCEL, as the X does. Enter arrives as IDOK, which is nothing: there is no default button.
        ID_CLOSE => waiting(|w| w.close(now)).flatten(),
        ID_BACK => {
            waiting(|w| w.back(now));
            None
        }
        ID_UNLOCK => {
            if may_unlock()
                && let Some(vault) = vault()
            {
                unlock(vault.time);
            }
            None
        }
        ID_TIMES => {
            let button = view().and_then(|v| find_control(&v, ID_TIMES));
            if may_unlock()
                && let (Some(button), Some(vault)) = (button, vault())
                && let Some(time) = times::pick_unlock(button, vault.time)
                // Not if something came up while the menu was open.
                && may_unlock()
            {
                unlock(time);
            }
            None
        }
        ID_ROWS..2000 => {
            let Some(row) = row_of(id, from) else { return };
            match (id - ID_ROWS) % 10 {
                TICK => {
                    waiting(|w| w.tick(row, now));
                    None
                }
                OPEN => {
                    waiting(|w| w.open_row(row, now));
                    None
                }
                ONCE => waiting(|w| w.once(row, now)).flatten(),
                WINDOW => waiting(|w| w.time_of(row, now).and_then(|t| w.window(row, t, now))).flatten(),
                DENY => waiting(|w| w.deny(row, now)).flatten(),
                MORE => {
                    other_time(row);
                    None
                }
                _ => None,
            }
        }
        _ => None,
    };
    if let Some((rows, choice)) = click {
        tell(Msg::Click { rows, choice });
    }
    super::window::sync(super::window::Show::Keep);
    sync(Raise::Keep);
    // Ticks are drawn from the state, not from a change of text.
    if let Some(view) = view() {
        for control in view.controls.iter().filter(|c| (ID_ROWS..2000).contains(&c.id)) {
            if (control.id - ID_ROWS) % 10 == TICK
                && let Some((row, ticked)) =
                    waiting(|w| w.rows().get((control.id - ID_ROWS) / 10).map(|r| (r.view.clone(), r.ticked))).flatten()
                && view.built.as_ref().is_some_and(|s| s.layout == Layout::List)
            {
                set_text(control.window, &text::row_name(&row, ticked));
                // SAFETY: our own control.
                let _ = unsafe { InvalidateRect(Some(control.window), None, false) };
            }
        }
    }
}

/// The row whose control got the keyboard is scrolled to.
fn reveal(id: usize) {
    let Some(view) = view() else { return };
    if !(ID_ROWS..2000).contains(&id) {
        return;
    }
    let Some(&(_, top, tall)) = view.rows.get((id - ID_ROWS) / 10) else { return };
    let height = controls::client(view.list).bottom;
    if top < view.scroll {
        scroll_to(top);
    } else if top + tall > view.scroll + height {
        scroll_to((top + tall - height).min(top));
    }
}

fn paint_window(window: HWND) {
    let Some(view) = view() else { return };
    let theme = draw::theme(view.dark);
    let dpi = dpi_of(window);
    let fonts = fonts(dpi);
    let now = now();
    let Some((hello, left, unknown)) = waiting(|w| {
        let (left, unknown) = match w.layout() {
            Layout::One { id, .. } => match w.rows().iter().find(|r| r.view.id == id) {
                Some(r) => (Some(r.view.until), Some(text::request(&r.view).warning.is_some())),
                None => (None, None),
            },
            _ => (None, None),
        };
        (w.blocked(), left.map(|until| format!("{} left", text::countdown(until, now))), unknown)
    }) else {
        return;
    };
    draw::buffered(window, |dc, area| {
        // SAFETY: the context of this paint.
        unsafe {
            draw::fill(dc, area, theme.bg);
            let header_h = px(HEADER, dpi);
            let hair = px(1, dpi).max(1);
            let icon_side = px(16, dpi);
            draw::icon(dc, px(14, dpi), (header_h - icon_side) / 2, icon_side, theme.dark);
            let format = DT_SINGLELINE | DT_VCENTER;
            let mut x = px(36, dpi);
            if hello {
                let line = rect(x, 0, px(220, dpi), header_h);
                draw::words(dc, &fonts.small_bold, theme.accent, text::WAITING_HELLO, line, format);
            } else {
                let brand_w = draw::size(dc, &fonts.small_bold, "Keygate").0;
                let line = rect(x, 0, brand_w + px(4, dpi), header_h);
                draw::words(dc, &fonts.small_bold, theme.ink, "Keygate", line, format);
                x += brand_w + px(10, dpi);
                if let Some(is_unknown) = unknown {
                    let (label, fg, bg, dot) = if is_unknown {
                        ("Unknown host", theme.warn, theme.warn_bg, Some(theme.warn))
                    } else {
                        ("Known host", theme.good, theme.good_bg, Some(theme.good))
                    };
                    let (_, pill_h) = draw::pill_size(dc, &fonts, label, true, dpi);
                    draw::pill(dc, x, (header_h - pill_h) / 2, label, fg, bg, dot, &theme, &fonts, dpi, theme.bg);
                }
            }
            if let Some(left) = &left {
                let (pill_w, pill_h) = draw::pill_size(dc, &fonts, left, false, dpi);
                let pill_x = area.right - px(36, dpi) - pill_w;
                let (fg, bg) = if unknown == Some(true) { (theme.warn, theme.warn_bg) } else { (theme.dim, theme.soft) };
                draw::pill(dc, pill_x, (header_h - pill_h) / 2, left, fg, bg, None, &theme, &fonts, dpi, theme.bg);
            }
            draw::fill(dc, RECT { left: 0, top: header_h - hair, right: area.right, bottom: header_h }, theme.line);
            if theme.contrast {
                draw::frame(dc, area, theme.ink);
            } else if unknown == Some(true) {
                draw::frame(dc, area, theme.warn);
            }
        }
    });
}

/// The command, or the lines between the rows of the list.
fn paint_list(list: HWND) {
    let Some(view) = view() else { return };
    let Some(shape) = view.built else { return };
    let theme = draw::theme(view.dark);
    let dpi = shape.dpi;
    let fonts = fonts(dpi);
    let command = match shape.layout {
        Layout::One { id, .. } => row_view(id).map(|r| r.command),
        _ => None,
    };
    draw::buffered(list, |dc, area| {
        // SAFETY: the context of this paint.
        unsafe {
            draw::fill(dc, area, theme.bg);
            if let Some(command) = &command {
                paint::command(dc, command, &theme, &fonts, dpi, area.right, -view.scroll, true);
            }
            for &(_, top, _) in view.rows.iter().skip(1) {
                let top = top - view.scroll;
                draw::fill(dc, RECT { left: 0, top, right: area.right, bottom: top + px(1, dpi).max(1) }, theme.line);
            }
        }
    });
}

/// # Safety
/// `item` must be the structure that came with WM_DRAWITEM for one of our controls.
unsafe fn draw_item(item: &DRAWITEMSTRUCT) {
    let Some(view) = view() else { return };
    let Some(shape) = &view.built else { return };
    let theme = draw::theme(view.dark);
    let dpi = shape.dpi;
    let fonts = fonts(dpi);
    let id = item.CtlID as usize;
    let control = view.controls.iter().find(|c| c.window == item.hwndItem).copied();
    let label = controls::read_text(item.hwndItem);
    let pressed = item.itemState.0 & ODS_SELECTED.0 != 0;
    let disabled = item.itemState.0 & ODS_DISABLED.0 != 0;
    let focused = item.itemState.0 & ODS_FOCUS.0 != 0 && item.itemState.0 & ODS_NOFOCUSRECT.0 == 0;
    let state = Press { pressed, disabled, focused };
    let area = item.rcItem;
    let kind = (ID_ROWS..2000).contains(&id).then(|| (id - ID_ROWS) % 10);
    // SAFETY: the context of the structure is valid while the message is handled.
    unsafe {
        draw::offscreen(item.hDC, area, |dc| {
            let area = RECT { left: 0, top: 0, right: area.right - area.left, bottom: area.bottom - area.top };
            draw::fill(dc, area, theme.bg);
            let text_area = |dc, font, colour, words: &str| {
                draw::wrapped(dc, font, colour, words, 0, 0, area.right, true);
            };
            let row = control.and_then(|c| c.row).and_then(row_view);
            match (id, kind) {
                (ID_TITLE, _) => text_area(dc, &fonts.heading, theme.ink, &label),
                (ID_LOCKED, _) => text_area(dc, &fonts.body, theme.ink, &label),
                // A shared key's stands out: it allows more than the session that asks.
                (ID_COVERS, _) if label == SHARED_COVERS => text_area(dc, &fonts.small, theme.ink, &label),
                (ID_COVERS, _) => text_area(dc, &fonts.small, theme.dim, &label),
                (_, Some(TICK)) if shape.layout == Layout::List => {
                    let ticked = waiting(|w| w.rows().get((id - ID_ROWS) / 10).is_some_and(|r| r.ticked)) == Some(true);
                    let x = (area.right - px(18, dpi)) / 2;
                    let y = (area.bottom - px(18, dpi)) / 2;
                    let state = Press { disabled: disabled && shape.locked, ..state };
                    draw::tick(dc, x, y, &theme, dpi, theme.bg, ticked && !shape.locked, &state);
                }
                (_, Some(TICK)) => {
                    if let Some(row) = &row {
                        paint::request(dc, &text::request(row), &theme, &fonts, dpi, area.right, true);
                    }
                }
                (_, Some(OPEN)) => {
                    if let Some(row) = &row {
                        let seconds = text::countdown(row.until, SystemClock.now());
                        let words = text::listed(row);
                        let scrolls = view.content > controls::client(view.list).bottom;
                        let right = area.right - if scrolls { px(BESIDE_BAR, dpi) } else { 0 };
                        paint::listed(dc, &words, &seconds, &theme, &fonts, dpi, 0, -px(1, dpi).max(1), right, true);
                        if focused {
                            draw::frame(dc, area, theme.ink);
                        }
                    }
                }
                _ => {
                    let warning = kind == Some(DENY) && row.as_ref().is_some_and(|r| text::request(r).warning.is_some());
                    let primary = matches!(id, ID_APPROVE_TICKED | ID_UNLOCK | ID_TIMES) || matches!(kind, Some(WINDOW | MORE));
                    let look = match () {
                        () if matches!(id, ID_BACK | ID_CLOSE) => Look::Quiet,
                        () if warning => Look::Danger,
                        () if primary => Look::Primary,
                        () => Look::Plain,
                    };
                    // The two parts of a split button touch.
                    let sides = match () {
                        () if id == ID_UNLOCK || kind == Some(WINDOW) => Sides { left: true, right: false },
                        () if id == ID_TIMES || kind == Some(MORE) => Sides { left: false, right: true },
                        () => ROUND,
                    };
                    let shown = match () {
                        () if id == ID_TIMES || kind == Some(MORE) => "\u{25BE}",
                        () if id == ID_CLOSE => "\u{2715}",
                        () => &label,
                    };
                    draw::button(dc, area, shown, &theme, dpi, theme.bg, look, sides, &state);
                }
            }
        });
    }
}

// SAFETY: registered as a window procedure, so the system calls it with valid arguments.
unsafe extern "system" fn list_procedure(window: HWND, message: u32, wparam: WPARAM, lparam: LPARAM) -> LRESULT {
    match message {
        WM_COMMAND | WM_DRAWITEM => {
            // SAFETY: the arguments of this message.
            return unsafe { controls::to_parent(window, message, wparam, lparam) };
        }
        WM_ERASEBKGND => return LRESULT(1),
        WM_PAINT => paint_list(window),
        WM_VSCROLL | WM_MOUSEWHEEL => {
            if let Some(view) = view()
                && let Some(to) = controls::scrolled(window, message, wparam, view.scroll, px(20, dpi_of(window)))
            {
                scroll_to(to);
            }
        }
        // SAFETY: passing on the arguments we were given.
        _ => return unsafe { DefWindowProcW(window, message, wparam, lparam) },
    }
    LRESULT(0)
}

// SAFETY: registered as a window procedure, so the system calls it with valid arguments.
unsafe extern "system" fn prompt_procedure(window: HWND, message: u32, wparam: WPARAM, lparam: LPARAM) -> LRESULT {
    match message {
        WM_PAINT => paint_window(window),
        WM_ERASEBKGND => return LRESULT(1),
        WM_COMMAND => {
            let (id, code) = (wparam.0 & 0xffff, (wparam.0 >> 16) as u32);
            match code {
                // A double click on an owner-drawn button reports its second click this way.
                BN_CLICKED | BN_DOUBLECLICKED => command(id, HWND(lparam.0 as *mut _)),
                BN_SETFOCUS => reveal(id),
                _ => {}
            }
        }
        // SAFETY: for WM_DRAWITEM the parameter points to a DRAWITEMSTRUCT of one of our controls.
        WM_DRAWITEM => unsafe {
            draw_item(&*(lparam.0 as *const DRAWITEMSTRUCT));
            return LRESULT(1);
        },
        WM_TIMER => update(),
        WM_CLOSE => command(ID_CLOSE, HWND::default()),
        // Dragged by the header, if the user wants it elsewhere.
        WM_NCHITTEST => {
            let y = i32::from((lparam.0 >> 16) as u16 as i16);
            let mut area = RECT::default();
            // SAFETY: our own window.
            let _ = unsafe { GetWindowRect(window, &mut area) };
            let header = y - area.top < px(HEADER, dpi_of(window));
            return LRESULT(if header { HTCAPTION as isize } else { HTCLIENT as isize });
        }
        WM_MOUSEWHEEL => {
            if let Some(view) = view()
                && let Some(to) = controls::scrolled(view.list, message, wparam, view.scroll, px(20, dpi_of(window)))
            {
                scroll_to(to);
            }
        }
        // Without a button that has it, the keyboard is the window's, so that nothing is pressed by a stray Space.
        WM_SETFOCUS => {}
        WM_ACTIVATE if wparam.0 & 0xffff != 0 => {
            // SAFETY: our own window.
            let _ = unsafe { SetFocus(Some(window)) };
        }
        WM_DPICHANGED => {
            // SAFETY: posting to our own window; the layout follows later, as this can arrive in the middle of one.
            let _ = unsafe { PostMessageW(Some(window), WM_RELAYOUT, WPARAM(0), LPARAM(0)) };
        }
        WM_RELAYOUT => {
            waiting(|w| w.shifted(now()));
            sync(Raise::Keep);
        }
        // SAFETY: passing on the arguments we were given.
        _ => return unsafe { DefWindowProcW(window, message, wparam, lparam) },
    }
    LRESULT(0)
}

/// The system's colours or theme changed.
pub fn retheme() {
    if let Some(view) = view() {
        with_view(|v| (v.dark, v.built) = (super::setup::dark_mode(), None));
        if waiting(|w| w.visible()) == Some(true) {
            sync(Raise::Keep);
        }
        // SAFETY: our own window.
        let _ = unsafe { InvalidateRect(Some(view.window), None, false) };
    }
}

/// For the message loop: Tab and Esc.
pub fn handle() -> Option<HWND> {
    state(|s| s.prompt.as_ref().filter(|_| s.waiting.visible()).map(|v| v.window)).flatten()
}
