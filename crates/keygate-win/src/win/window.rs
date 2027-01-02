//! The main window: a menu at the left, the vault's card on top and one page. While the vault is locked there is only the
//! unlock, in the middle, and what waits for it. The user opens the window; a request never does.
//! What it shows while the vault is locked, and which clicks count, is decided by [`Waiting`] and its [`Main`]; here it
//! is only made to look so. The same rule as in `ui` holds: the shared state is borrowed only between Win32 calls, never
//! across one.
//!
//! [`Main`]: keygate_win::main_window::Main

use std::rc::Rc;

use keygate_core::machine::RequestId;
use keygate_win::broker::{Clock, Job, KeysView, Msg, RowView, VaultView, WindowRow};
use keygate_win::files::{self, Past};
use keygate_win::forms::Open;
use keygate_win::main_window::Page;
use keygate_win::text;
use keygate_win::version;
use keygate_win::waiting::Waiting;
use windows::Win32::Foundation::{HWND, LPARAM, LRESULT, POINT, RECT, WPARAM};
use windows::Win32::Graphics::Gdi::*;
use windows::Win32::System::LibraryLoader::GetModuleHandleW;
use windows::Win32::UI::Controls::{DRAWITEMSTRUCT, ODS_DISABLED, ODS_FOCUS, ODS_NOFOCUSRECT, ODS_SELECTED, SetWindowTheme};
use windows::Win32::UI::HiDpi::AdjustWindowRectExForDpi;
use windows::Win32::UI::Input::KeyboardAndMouse::SetFocus;
use windows::Win32::UI::WindowsAndMessaging::*;
use windows::core::{PCWSTR, Result, w};

use super::controls::{self, button, child, destroy, enable, find, now, place, rect, set_text};
use super::draw::{self, Look, Press, ROUND, Sides, Theme, dpi_of, fonts, px};
use super::form;
use super::keys;
use super::paint::{self, local};
use super::sys::SystemClock;
use super::times;
use super::ui::{state, tell};

// The command ids, which the `scripts/e2e-*.sh` also use. Esc is IDCANCEL (2).
const ID_END_WINDOWS: usize = 303;
pub(super) const ID_NEW_KEY: usize = 304;
pub(super) const ID_IMPORT_KEY: usize = 305;
/// The pages: Locked, Allowed now, History, Keys, Phone.
pub(super) const ID_TABS: usize = 311;
const ID_UNLOCK: usize = 320;
const ID_LOCK_NOW: usize = 321;
const ID_REMOVE_PHONE: usize = 322;
/// The first line of the vault's card, or the heading of the first start.
const ID_STATUS: usize = 323;
pub(super) const ID_PAIR_PHONE: usize = 324;
/// The arrow beside Unlock, for the other times.
const ID_TIMES: usize = 325;
/// The second line of the card, or the words of the first start.
const ID_STATUS_MORE: usize = 327;
/// Under "Set up with Windows Hello": what it will do.
const ID_NOTE: usize = 329;
const ID_ABOUT_BACK: usize = 330;
const ID_ABOUT_CHECK: usize = 331;
const ID_ABOUT_INSTALL: usize = 332;
const ID_ABOUT_NOTES: usize = 333;
const ID_ABOUT_AUTO: usize = 334;
const ID_ABOUT_PRIVACY: usize = 335;
const ID_DISABLE_PHONE_UNLOCK: usize = 340;
const ID_HARD_LOCK: usize = 341;
const ID_ABOUT_GITHUB: usize = 336;
const ID_ABOUT_SECURITY: usize = 337;
const ID_ABOUT_NOTICES: usize = 338;
const ID_LOCKED_ABOUT: usize = 339;
const ABOUT_CONTROLS: [usize; 9] = [
    ID_ABOUT_BACK,
    ID_ABOUT_CHECK,
    ID_ABOUT_INSTALL,
    ID_ABOUT_NOTES,
    ID_ABOUT_AUTO,
    ID_ABOUT_PRIVACY,
    ID_ABOUT_GITHUB,
    ID_ABOUT_SECURITY,
    ID_ABOUT_NOTICES,
];
/// The scrolling area. Its text is what the page lists.
const ID_LIST: usize = 400;
/// "Deny" of the waiting row at position `n`, on the locked page.
const ID_ROWS: usize = 1000;
const DENY: usize = 3;
/// The buttons of key `n` are `ID_KEYS + 10 * n` plus one of those below; removed key `n` has one, to restore it, at
/// `ID_REMOVED + 10 * n`. The rows end where these start.
pub(super) const ID_KEYS: usize = 3000;
pub(super) const ID_REMOVED: usize = 5000;
pub(super) const COPY: usize = 0;
pub(super) const EDIT: usize = 1;
pub(super) const REMOVE: usize = 2;
/// "Edit" or "Remove", from a menu.
pub(super) const MORE: usize = 3;

const TIMER: usize = 1;
const TICK_MS: u32 = 100;
const WM_RELAYOUT: u32 = WM_APP + 2;
/// Client sizes at 96 DPI.
const WIDTH: i32 = 740;
const HEIGHT: i32 = 540;
const LEAST_WIDTH: i32 = 600;
const LEAST_HEIGHT: i32 = 460;
const NAV: i32 = 176;
const PAD: i32 = 18;
const BUTTON: i32 = 34;
const GAP: i32 = 8;
/// Lines of History given to screen readers and tests.
const READABLE: usize = 200;
const SS_NOPREFIX: u32 = 0x80;
const SS_CENTER: isize = 1;
/// The welcome's and the locked page's icon.
const ICON: i32 = 52;

const STYLE: WINDOW_STYLE = WINDOW_STYLE(WS_OVERLAPPEDWINDOW.0 | WS_CLIPCHILDREN.0);
const PAGES: [Page; 6] = [Page::Locked, Page::Allowed, Page::History, Page::Keys, Page::Phone, Page::About];
const NAMES: [&str; 6] = ["Locked", "Allowed now", "History", "Keys", "Phone", "About"];

/// What the page lists, top to bottom: the entries' tops and heights, as if not scrolled.
#[derive(Clone, Copy)]
pub(super) struct Item {
    pub(super) top: i32,
    pub(super) height: i32,
}

/// What the row buttons were made for. When this changes, they are made anew.
#[derive(Clone, PartialEq, Eq)]
struct Shape {
    page: Page,
    first: bool,
    keys: Rc<KeysView>,
    rows: Vec<RequestId>,
}

#[derive(Clone)]
pub struct View {
    pub window: HWND,
    pub(super) list: HWND,
    pub(super) dark: bool,
    built: Option<Rc<Shape>>,
    /// The buttons in the list, and the request that each was made for.
    pub(super) buttons: Vec<(HWND, usize, Option<RequestId>)>,
    pub(super) items: Vec<Item>,
    scroll: i32,
    content: i32,
    /// The vault's card; empty where there is none.
    card: RECT,
    /// Where the icon is, for the first start and while the vault is locked.
    icon: Option<POINT>,
    /// Where the page's heading is, or for the first start the rows' lines.
    heading: (RECT, String),
    lines: Vec<i32>,
    pub(super) past: Rc<Vec<Past>>,
    /// History has to be read again before it is shown.
    pub stale: bool,
    /// The window has been given its size.
    sized: bool,
    /// What was last painted, to repaint only on a change.
    painted: String,
}

pub(super) fn view() -> Option<View> {
    state(|s| s.view.clone()).flatten()
}

pub(super) fn with_view<T>(f: impl FnOnce(&mut View) -> T) -> Option<T> {
    state(|s| s.view.as_mut().map(f)).flatten()
}

pub(super) fn waiting<T>(f: impl FnOnce(&mut Waiting) -> T) -> Option<T> {
    state(|s| f(&mut s.waiting))
}

fn page() -> Page {
    waiting(|w| w.main.page()).unwrap_or_default()
}

/// No key and no phone yet: the welcome instead of the pages.
fn first_start() -> bool {
    state(|s| {
        s.keys_known && s.keys.keys.is_empty() && s.keys.removed.is_empty() && s.vault.as_ref().is_none_or(|v| v.phone.is_none())
    })
    .unwrap_or(false)
}

/// Makes the window, hidden. It lives as long as the program.
pub fn create() -> Result<View> {
    // SAFETY: our own classes, registered with procedures of the required signature; all strings are constants.
    unsafe {
        let instance = GetModuleHandleW(None)?.into();
        for (name, procedure) in [(w!("keygate-window"), window_procedure as _), (w!("keygate-list"), list_procedure as _)] {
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
        let window = CreateWindowExW(
            WS_EX_CONTROLPARENT,
            w!("keygate-window"),
            w!("Keygate"),
            STYLE,
            0,
            0,
            100,
            100,
            None,
            None,
            Some(instance),
            None,
        )?;
        // In this order, which is also the order of the Tab key.
        for (n, name) in NAMES.into_iter().enumerate() {
            button(window, ID_TABS + n, name)?;
        }
        for id in [ID_STATUS, ID_STATUS_MORE] {
            child(window, w!("STATIC"), "", SS_NOPREFIX, WINDOW_EX_STYLE(0), id)?;
        }
        button(window, ID_UNLOCK, "Unlock")?;
        button(window, ID_TIMES, "Other unlock times")?;
        button(window, ID_LOCK_NOW, "Lock now")?;
        child(window, w!("STATIC"), "", SS_NOPREFIX, WINDOW_EX_STYLE(0), ID_NOTE)?;
        // Created before `list` so "Remove" sits above `list` in Z-order when placed over the phone row.
        button(window, ID_REMOVE_PHONE, "Remove")?;
        let list = child(
            window,
            w!("keygate-list"),
            "",
            WS_CLIPCHILDREN.0 | WS_CLIPSIBLINGS.0 | WS_VSCROLL.0,
            WS_EX_CONTROLPARENT,
            ID_LIST,
        )?;
        button(window, ID_END_WINDOWS, "End all")?;
        button(window, ID_IMPORT_KEY, "Import key")?;
        button(window, ID_NEW_KEY, "New key")?;
        button(window, ID_PAIR_PHONE, "Pair a phone")?;
        button(window, ID_DISABLE_PHONE_UNLOCK, "Disable phone unlock")?;
        button(window, ID_HARD_LOCK, "Lock until Hello")?;
        button(window, ID_ABOUT_BACK, "Back")?;
        button(window, ID_ABOUT_CHECK, "Check for updates")?;
        button(window, ID_ABOUT_INSTALL, "Download & install")?;
        button(window, ID_ABOUT_NOTES, "Release notes")?;
        button(window, ID_ABOUT_AUTO, "Auto-check: On")?;
        button(window, ID_ABOUT_PRIVACY, "Privacy")?;
        button(window, ID_ABOUT_GITHUB, "GitHub")?;
        button(window, ID_ABOUT_SECURITY, "Security")?;
        button(window, ID_ABOUT_NOTICES, "Notices")?;
        button(window, ID_LOCKED_ABOUT, &format!("Keygate {}", version::build_version()))?;
        Ok(View {
            window,
            list,
            dark: false,
            built: None,
            buttons: vec![],
            items: vec![],
            scroll: 0,
            content: 0,
            card: RECT::default(),
            icon: None,
            heading: Default::default(),
            lines: vec![],
            past: Rc::default(),
            stale: true,
            sized: false,
            painted: String::new(),
        })
    }
}

/// How the window has to change.
#[derive(Clone, Copy, PartialEq, Eq)]
pub enum Show {
    Keep,
    /// The user asked for it: in front, with the keyboard.
    Open,
}

/// Makes the window show what the state says.
pub fn sync(show: Show) {
    let Some(view) = view() else { return };
    let Some(visible) = waiting(|w| w.main.visible()) else { return };
    // SAFETY: our own windows.
    unsafe {
        if !visible {
            let _ = KillTimer(Some(view.window), TIMER);
            let _ = ShowWindow(view.window, SW_HIDE);
            return;
        }
        let fresh = !IsWindowVisible(view.window).as_bool();
        if fresh {
            let dark = super::setup::dark_mode();
            with_view(|v| (v.dark, v.stale) = (dark, true));
            draw::dark_title(view.window, dark);
        }
        if page() == Page::History && with_view(|v| v.stale) == Some(true) {
            let dir = state(|s| s.dir.clone()).unwrap_or_default();
            let past = Rc::new(files::history(&dir, SystemClock.wall()));
            with_view(|v| (v.past, v.stale) = (past, false));
        }
        // Before the layout: a minimised window has no size to go by.
        if IsIconic(view.window).as_bool() && show == Show::Open {
            waiting(|w| w.main.reappeared(SystemClock.now()));
            let _ = ShowWindow(view.window, SW_RESTORE);
        }
        if fresh {
            position(&view);
        }
        layout();
        if !IsWindowVisible(view.window).as_bool() {
            let _ = ShowWindow(view.window, SW_SHOWNORMAL);
        }
        // Setting it again only restarts it.
        SetTimer(Some(view.window), TIMER, TICK_MS, None);
        if show == Show::Open {
            let _ = SetForegroundWindow(view.window);
            // The window itself, so no button has the keyboard.
            let _ = SetFocus(Some(view.window));
        }
    }
    update();
}

/// In the middle of the screen with the mouse; at its own size once it has one.
fn position(view: &View) {
    // SAFETY: our own window and local structures.
    unsafe {
        let mut cursor = POINT::default();
        let _ = GetCursorPos(&mut cursor);
        let mut info = MONITORINFO { cbSize: size_of::<MONITORINFO>() as u32, ..Default::default() };
        let _ = GetMonitorInfoW(MonitorFromPoint(cursor, MONITOR_DEFAULTTOPRIMARY), &mut info);
        let work = info.rcWork;
        // There first, so that the DPI is that screen's.
        let _ = SetWindowPos(view.window, None, work.left, work.top, 0, 0, SWP_NOSIZE | SWP_NOZORDER | SWP_NOACTIVATE);
        let dpi = dpi_of(view.window);
        let mut outer = RECT::default();
        let _ = GetWindowRect(view.window, &mut outer);
        let (mut w, mut h) = (outer.right - outer.left, outer.bottom - outer.top);
        if !view.sized {
            let size = outer_size(WIDTH, HEIGHT, dpi);
            (w, h) = (size.0.min(work.right - work.left), size.1.min(work.bottom - work.top));
            with_view(|v| v.sized = true);
        }
        let x = work.left + (work.right - work.left - w) / 2;
        let y = (work.top + (work.bottom - work.top - h) / 3).max(work.top);
        let _ = SetWindowPos(view.window, None, x, y, w, h, SWP_NOZORDER | SWP_NOACTIVATE);
    }
}

fn outer_size(width: i32, height: i32, dpi: i32) -> (i32, i32) {
    let mut outer = rect(0, 0, px(width, dpi), px(height, dpi));
    // SAFETY: a local structure.
    let _ = unsafe { AdjustWindowRectExForDpi(&mut outer, STYLE, false, WS_EX_CONTROLPARENT, dpi as u32) };
    (outer.right - outer.left, outer.bottom - outer.top)
}

fn shape() -> Option<Shape> {
    let page = page();
    let rows = match page {
        Page::Locked => waiting(|w| w.rows().iter().map(|r| r.view.id).collect())?,
        _ => vec![],
    };
    let keys = match page {
        Page::Keys => state(|s| s.keys.clone())?,
        _ => KeysView::default(),
    };
    Some(Shape { page, first: first_start(), keys: Rc::new(keys), rows })
}

/// Makes the buttons of the list, in the order of the Tab key.
fn build(shape: &Shape) {
    let Some(view) = view() else { return };
    for &(control, ..) in &view.buttons {
        destroy(control);
    }
    let mut buttons = vec![];
    let mut add = |id, row, label: &str| {
        if let Ok(control) = button(view.list, id, label) {
            buttons.push((control, id, row));
        }
    };
    if !shape.first {
        for (n, &row) in shape.rows.iter().enumerate() {
            add(ID_ROWS + 10 * n + DENY, Some(row), "Deny");
        }
        if shape.page == Page::Keys {
            for (n, key) in shape.keys.keys.iter().enumerate() {
                add(ID_KEYS + 10 * n + COPY, None, keys::COPY_LABEL);
                add(ID_KEYS + 10 * n + MORE, None, &format!("Edit or remove {}", key.name));
            }
            for n in 0..shape.keys.removed.len() {
                add(ID_REMOVED + 10 * n, None, "Restore");
            }
        }
    }
    let shape = Rc::new(shape.clone());
    waiting(|w| w.main.shifted(SystemClock.now()));
    with_view(|v| (v.buttons, v.built, v.scroll) = (buttons, Some(shape), 0));
}

/// The vault as the card says it.
struct Card {
    title: String,
    sub: String,
    locked: bool,
    paired: bool,
}

fn card() -> Card {
    let vault = state(|s| s.vault.clone()).flatten().unwrap_or(VaultView {
        unlocked_until: None,
        time: keygate_core::machine::VaultTime::Hours20,
        problem: None,
        phone: None,
    });
    let left = vault.unlocked_until.map(|until| text::time_left(until, now()));
    Card {
        title: text::vault_title(left.as_deref()),
        sub: text::vault_sub(&vault, left.as_deref()),
        locked: left.is_none(),
        paired: vault.phone.is_some(),
    }
}

fn unlock_label() -> String {
    state(|s| s.vault.as_ref().map(text::unlock_label)).flatten().unwrap_or_else(|| "Unlock for 20 hours".into())
}

const WELCOME: &str = "No key is used without your OK";
const WELCOME_WORDS: &str = "Keygate holds your SSH keys. When a program wants to log in somewhere, you see who, where and \
                             with which key, and you decide.";
const SET_UP: &str = "Set up with Windows Hello";
const FIRST_KEY: (&str, &str) = ("Add your first key", "Make a new one, or import one you have");
const FIRST_PHONE: (&str, &str) = ("Pair a phone", "Optional: decide when you are away from the PC");

/// Places everything.
fn layout() {
    let Some(shape) = shape() else { return };
    let Some(view) = view() else { return };
    if view.built.as_deref() != Some(&shape) {
        build(&shape);
    }
    let Some(view) = self::view() else { return };
    let dpi = dpi_of(view.window);
    let theme = draw::theme(view.dark);
    let fonts = fonts(dpi);
    let client = controls::client(view.window);
    let at = |id: usize, area: Option<RECT>| {
        if let Some(control) = find(view.window, id) {
            place(control, area);
        }
    };
    let set_font = |id: usize, font: &draw::Font| {
        if let Some(control) = find(view.window, id) {
            // SAFETY: our own control; the font lives as long as the program.
            unsafe { SendMessageW(control, WM_SETFONT, Some(WPARAM(font.0.0 as usize)), Some(LPARAM(1))) };
        }
    };
    let centre = |on: bool| {
        for control in [ID_STATUS, ID_STATUS_MORE].into_iter().filter_map(|id| find(view.window, id)) {
            // SAFETY: our own controls; only how their words are aligned changes.
            unsafe {
                let style = GetWindowLongPtrW(control, GWL_STYLE);
                let wanted = if on { style | SS_CENTER } else { style & !SS_CENTER };
                if wanted != style {
                    SetWindowLongPtrW(control, GWL_STYLE, wanted);
                    let _ = InvalidateRect(Some(control), None, true);
                }
            }
        }
    };
    centre(shape.page == Page::Locked && !shape.first);
    // SAFETY: a context of our own window, released below.
    let dc = unsafe { GetDC(Some(view.window)) };
    // SAFETY: a valid context.
    let fit = |label: &str| unsafe { (draw::size(dc, &fonts.body, label).0 + px(26, dpi)).max(px(68, dpi)) };
    let (tall, gap, arrow) = (px(BUTTON, dpi), px(GAP, dpi), px(32, dpi));
    let card = card();
    let unlock = unlock_label();

    if shape.first && shape.page != Page::About {
        for n in 0..NAMES.len() {
            at(ID_TABS + n, None);
        }
        for id in [ID_LOCK_NOW, ID_TIMES, ID_END_WINDOWS, ID_REMOVE_PHONE, ID_LOCKED_ABOUT, ID_DISABLE_PHONE_UNLOCK, ID_HARD_LOCK]
        {
            at(id, None);
        }
        for id in ABOUT_CONTROLS {
            at(id, None);
        }
        place(view.list, None);
        let width = px(470, dpi).min(client.right - px(48, dpi));
        let left = (client.right - width) / 2;
        let mut y = px(90, dpi);
        set_font(ID_STATUS, &fonts.welcome);
        set_font(ID_STATUS_MORE, &fonts.body);
        set_font(ID_NOTE, &fonts.small);
        // SAFETY: a valid context.
        let measure = |font: &draw::Font, words: &str| unsafe { draw::wrapped(dc, font, theme.ink, words, 0, 0, width, false) };
        let h = measure(&fonts.welcome, WELCOME);
        at(ID_STATUS, Some(rect(left, y, width, h)));
        y += h + px(6, dpi);
        let h = measure(&fonts.body, WELCOME_WORDS);
        at(ID_STATUS_MORE, Some(rect(left, y, width, h)));
        y += h + px(20, dpi);
        let mut lines = vec![];
        if card.locked {
            at(ID_UNLOCK, Some(rect(left, y, fit(SET_UP), tall)));
            y += tall + px(8, dpi);
            let note = note_words();
            at(ID_NOTE, Some(rect(left, y, width, measure(&fonts.small, &note) + px(2, dpi))));
            for id in [ID_IMPORT_KEY, ID_NEW_KEY, ID_PAIR_PHONE] {
                at(id, None);
            }
        } else {
            at(ID_UNLOCK, None);
            at(ID_NOTE, None);
            // Two rows with a line above each.
            let row = px(62, dpi);
            let (new, import, pair) = (fit("New key"), fit("Import key"), fit("Pair a phone"));
            lines.push(y);
            let middle = y + (row - tall) / 2;
            at(ID_IMPORT_KEY, Some(rect(left + width - new - gap - import, middle, import, tall)));
            at(ID_NEW_KEY, Some(rect(left + width - new, middle, new, tall)));
            y += row;
            lines.push(y);
            at(ID_PAIR_PHONE, Some(rect(left + width - pair, y + (row - tall) / 2, pair, tall)));
        }
        // SAFETY: the context from above.
        unsafe { ReleaseDC(Some(view.window), dc) };
        with_view(|v| {
            (v.card, v.lines, v.heading) = (RECT::default(), lines, (rect(left, px(30, dpi), width, 0), String::new()));
            v.icon = Some(POINT { x: left, y: px(30, dpi) });
        });
        // SAFETY: our own window.
        let _ = unsafe { InvalidateRect(Some(view.window), None, false) };
        return;
    }

    // "Unlock" and the arrow for the other times are one button in two parts.
    let split = fit(&unlock) + px(1, dpi) + arrow;
    let place_unlock = |x: i32, y: i32| {
        at(ID_UNLOCK, Some(rect(x, y, split - arrow - px(1, dpi), tall)));
        at(ID_TIMES, Some(rect(x + split - arrow, y, arrow, tall)));
    };
    // SAFETY: a valid context.
    let line = unsafe { draw::size(dc, &fonts.heading, "Ag").1 };

    if shape.page == Page::Locked {
        for n in 0..NAMES.len() {
            at(ID_TABS + n, None);
        }
        for id in [
            ID_LOCK_NOW,
            ID_NOTE,
            ID_END_WINDOWS,
            ID_IMPORT_KEY,
            ID_NEW_KEY,
            ID_PAIR_PHONE,
            ID_DISABLE_PHONE_UNLOCK,
            ID_HARD_LOCK,
        ] {
            at(id, None);
        }
        for id in ABOUT_CONTROLS {
            at(id, None);
        }
        // A vault file that cannot be opened is only got past by removing the phone, so that is offered once an unlock has
        // reported a problem.
        let stuck = card.paired && state(|s| s.vault.as_ref().is_some_and(|v| v.problem.is_some())) == Some(true);
        let width = px(440, dpi).min(client.right - px(48, dpi));
        let left = (client.right - width) / 2;
        set_font(ID_STATUS, &fonts.welcome);
        set_font(ID_STATUS_MORE, &fonts.body);
        // SAFETY: a valid context.
        let measured = |font: &draw::Font, words: &str| unsafe { draw::wrapped(dc, font, theme.ink, words, 0, 0, width, false) };
        let (title, sub) = (measured(&fonts.welcome, &card.title), measured(&fonts.body, &card.sub));
        let (icon, edge) = (px(ICON, dpi), px(18, dpi));
        let upper = icon + px(14, dpi) + title + px(6, dpi) + sub + px(20, dpi) + tall;
        let bar = if stuck { px(16, dpi) + tall } else { 0 };
        let heading = match shape.rows.len() {
            0 => String::new(),
            1 => "1 request waits".into(),
            n => format!("{n} requests wait"),
        };
        let above_list = if heading.is_empty() { 0 } else { px(24, dpi) + line + px(8, dpi) };
        // What waits scrolls; the unlock always stays in view.
        let room = (client.bottom - 2 * edge - upper - above_list - bar).max(px(60, dpi));
        let (items, content) = fitted(dc, &view, &shape, &theme, dpi, width, room);
        let shown = if heading.is_empty() { 0 } else { content.min(room) };
        let mut y = ((client.bottom - upper - above_list - shown - bar) / 2).max(edge);
        let icon_at = POINT { x: (client.right - icon) / 2, y };
        y += icon + px(14, dpi);
        at(ID_STATUS, Some(rect(left, y, width, title)));
        y += title + px(6, dpi);
        at(ID_STATUS_MORE, Some(rect(left, y, width, sub)));
        y += sub + px(20, dpi);
        place_unlock((client.right - split) / 2, y);
        y += tall + above_list;
        let heading_at = rect(left, y - line - px(8, dpi), width, line);
        place(view.list, (!heading.is_empty()).then(|| rect(left, y, width, shown)));
        let scroll = controls::scroll_bar(view.list, view.scroll, content);
        y += shown + px(16, dpi);
        if let Some(button) = find(view.window, ID_REMOVE_PHONE) {
            set_text(button, "Remove phone");
        }
        let remove = fit("Remove phone");
        at(ID_REMOVE_PHONE, stuck.then(|| rect((client.right - remove) / 2, y, remove, tall)));
        let about_label = format!("Keygate {}", version::build_version());
        if let Some(button) = find(view.window, ID_LOCKED_ABOUT) {
            set_text(button, &about_label);
        }
        let about_w = fit(&about_label);
        at(ID_LOCKED_ABOUT, Some(rect((client.right - about_w) / 2, (client.bottom - tall - px(10, dpi)).max(y), about_w, tall)));
        // SAFETY: the context from above.
        unsafe { ReleaseDC(Some(view.window), dc) };
        with_view(|v| {
            (v.items, v.content, v.scroll, v.card, v.lines) = (items, content, scroll, RECT::default(), vec![]);
            (v.icon, v.heading) = (Some(icon_at), (heading_at, heading));
        });
        // SAFETY: our own window.
        let _ = unsafe { InvalidateRect(Some(view.window), None, false) };
        place_rows();
        return;
    }

    at(ID_LOCKED_ABOUT, None);

    // Locked About page: full-width with a Back button and no left nav or vault card.
    if shape.page == Page::About && card.locked {
        for n in 0..NAMES.len() {
            at(ID_TABS + n, None);
        }
        for id in [
            ID_STATUS,
            ID_STATUS_MORE,
            ID_UNLOCK,
            ID_TIMES,
            ID_LOCK_NOW,
            ID_NOTE,
            ID_END_WINDOWS,
            ID_IMPORT_KEY,
            ID_NEW_KEY,
            ID_PAIR_PHONE,
            ID_REMOVE_PHONE,
        ] {
            at(id, None);
        }
        let left = px(PAD, dpi);
        let width = (client.right - 2 * left).max(px(240, dpi));
        let mut y = px(14, dpi);
        let back_w = fit("Back");
        at(ID_ABOUT_BACK, Some(rect(left, y, back_w, tall)));
        let heading_at = rect(left + back_w + gap, y + (tall - line) / 2, width - back_w - gap, line);
        y += tall + px(12, dpi);
        let has_update = state(|s| s.update.available.is_some()).unwrap_or(false);
        let rows_count = if has_update { 3 } else { 2 };
        let bar = rows_count * tall + (rows_count - 1) * gap + px(16, dpi);
        let room = (client.bottom - y - bar - px(14, dpi)).max(px(60, dpi));
        let (items, content) = fitted(dc, &view, &shape, &theme, dpi, width, room);
        let shown = content.min(room);
        place(view.list, Some(rect(left, y, width, shown)));
        let scroll = controls::scroll_bar(view.list, view.scroll, content);
        y += shown + px(14, dpi);
        place_about_buttons(&at, &fit, left, y, tall, gap);
        // SAFETY: the context from above.
        unsafe { ReleaseDC(Some(view.window), dc) };
        with_view(|v| {
            (v.items, v.content, v.scroll, v.card, v.lines) = (items, content, scroll, RECT::default(), vec![]);
            (v.icon, v.heading) = (None, (heading_at, "About".into()));
        });
        // SAFETY: our own window.
        let _ = unsafe { InvalidateRect(Some(view.window), None, false) };
        place_rows();
        return;
    }

    // The menu.
    let pages = waiting(|w| w.main.pages()).unwrap_or_default();
    let has_update = state(|s| s.update.available.is_some()).unwrap_or(false);
    if let Some(tab) = find(view.window, ID_TABS + 5) {
        set_text(tab, if has_update { "About \u{2022}" } else { "About" });
    }
    let mut y = px(52, dpi);
    for (n, page) in PAGES.into_iter().enumerate() {
        let shown = pages.contains(&page);
        at(ID_TABS + n, shown.then(|| rect(px(8, dpi), y, px(NAV - 24, dpi), px(36, dpi))));
        if shown {
            y += px(38, dpi);
        }
    }

    // The vault's card: its words, and its buttons beside them or, in a narrow window, below.
    let left = px(NAV, dpi);
    let width = (client.right - left - px(PAD, dpi)).max(px(200, dpi));
    let title_font = &fonts.bold;
    set_font(ID_STATUS, title_font);
    set_font(ID_STATUS_MORE, &fonts.body);
    at(ID_NOTE, None);
    let lock = fit("Lock now");
    let buttons = split + if card.locked { 0 } else { gap + lock };
    let (pad_x, pad_y) = (px(12, dpi), px(10, dpi));
    let beside = width - 2 * pad_x - buttons - px(12, dpi);
    let below = beside < px(200, dpi);
    let words = if below { width - 2 * pad_x } else { beside };
    // SAFETY: a valid context.
    let (title_height, sub_height) = unsafe {
        (
            draw::wrapped(dc, title_font, theme.ink, &card.title, 0, 0, words, false),
            draw::wrapped(dc, &fonts.body, theme.dim, &card.sub, 0, 0, words, false),
        )
    };
    let text_height = title_height + sub_height;
    let height = match below {
        true => text_height + px(10, dpi) + tall,
        false => text_height.max(tall),
    } + 2 * pad_y;
    let top = px(10, dpi);
    let area = rect(left, top, width, height);
    let words_top = if below { top + pad_y } else { top + (height - text_height) / 2 };
    at(ID_STATUS, Some(rect(left + pad_x, words_top, words, title_height)));
    at(ID_STATUS_MORE, Some(rect(left + pad_x, words_top + title_height, words, sub_height)));
    let button_top = if below { top + pad_y + text_height + px(10, dpi) } else { top + (height - tall) / 2 };
    let mut x = if below { left + pad_x } else { left + width - pad_x - buttons };
    place_unlock(x, button_top);
    x += split + gap;
    at(ID_LOCK_NOW, (!card.locked).then(|| rect(x, button_top, lock, tall)));
    let mut y = top + height + px(14, dpi);

    // The heading.
    let heading = match shape.page {
        // Laid out above.
        Page::Locked => "",
        Page::Allowed => "Allowed now",
        Page::History => "History",
        Page::Keys => "Keys",
        Page::Phone => "Phone",
        Page::About => "About",
    };
    let heading_at = rect(left, y, width, line);
    y += line + px(10, dpi);

    // The page's own buttons, under the list.
    let about_rows = if state(|s| s.update.available.is_some()).unwrap_or(false) { 3 } else { 2 };
    let bar = match shape.page {
        Page::Allowed | Page::Keys | Page::Phone => px(16, dpi) + tall,
        Page::About => px(14, dpi) + about_rows * tall + (about_rows - 1) * gap,
        _ => 0,
    };
    let room = (client.bottom - y - bar - px(14, dpi)).max(px(60, dpi));

    let (items, content) = fitted(dc, &view, &shape, &theme, dpi, width, room);
    let shown = content.min(room);
    place(view.list, Some(rect(left, y, width, shown)));
    let scroll = controls::scroll_bar(view.list, view.scroll, content);
    y += shown + px(14, dpi);

    at(ID_END_WINDOWS, (shape.page == Page::Allowed).then(|| rect(left, y, fit("End all"), tall)));
    let half = (width - gap) / 2;
    at(ID_IMPORT_KEY, (shape.page == Page::Keys).then(|| rect(left, y, half, tall)));
    at(ID_NEW_KEY, (shape.page == Page::Keys).then(|| rect(left + half + gap, y, width - half - gap, tall)));
    at(ID_PAIR_PHONE, (shape.page == Page::Phone && !card.paired).then(|| rect(left, y, fit("Pair a phone"), tall)));
    let warm_enabled =
        state(|s| s.vault.as_ref().and_then(|v| v.phone.as_ref()).is_some_and(|p| p.warm_enabled)).unwrap_or(false);
    let warm_armed =
        state(|s| s.vault.as_ref().and_then(|v| v.phone.as_ref()).is_some_and(|p| p.warm_until.is_some())).unwrap_or(false);
    let dis_w = fit("Disable phone unlock");
    at(ID_DISABLE_PHONE_UNLOCK, (shape.page == Page::Phone && card.paired && warm_enabled).then(|| rect(left, y, dis_w, tall)));
    at(
        ID_HARD_LOCK,
        (shape.page == Page::Phone && card.paired && warm_armed)
            .then(|| rect(left + dis_w + gap, y, fit("Lock until Hello"), tall)),
    );
    if shape.page == Page::About {
        at(ID_ABOUT_BACK, None);
        place_about_buttons(&at, &fit, left, y, tall, gap);
    } else {
        for id in ABOUT_CONTROLS {
            at(id, None);
        }
    }
    // "Remove" sits in the phone's row.
    if let Some(button) = find(view.window, ID_REMOVE_PHONE) {
        set_text(button, "Remove");
    }
    let remove = fit("Remove");
    let phone_row = items.first().copied().filter(|_| shape.page == Page::Phone && card.paired);
    let beside_row = phone_row.map(|item| {
        let top = heading_at.top + line + px(10, dpi);
        rect(left + width - remove, top + item.top + (item.height - tall) / 2, remove, tall)
    });
    at(ID_REMOVE_PHONE, beside_row);
    // SAFETY: the context from above.
    unsafe { ReleaseDC(Some(view.window), dc) };
    with_view(|v| {
        (v.items, v.content, v.scroll, v.card, v.lines) = (items, content, scroll, area, vec![]);
        (v.icon, v.heading) = (None, (heading_at, heading.into()));
    });
    // What the window itself paints has moved with the controls.
    // SAFETY: our own window.
    let _ = unsafe { InvalidateRect(Some(view.window), None, false) };
    place_rows();
}

fn note_words() -> String {
    let problem = state(|s| s.vault.as_ref().and_then(|v| v.problem.clone())).flatten();
    let time = state(|s| s.vault.as_ref().map(|v| text::vault_time(v.time))).flatten().unwrap_or("20 hours");
    problem.unwrap_or_else(|| format!("Unlocks Keygate for {time}."))
}

/// What the tail of the Allowed, History, Keys, Phone or Locked page holds.
pub(super) fn entries_of_allowed() -> Vec<(String, String)> {
    let now = now();
    let rows: Vec<WindowRow> = state(|s| s.rows.clone()).unwrap_or_default();
    rows.into_iter().map(|w| (w.server.clone(), text::window_row(&w, now))).collect()
}

/// A waiting row on the locked page.
fn locked_entry(row: &RowView) -> (String, String) {
    let words = text::listed(row);
    let left = text::countdown(row.until, now());
    (words.server, format!("{} \u{b7} {} \u{b7} {left} left", words.who, words.key))
}

fn locked_entries() -> Vec<(String, String)> {
    waiting(|w| w.rows().iter().map(|r| locked_entry(&r.view)).collect()).unwrap_or_default()
}

/// The width the buttons of an entry take at the right.
fn buttons_width(page: Page, removed: bool, dpi: i32) -> i32 {
    px(
        match page {
            Page::Keys if removed => 96,
            Page::Keys => 190,
            Page::Locked => 80,
            _ => 96,
        },
        dpi,
    )
}

type Words = (String, String);

fn phone_words() -> (Option<Words>, Vec<Words>) {
    let vault = state(|s| s.vault.clone()).flatten();
    let Some(phone) = vault.and_then(|v| v.phone) else {
        return (None, vec![]);
    };
    let row = (phone.name.clone(), "Paired. Gets every request at once.".into());
    let mut notes = vec![];
    if let Some(title) = text::missing_keys(phone.missing) {
        notes.push((title, "Refresh to use it on the phone.".into()));
    }
    if !phone.notifications {
        notes.push(("Notifications are not set up".into(), "The phone is told only while its app is open.".into()));
    }
    (Some(row), notes)
}

/// Paints or only measures the entries of the page from `-scroll`, and returns them with the content's height.
#[allow(clippy::too_many_arguments)]
fn entries(
    dc: HDC,
    view: &View,
    shape: &Shape,
    theme: &Theme,
    dpi: i32,
    width: i32,
    scroll: i32,
    paint: bool,
) -> (Vec<Item>, i32) {
    let fonts = fonts(dpi);
    let mut items = vec![];
    let mut y = 0;
    let visible = controls::client(view.list).bottom;
    // SAFETY: a valid context, as the callers give it.
    unsafe {
        let mut one = |y: &mut i32, words: (&str, &str), room: i32, lines: i32| {
            let top = *y - scroll;
            let bottom = paint::entry(dc, words, ("", ""), theme, &fonts, dpi, width, top, room, lines, paint);
            items.push(Item { top: *y, height: bottom - top });
            *y += bottom - top;
        };
        let empty = |y: &mut i32, words: &str| {
            *y = draw::wrapped(dc, &fonts.body, theme.dim, words, 0, *y - scroll + px(4, dpi), width, paint) + scroll;
        };
        match shape.page {
            Page::Locked => {
                for words in locked_entries() {
                    one(&mut y, (&words.0, &words.1), buttons_width(shape.page, false, dpi), 2);
                }
            }
            Page::Allowed => {
                let all = entries_of_allowed();
                for words in &all {
                    one(&mut y, (&words.0, &words.1), 0, 2);
                }
                if all.is_empty() {
                    empty(&mut y, "Nothing is allowed right now.");
                }
            }
            Page::History => {
                let step = paint::history_height(dc, &fonts, dpi).max(1);
                let count = view.past.len();
                let today = local(SystemClock.wall());
                if paint {
                    // Only what can be seen: History can be long.
                    let first = (scroll / step).max(0) as usize;
                    for n in (first..count).take((visible / step + 2) as usize) {
                        let past = &view.past[n];
                        let when = text::history_when(&local(past.time), &today);
                        let line = text::history_line(past);
                        paint::history(dc, &line, &when, theme, &fonts, dpi, width - px(8, dpi), n as i32 * step - scroll, true);
                    }
                }
                y = count as i32 * step;
                if count == 0 {
                    empty(&mut y, "Nothing yet.");
                }
            }
            Page::Keys => {
                for key in &shape.keys.keys {
                    let about = text::key_servers(key);
                    one(&mut y, (&key.name, &about), buttons_width(shape.page, false, dpi), 2);
                }
                if shape.keys.keys.is_empty() {
                    empty(&mut y, text::NO_KEYS);
                }
                for (n, removed) in shape.keys.removed.iter().enumerate() {
                    if n == 0 {
                        y += px(14, dpi);
                        y = draw::wrapped(dc, &fonts.bold, theme.ink, "Recently removed", 0, y - scroll, width, paint)
                            + scroll
                            + px(4, dpi);
                    }
                    let about = text::deleted_on(&local(removed.until));
                    one(&mut y, (&removed.name, &about), buttons_width(shape.page, true, dpi), 2);
                }
            }
            Page::Phone => match phone_words() {
                (Some(row), notes) => {
                    one(&mut y, (&row.0, &row.1), buttons_width(shape.page, false, dpi), 2);
                    for (title, body) in notes {
                        y += px(12, dpi);
                        let (x, top) = (px(12, dpi), y - scroll);
                        let lay = |paint| {
                            let under = draw::wrapped(dc, &fonts.bold, theme.ink, &title, x, top + px(10, dpi), width - x, paint);
                            draw::wrapped(dc, &fonts.body, theme.ink, &body, x, under, width - x, paint) + px(10, dpi)
                        };
                        let bottom = lay(false);
                        if paint {
                            let area = RECT { left: 0, top, right: width, bottom };
                            let border = if theme.contrast { theme.ink } else { theme.line };
                            draw::rounded(
                                dc,
                                area,
                                px(10, dpi),
                                theme.accent_soft,
                                Some((border, px(1, dpi).max(1))),
                                theme.bg,
                                ROUND,
                            );
                            lay(true);
                        }
                        y += bottom - top;
                    }
                }
                (None, _) => empty(&mut y, "No phone is paired. With one, you can also decide when you are away from the PC."),
            },
            Page::About => {
                for (title, detail) in about_words() {
                    one(&mut y, (&title, &detail), 0, 3);
                }
            }
        }
    }
    (items, y)
}

fn place_about_buttons(at: &impl Fn(usize, Option<RECT>), fit: &impl Fn(&str) -> i32, left: i32, y: i32, tall: i32, gap: i32) {
    let available = state(|s| s.update.available.is_some()).unwrap_or(false);
    let auto_on = state(|s| s.update.prefs.auto_check).unwrap_or(true);
    let auto_label = if auto_on { "Auto-check: On" } else { "Auto-check: Off" };
    if let Some(view) = view()
        && let Some(btn) = find(view.window, ID_ABOUT_AUTO)
    {
        set_text(btn, auto_label);
    }
    let mut x = left;
    let check_w = fit("Check for updates");
    at(ID_ABOUT_CHECK, Some(rect(x, y, check_w, tall)));
    x += check_w + gap;
    let auto_w = fit(auto_label);
    at(ID_ABOUT_AUTO, Some(rect(x, y, auto_w, tall)));

    let mut next_y = y + tall + gap;
    if available {
        let mut ax = left;
        let inst_w = fit("Download & install");
        at(ID_ABOUT_INSTALL, Some(rect(ax, next_y, inst_w, tall)));
        ax += inst_w + gap;
        let notes_w = fit("Release notes");
        at(ID_ABOUT_NOTES, Some(rect(ax, next_y, notes_w, tall)));
        next_y += tall + gap;
    } else {
        at(ID_ABOUT_INSTALL, None);
        at(ID_ABOUT_NOTES, None);
    }

    let mut x2 = left;
    for (id, label) in [
        (ID_ABOUT_PRIVACY, "Privacy"),
        (ID_ABOUT_GITHUB, "GitHub"),
        (ID_ABOUT_SECURITY, "Security"),
        (ID_ABOUT_NOTICES, "Notices"),
    ] {
        let w = fit(label);
        at(id, Some(rect(x2, next_y, w, tall)));
        x2 += w + gap;
    }
}

fn about_words() -> Vec<(String, String)> {
    let ver = match version::build_commit() {
        Some(commit) => format!("Version {} ({commit})", version::build_version()),
        None => format!("Version {}", version::build_version()),
    };
    let mut rows = vec![("Keygate".into(), format!("{ver} \u{b7} MIT License \u{b7} Universal Software"))];
    if let Some(u) = state(|s| s.update.clone()) {
        let detail = if let Some(status) = u.status {
            if u.available.is_some() {
                format!(
                    "{status} Installing locks the vault and ends current approvals. Unsigned builds show 'Unknown publisher' in UAC."
                )
            } else {
                status
            }
        } else if !version::is_official_build() {
            "Development build (automatic update checks are disabled).".into()
        } else if u.prefs.auto_check {
            "Automatic daily update checks via GitHub Releases are on.".into()
        } else {
            "Automatic update checks are off.".into()
        };
        rows.push(("Updates".into(), detail));
    }
    rows
}

fn measure(dc: HDC, view: &View, shape: &Shape, theme: &Theme, dpi: i32, width: i32) -> (Vec<Item>, i32) {
    entries(dc, view, shape, theme, dpi, width, 0, false)
}

/// The entries measured for a list of at most `room`, narrower if they need a scroll bar.
fn fitted(dc: HDC, view: &View, shape: &Shape, theme: &Theme, dpi: i32, width: i32, room: i32) -> (Vec<Item>, i32) {
    // Before the scroll bar appears, or it is first drawn light in the dark.
    // SAFETY: our own window; the names are constants.
    let _ =
        unsafe { SetWindowTheme(view.list, if theme.dark { w!("DarkMode_Explorer") } else { w!("Explorer") }, PCWSTR::null()) };
    let (items, content) = measure(dc, view, shape, theme, dpi, width);
    if content <= room {
        return (items, content);
    }
    // SAFETY: takes numbers.
    let narrow = unsafe { windows::Win32::UI::HiDpi::GetSystemMetricsForDpi(SM_CXVSCROLL, dpi as u32) };
    measure(dc, view, shape, theme, dpi, width - narrow - px(4, dpi))
}

/// Moves the list's buttons to where it is scrolled to.
fn place_rows() {
    let Some(view) = view() else { return };
    let Some(shape) = view.built.clone() else { return };
    let dpi = dpi_of(view.window);
    let width = controls::client(view.list).right;
    let tall = px(BUTTON, dpi);
    let right = width;
    for &(control, id, _) in &view.buttons {
        let (at, w, from_right) = match id {
            ID_ROWS..ID_KEYS => ((id - ID_ROWS) / 10, px(72, dpi), 0),
            ID_KEYS..ID_REMOVED => {
                let n = (id - ID_KEYS) / 10;
                match (id - ID_KEYS) % 10 {
                    MORE => (n, px(36, dpi), 0),
                    _ => (n, px(140, dpi), px(36 + GAP, dpi)),
                }
            }
            ID_REMOVED.. => (shape.keys.keys.len() + (id - ID_REMOVED) / 10, px(84, dpi), 0),
            _ => continue,
        };
        let area = view.items.get(at).map(|item| {
            let top = item.top - view.scroll + (item.height - tall) / 2;
            rect(right - from_right - w, top, w, tall)
        });
        place(control, area);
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
    }
}

/// The page as text, for screen readers and tests.
fn listed(shape: &Shape, view: &View) -> String {
    if shape.first {
        return format!("{WELCOME}. {}. {}. {}. {}.", FIRST_KEY.0, FIRST_KEY.1, FIRST_PHONE.0, FIRST_PHONE.1);
    }
    let lines = |entries: Vec<(String, String)>, none: &str| match entries.is_empty() {
        true => none.to_owned(),
        false => entries.into_iter().map(|(a, b)| format!("{a} | {b}")).collect::<Vec<_>>().join("\r\n"),
    };
    match shape.page {
        Page::Locked => {
            let why = (!shape.rows.is_empty()).then_some(format!("{}\r\n", text::LOCKED_REQUEST)).unwrap_or_default();
            why + &lines(locked_entries(), "No request waits.")
        }
        Page::Allowed => lines(entries_of_allowed(), "None"),
        Page::History => {
            let today = local(SystemClock.wall());
            let all: Vec<String> = view
                .past
                .iter()
                .take(READABLE)
                .map(|past| {
                    let line = text::history_line(past);
                    let parts = [line.title, line.about, line.outcome, text::history_when(&local(past.time), &today)];
                    parts.into_iter().filter(|p| !p.is_empty()).collect::<Vec<_>>().join(" | ")
                })
                .collect();
            if all.is_empty() { "None".into() } else { all.join("\r\n") }
        }
        Page::Keys => text::keys_listed(&shape.keys, local),
        Page::Phone => match phone_words() {
            (Some(row), notes) => lines(std::iter::once(row).chain(notes).collect(), ""),
            (None, _) => "No phone is paired".into(),
        },
        Page::About => lines(about_words(), ""),
    }
}

/// What changes as time passes: the countdowns, the card's words and what can be clicked.
pub fn update() {
    let Some(view) = view() else { return };
    let Some(shape) = view.built.clone() else { return };
    if waiting(|w| w.main.visible()) != Some(true) {
        return;
    }
    let now = now();
    // Clicks that come too soon after a change are ignored (see `Waiting`); greying the buttons for that moment would
    // only make them flicker.
    let Some(blocked) = waiting(|w| w.blocked()) else { return };
    let busy = state(|s| s.vault_busy || s.forms.hello()).unwrap_or(false);
    let card = card();
    let (title, sub) = match shape.first {
        true => (WELCOME.to_owned(), WELCOME_WORDS.to_owned()),
        false => (card.title.clone(), card.sub.clone()),
    };
    let before = (find(view.window, ID_STATUS), find(view.window, ID_STATUS_MORE));
    if let (Some(a), Some(b)) = before {
        let changed = controls::read_text(a) != title || controls::read_text(b) != sub;
        set_text(a, &title);
        set_text(b, &sub);
        if changed {
            layout();
        }
    }
    if let Some(note) = find(view.window, ID_NOTE) {
        set_text(note, &note_words());
    }
    let label = if shape.first { SET_UP.to_owned() } else { unlock_label() };
    if let Some(button) = find(view.window, ID_UNLOCK) {
        set_text(button, &label);
    }
    for (id, on) in [
        (ID_UNLOCK, !blocked && !busy),
        (ID_TIMES, !blocked && !busy),
        (ID_REMOVE_PHONE, !blocked && !busy),
        (ID_NEW_KEY, !busy),
        (ID_IMPORT_KEY, !busy),
        (ID_PAIR_PHONE, !busy),
    ] {
        if let Some(button) = find(view.window, id) {
            enable(button, on);
        }
    }
    if let Some(button) = find(view.window, ID_END_WINDOWS) {
        enable(button, state(|s| !s.rows.is_empty()) == Some(true));
    }
    let update_busy = state(|s| s.update.checking || s.update.downloading).unwrap_or(false);
    let has_waiting = waiting(|w| !w.rows().is_empty()).unwrap_or(false);
    if let Some(button) = find(view.window, ID_ABOUT_CHECK) {
        enable(button, !update_busy);
    }
    if let Some(button) = find(view.window, ID_ABOUT_INSTALL) {
        enable(button, !update_busy && !blocked && !busy && !has_waiting);
    }
    keys::update(&view, &shape.keys, now);
    let said = listed(&shape, &view);
    set_text(view.list, &said);
    let painted = format!("{said}{}|{}", view.heading.1, card.locked);
    if painted != view.painted {
        with_view(|v| v.painted = painted);
        // SAFETY: our own window.
        unsafe {
            let _ = InvalidateRect(Some(view.list), None, false);
            let _ = InvalidateRect(Some(view.window), None, false);
        }
    }
}

/// A click on one of the vault's or the phone's buttons, if it counts.
fn vault_command(id: usize) {
    let may_lock = waiting(|w| w.may_lock(now())) == Some(true);
    let may_start = || waiting(|w| w.may_start(now())) == Some(true) && state(|s| s.vault_busy || s.forms.hello()) == Some(false);
    let Some(vault) = state(|s| s.vault.clone()).flatten() else { return };
    let unlock = |time| tell(Msg::Manage { ticket: 0, job: Job::Unlock { time } });
    match id {
        ID_LOCK_NOW if may_lock => tell(Msg::LockVault),
        ID_HARD_LOCK if may_lock => tell(Msg::HardLockVault),
        ID_DISABLE_PHONE_UNLOCK if may_start() => {
            if let Some(phone) = vault.phone {
                form::open(Open::DisablePhoneUnlock { name: phone.name });
            }
        }
        ID_UNLOCK if may_start() => unlock(vault.time),
        ID_TIMES if may_start() => {
            let button = view().and_then(|v| find(v.window, ID_TIMES));
            // Picking a time is the click; not if something came up while the menu was open.
            if let Some(time) = button.and_then(|b| times::pick_unlock(b, vault.time))
                && may_start()
            {
                unlock(time);
            }
        }
        ID_REMOVE_PHONE if may_start() => {
            if let Some(phone) = vault.phone {
                form::open(Open::Unpair { name: phone.name });
            }
        }
        _ => {}
    }
}

/// A button or a key.
fn command(id: usize, from: HWND) {
    match id {
        // Esc arrives as IDCANCEL. It only closes: what waits is in the prompt.
        id if id == IDCANCEL.0 as usize => {
            waiting(|w| w.main.close());
        }
        ID_END_WINDOWS => tell(Msg::EndAll),
        ID_UNLOCK | ID_TIMES | ID_LOCK_NOW | ID_HARD_LOCK | ID_DISABLE_PHONE_UNLOCK | ID_REMOVE_PHONE => vault_command(id),
        ID_NEW_KEY => form::open(Open::New),
        ID_IMPORT_KEY => form::open(Open::Import),
        ID_PAIR_PHONE => form::pair_phone(),
        ID_LOCKED_ABOUT => {
            waiting(|w| w.main.select(Page::About, now()));
            layout();
            update();
        }
        ID_ABOUT_BACK => {
            waiting(|w| w.main.select(Page::Locked, now()));
            layout();
            update();
        }
        ID_ABOUT_CHECK => super::ui::start_update_check(true),
        ID_ABOUT_INSTALL => super::ui::start_update_download(),
        ID_ABOUT_NOTES => {
            if let Some(url) = state(|s| s.update.available.as_ref().map(|m| m.release_url.clone())).flatten() {
                super::update::spawn_open_url(&url);
            }
        }
        ID_ABOUT_AUTO => super::ui::toggle_auto_check(),
        ID_ABOUT_PRIVACY => super::update::spawn_open_url(super::update::PRIVACY_URL),
        ID_ABOUT_GITHUB => super::update::spawn_open_url(super::update::repo_url()),
        ID_ABOUT_SECURITY => super::update::spawn_open_url(super::update::SECURITY_URL),
        ID_ABOUT_NOTICES => super::update::spawn_open_notices(),
        ID_ROWS..ID_KEYS => {
            // A button that is gone stands for nothing; a command without one, as a test sends it, for that position.
            let buttons = view().map(|v| v.buttons).unwrap_or_default();
            let row = match from.is_invalid() {
                true => buttons.iter().find(|b| b.1 == id).and_then(|b| b.2),
                false => buttons.iter().find(|b| b.0 == from).and_then(|b| b.2),
            };
            if let Some((rows, choice)) = row.and_then(|r| waiting(|w| w.deny_listed(r, now())).flatten()) {
                tell(Msg::Click { rows, choice });
            }
        }
        ID_KEYS.. => keys::command(id),
        _ => {
            if let Some(&page) = id.checked_sub(ID_TABS).and_then(|n| PAGES.get(n)) {
                waiting(|w| w.main.select(page, now()));
                with_view(|v| v.stale = true);
                // Servers may have been added since, and removed keys may be due.
                if page == Page::Keys {
                    tell(Msg::Refresh);
                }
            }
        }
    }
    sync(Show::Keep);
    // The chosen page is drawn from the state, not from a change of text.
    if let Some(view) = view() {
        for n in 0..NAMES.len() {
            if let Some(button) = find(view.window, ID_TABS + n) {
                // SAFETY: our own control.
                let _ = unsafe { InvalidateRect(Some(button), None, false) };
            }
        }
        // SAFETY: our own window.
        let _ = unsafe { InvalidateRect(Some(view.window), None, false) };
    }
}

/// The entry whose button got the keyboard is scrolled to.
fn reveal(id: usize) {
    let Some(view) = view() else { return };
    let keys = view.built.as_ref().map_or(0, |s| s.keys.keys.len());
    let at = match id {
        ID_ROWS..ID_KEYS => (id - ID_ROWS) / 10,
        ID_KEYS..ID_REMOVED => (id - ID_KEYS) / 10,
        ID_REMOVED.. => keys + (id - ID_REMOVED) / 10,
        _ => return,
    };
    let Some(&Item { top, height }) = view.items.get(at) else { return };
    let visible = controls::client(view.list).bottom;
    if top < view.scroll {
        scroll_to(top);
    } else if top + height > view.scroll + visible {
        scroll_to((top + height - visible).min(top));
    }
}

fn paint_window(window: HWND) {
    let Some(view) = view() else { return };
    let theme = draw::theme(view.dark);
    let dpi = dpi_of(window);
    let fonts = fonts(dpi);
    let first = view.built.as_ref().is_some_and(|s| s.first);
    draw::buffered(window, |dc, area| {
        // SAFETY: the context of this paint.
        unsafe {
            draw::fill(dc, area, theme.bg);
            if let Some(at) = view.icon {
                draw::icon(dc, at.x, at.y, px(ICON, dpi), theme.dark);
            }
            if first {
                let (at, _) = view.heading;
                for (n, &top) in view.lines.iter().enumerate() {
                    let (title, body) = [FIRST_KEY, FIRST_PHONE][n.min(1)];
                    let line = RECT { left: at.left, top, right: at.right, bottom: top + px(1, dpi).max(1) };
                    draw::fill(dc, line, theme.line);
                    let right = at.right - px(if n == 0 { 170 } else { 90 }, dpi);
                    let under = draw::clamped(dc, &fonts.bold, theme.ink, title, at.left, top + px(12, dpi), right, 1, true);
                    draw::clamped(dc, &fonts.body, theme.dim, body, at.left, under, right, 2, true);
                }
                return;
            }
            if view.icon.is_none() {
                let locked = card().locked;
                let hair = px(1, dpi).max(1);
                // Sidebar status pill, divider, and footer attribution (title bar already shows the Keygate badge + title).
                let has_sidebar = page() != Page::About || !locked;
                if has_sidebar {
                    let nav_right = px(NAV - 10, dpi);
                    draw::fill(dc, RECT { left: nav_right, top: 0, right: nav_right + hair, bottom: area.bottom }, theme.line);
                    let (pill_label, pill_fg, pill_bg, pill_dot) = match locked {
                        false => ("Unlocked", theme.good, theme.good_bg, Some(theme.good)),
                        true => ("Locked", theme.dim, theme.soft, Some(theme.dim)),
                    };
                    draw::pill(
                        dc,
                        px(12, dpi),
                        px(14, dpi),
                        pill_label,
                        pill_fg,
                        pill_bg,
                        pill_dot,
                        &theme,
                        &fonts,
                        dpi,
                        theme.bg,
                    );
                    draw::fill(
                        dc,
                        RECT { left: px(12, dpi), top: px(44, dpi), right: nav_right - px(10, dpi), bottom: px(44, dpi) + hair },
                        theme.line,
                    );
                    let footer = RECT {
                        left: px(12, dpi),
                        top: area.bottom - px(26, dpi),
                        right: nav_right - px(8, dpi),
                        bottom: area.bottom - px(8, dpi),
                    };
                    draw::words(dc, &fonts.small, theme.dim, "Universal Software", footer, DT_LEFT | DT_VCENTER | DT_SINGLELINE);
                }
                let border = if theme.contrast { theme.ink } else { theme.line };
                draw::rounded(dc, view.card, px(10, dpi), theme.card, Some((border, hair)), theme.bg, ROUND);
            }
            let (at, heading) = &view.heading;
            if !heading.is_empty() {
                draw::words(dc, &fonts.heading, theme.ink, heading, *at, DT_SINGLELINE);
            }
        }
    });
}

fn paint_list(list: HWND) {
    let Some(view) = view() else { return };
    let Some(shape) = view.built.clone() else { return };
    let theme = draw::theme(view.dark);
    let dpi = dpi_of(view.window);
    draw::buffered(list, |dc, area| {
        // SAFETY: the context of this paint.
        unsafe { draw::fill(dc, area, theme.bg) };
        entries(dc, &view, &shape, &theme, dpi, area.right, view.scroll, true);
    });
}

/// # Safety
/// `item` must be the structure that came with WM_DRAWITEM for one of our buttons.
unsafe fn draw_item(item: &DRAWITEMSTRUCT) {
    let Some(view) = view() else { return };
    let theme = draw::theme(view.dark);
    let dpi = dpi_of(view.window);
    let id = item.CtlID as usize;
    let label = controls::read_text(item.hwndItem);
    let state = Press {
        pressed: item.itemState.0 & ODS_SELECTED.0 != 0,
        disabled: item.itemState.0 & ODS_DISABLED.0 != 0,
        focused: item.itemState.0 & ODS_FOCUS.0 != 0 && item.itemState.0 & ODS_NOFOCUSRECT.0 == 0,
    };
    let first = view.built.as_ref().is_some_and(|s| s.first);
    let tab = id.checked_sub(ID_TABS).filter(|&n| n < NAMES.len());
    let here = tab.map(|n| PAGES[n] == page());
    let locked = waiting(|w| w.locked()) == Some(true);
    // The colour goes to the one thing the page is for.
    let primary = match id {
        ID_UNLOCK => locked,
        ID_TIMES => locked,
        ID_NEW_KEY => true,
        _ => false,
    };
    let look = match here {
        Some(here) => Look::Page(here),
        None if primary => Look::Primary,
        None => Look::Plain,
    };
    let sides = match id {
        ID_UNLOCK if !first => Sides { left: true, right: false },
        ID_TIMES => Sides { left: false, right: true },
        _ => ROUND,
    };
    let shown = match id {
        ID_TIMES => "\u{25BE}",
        ID_KEYS..ID_REMOVED if (id - ID_KEYS) % 10 == MORE => "\u{22EF}",
        _ => &label,
    };
    // On the card, what is behind a button is the card's colour.
    let on_card = matches!(id, ID_UNLOCK | ID_TIMES | ID_LOCK_NOW) && view.icon.is_none();
    let behind = if on_card { theme.card } else { theme.bg };
    let area = item.rcItem;
    // SAFETY: the context of the structure is valid while the message is handled.
    unsafe {
        draw::offscreen(item.hDC, area, |dc| {
            let area = RECT { left: 0, top: 0, right: area.right - area.left, bottom: area.bottom - area.top };
            draw::button(dc, area, shown, &theme, dpi, behind, look, sides, &state);
        });
    }
}

/// The colours of the card's and the welcome's words.
fn static_colours(dc: HDC, control: HWND) -> Option<LRESULT> {
    let view = view()?;
    let theme = draw::theme(view.dark);
    // SAFETY: asks for the id of our own control.
    let id = unsafe { GetDlgCtrlID(control) } as usize;
    let first = view.built.as_ref().is_some_and(|s| s.first);
    let back = if view.icon.is_some() || id == ID_NOTE { theme.bg } else { theme.card };
    let problem = state(|s| s.vault.as_ref().is_some_and(|v| v.problem.is_some())).unwrap_or(false);
    let colour = match id {
        ID_STATUS => theme.ink,
        ID_STATUS_MORE if problem && !first => theme.warn,
        ID_NOTE if problem => theme.warn,
        _ => theme.dim,
    };
    // SAFETY: the context that came with the message, and a system brush that is never deleted.
    unsafe {
        SetTextColor(dc, draw::colour(colour));
        SetBkColor(dc, draw::colour(back));
        SetDCBrushColor(dc, draw::colour(back));
        Some(LRESULT(GetStockObject(DC_BRUSH).0 as isize))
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
unsafe extern "system" fn window_procedure(window: HWND, message: u32, wparam: WPARAM, lparam: LPARAM) -> LRESULT {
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
        // SAFETY: for WM_DRAWITEM the parameter points to a DRAWITEMSTRUCT of one of our buttons.
        WM_DRAWITEM => unsafe {
            draw_item(&*(lparam.0 as *const DRAWITEMSTRUCT));
            return LRESULT(1);
        },
        WM_CTLCOLORSTATIC => {
            if let Some(brush) = static_colours(HDC(wparam.0 as *mut _), HWND(lparam.0 as *mut _)) {
                return brush;
            }
            // SAFETY: passing on the arguments we were given.
            return unsafe { DefWindowProcW(window, message, wparam, lparam) };
        }
        WM_TIMER => update(),
        WM_MOUSEWHEEL => {
            if let Some(view) = view()
                && let Some(to) = controls::scrolled(view.list, message, wparam, view.scroll, px(20, dpi_of(window)))
            {
                scroll_to(to);
            }
        }
        WM_CLOSE => command(IDCANCEL.0 as usize, HWND::default()),
        WM_GETMINMAXINFO => {
            let (width, height) = outer_size(LEAST_WIDTH, LEAST_HEIGHT, dpi_of(window));
            // SAFETY: for this message the parameter points to a MINMAXINFO.
            let info = unsafe { &mut *(lparam.0 as *mut MINMAXINFO) };
            info.ptMinTrackSize = POINT { x: width, y: height };
        }
        WM_SIZE if wparam.0 as u32 != SIZE_MINIMIZED => {
            if waiting(|w| w.main.visible()) == Some(true) {
                layout();
                // SAFETY: our own window.
                let _ = unsafe { InvalidateRect(Some(window), None, false) };
            }
        }
        WM_DPICHANGED => {
            // SAFETY: for WM_DPICHANGED the parameter points to the suggested rectangle. The layout follows later, as this
            // can arrive in the middle of one.
            unsafe {
                let area = *(lparam.0 as *const RECT);
                let (w, h) = (area.right - area.left, area.bottom - area.top);
                let _ = SetWindowPos(window, None, area.left, area.top, w, h, SWP_NOZORDER | SWP_NOACTIVATE);
                let _ = PostMessageW(Some(window), WM_RELAYOUT, WPARAM(0), LPARAM(0));
            }
        }
        WM_RELAYOUT => sync(Show::Keep),
        // SAFETY: passing on the arguments we were given.
        _ => return unsafe { DefWindowProcW(window, message, wparam, lparam) },
    }
    LRESULT(0)
}

/// The system's colours or theme changed.
pub fn retheme() {
    if let Some(view) = view() {
        let dark = super::setup::dark_mode();
        with_view(|v| (v.dark, v.built) = (dark, None));
        draw::dark_title(view.window, dark);
        if waiting(|w| w.main.visible()) == Some(true) {
            sync(Show::Keep);
        }
        // SAFETY: our own window, with all of its children.
        let _ = unsafe { RedrawWindow(Some(view.window), None, None, RDW_INVALIDATE | RDW_ALLCHILDREN) };
    }
}
