//! The form for adding, changing and removing keys: a window of its own, not owned by the main one, so that requests are
//! never covered by it. What it holds and what counts is decided by [`keygate_win::forms`]; here it is only made to look
//! so. The same rule as in `ui` holds: the shared state is borrowed only between Win32 calls, never across one.

use std::io::Read;
use std::os::windows::process::CommandExt;
use std::process::{Command, Stdio};
use std::rc::Rc;

use keygate_win::broker::{Clock, Did, MAX_KEY_NAME, MAX_KEY_TEXT, Msg};
use keygate_win::forms::{Cancel, Copied, Kind, Note, Open, ScanStep, Sheet};
use keygate_win::style::Rgb;
use keygate_win::text::{scan_words, time_label};
use keygate_wire::ipc::ConnectMode;
use qrcodegen::{QrCode, QrCodeEcc};
use windows::Win32::Foundation::{HWND, LPARAM, LRESULT, POINT, RECT, WPARAM};
use windows::Win32::Graphics::Gdi::*;
use windows::Win32::System::LibraryLoader::GetModuleHandleW;
use windows::Win32::UI::Controls::{
    BST_CHECKED, BST_UNCHECKED, DRAWITEMSTRUCT, EM_SETLIMITTEXT, EM_SETSEL, ODS_DISABLED, ODS_FOCUS, ODS_NOFOCUSRECT,
    ODS_SELECTED, SetScrollInfo, SetWindowTheme, ShowScrollBar,
};
use windows::Win32::UI::HiDpi::{AdjustWindowRectExForDpi, GetSystemMetricsForDpi};
use windows::Win32::UI::Input::KeyboardAndMouse::{GetCapture, GetFocus, IsWindowEnabled, SetFocus};
use windows::Win32::UI::WindowsAndMessaging::*;
use windows::core::{PCWSTR, Result, w};

use super::controls::{enable, read_text, set_text};
use super::draw::{self, Look as ButtonLook, Press, ROUND, Theme, fonts, px};
use super::sys::{self, SystemClock, wide};
use super::times;
use super::ui::{self, state, tell};

mod source;

// The control ids, which `scripts/e2e-windows.sh` also uses. Cancel and Close are IDCANCEL (2), which Esc also sends.
const ID_NAME: usize = 601;
const ID_LOCK: usize = 602;
const ID_BACKUP: usize = 603;
const ID_PATH: usize = 604;
const ID_BROWSE: usize = 605;
const ID_ACTION: usize = 606;
const ID_COPY: usize = 607;
const ID_DELETE: usize = 608;
const ID_PUBLIC: usize = 609;
const ID_MESSAGE: usize = 610;
/// Shows the default time and opens the menu of times.
const ID_TIME: usize = 612;
/// The command the user is to run, on the QR code's page.
const ID_COMMAND: usize = 613;
/// Optional manual IP/hostname[:port] override on Step 1 of pairing.
const ID_MANUAL: usize = 614;
/// Step 1 connection mode radios and navigation buttons.
const ID_MODE_AUTO: usize = 615;
const ID_MODE_VPN: usize = 616;
const ID_MODE_CUSTOM: usize = 617;
const ID_SHOW_QR: usize = 618;
const ID_CHANGE_CONN: usize = 619;
const ID_IMPORT_ANOTHER: usize = 663;
/// After the texts, which count up from [`ID_TEXT`].
const ID_SHARED: usize = 680;
const SHARE: &str = "Let every session on this PC use a time allowed for this key";
const SHARE_NEEDS_SERVER: &str = "Let every session on this PC use it (needs a server)";
/// Test builds only: the QR code's text, which a test cannot read off the picture.
#[cfg(feature = "fake-hello")]
const ID_QR_TEXT: usize = 690;
/// The container of the server ticks, and the tick of server `n` in it.
const ID_SERVERS: usize = 611;
const ID_TICKS: usize = 700;
/// Texts that never change.
const ID_TEXT: usize = 620;

const TIMER: usize = 1;
/// For the Copy button of what is no key.
const NO_KEY: [u8; 32] = [0; 32];
const WM_RELAYOUT: u32 = WM_APP + 2;
/// Client width and margin at 96 DPI.
const WIDTH: i32 = 440;
const MARGIN: i32 = 20;
const INNER: i32 = WIDTH - 2 * MARGIN;
/// Servers that show before their list scrolls, in height.
const SERVERS: i32 = 184;
/// The height of a box around an edit, and the space inside it.
const BOX: i32 = 34;
const PAD: i32 = 10;

const STYLE: WINDOW_STYLE = WINDOW_STYLE(WS_OVERLAPPED.0 | WS_CAPTION.0 | WS_SYSMENU.0 | WS_MINIMIZEBOX.0 | WS_CLIPCHILDREN.0);
/// `SS_NOPREFIX`, so that `&` shows, and `SS_EDITCONTROL`, so that a long path wraps.
const STATIC_STYLE: u32 = 0x80 | 0x2000;
/// The side of the QR code.
const CODE: i32 = 264;
/// Where a tick box's label starts.
const CHECK_TEXT: i32 = 30;
const CREATE_NO_WINDOW: u32 = 0x0800_0000;

#[derive(Clone, Copy, PartialEq, Eq)]
enum Look {
    Plain,
    Faint,
    /// The name of a group.
    Label,
    /// The page's heading.
    Title,
    /// The code to compare with the phone's.
    Code,
}

struct Skin {
    fonts: Rc<draw::Fonts>,
    background: HBRUSH,
    panel: HBRUSH,
}

impl Skin {
    fn font(&self, look: Look) -> &draw::Font {
        match look {
            Look::Plain => &self.fonts.body,
            Look::Faint => &self.fonts.small,
            Look::Label => &self.fonts.bold,
            Look::Title => &self.fonts.heading,
            Look::Code => &self.fonts.server,
        }
    }
}

impl Drop for Skin {
    fn drop(&mut self) {
        // SAFETY: our own brushes, which no control uses any more when the last reference goes.
        unsafe {
            let _ = DeleteObject(self.background.into());
            let _ = DeleteObject(self.panel.into());
        }
    }
}

#[derive(Clone)]
pub struct FormView {
    pub window: HWND,
    dark: bool,
    skin: Option<Rc<Skin>>,
    /// The page the controls were made for.
    built: Option<Kind>,
    /// Texts with their look; the message is one of them.
    texts: Vec<(HWND, Look)>,
    servers: Option<HWND>,
    /// Tick boxes with their top and height in the list.
    ticks: Vec<(HWND, i32, i32)>,
    scroll: i32,
    content: i32,
    /// Where the QR code is painted.
    code: Option<RECT>,
    /// The boxes painted around the edits.
    boxes: Vec<(HWND, RECT)>,
    /// What had the keyboard when the window lost it.
    focus: HWND,
    copied: Copied,
    pickers: u64,
    /// What of the import's controls was placed.
    source: source::Shape,
}

fn view() -> Option<FormView> {
    state(|s| s.form.clone()).flatten()
}

fn with_view<T>(f: impl FnOnce(&mut FormView) -> T) -> Option<T> {
    state(|s| s.form.as_mut().map(f)).flatten()
}

fn sheet<T>(f: impl FnOnce(&Sheet) -> T) -> Option<T> {
    state(|s| s.forms.sheet().map(f)).flatten()
}

fn control(parent: HWND, id: usize) -> Option<HWND> {
    // SAFETY: asks for a child of our own window.
    unsafe { GetDlgItem(Some(parent), id as i32).ok() }
}

/// Opens the form for this, or brings the one that is open to the front.
pub fn open(what: Open) {
    let now = SystemClock.now();
    let home = std::env::var("USERPROFILE").unwrap_or_default();
    let Some((opened, hello)) = state(|s| (s.forms.open(what, &s.keys, &home, now), s.forms.hello())) else { return };
    if opened {
        // A pairing that ended made room in its own window.
        if view().is_some() {
            with_view(|v| v.built = None);
            sync();
            // SAFETY: our own window.
            let _ = view().map(|v| unsafe { SetForegroundWindow(v.window) });
            return;
        }
        match create() {
            Ok(window) => {
                // SAFETY: our own window, just made.
                unsafe {
                    build();
                    layout(true);
                    let _ = ShowWindow(window, SW_SHOWNORMAL);
                    let _ = SetForegroundWindow(window);
                    focus_first();
                }
            }
            Err(e) => {
                eprintln!("keygate: could not make the form: {e}");
                state(|s| s.forms.cancel());
            }
        }
    } else if let Some(view) = view().filter(|_| !hello) {
        // Not while Hello's prompt is up: that one has to stay in front.
        // SAFETY: our own window.
        unsafe {
            if IsIconic(view.window).as_bool() {
                let _ = ShowWindow(view.window, SW_RESTORE);
            }
            let _ = SetForegroundWindow(view.window);
        }
    }
}

/// "Pair a phone": opens Step 1 (connection mode chooser) without starting the bridge yet;
/// the bridge starts once the user clicks "Show QR code".
pub fn pair_phone() {
    open(Open::Scan);
    if let Some(dir) = state(|s| s.dir.clone()) {
        let mode = keygate_win::files::load_connect_mode(&dir);
        let custom = keygate_win::files::load_first_endpoint(&dir);
        state(|s| s.forms.init_scan_mode(mode, custom));
        rebuild();
    }
}

/// The page's content changed, not only its state.
pub fn rebuild() {
    if sheet(|s| s.kind) == Some(Kind::Scan) {
        with_view(|v| v.built = None);
    }
    sync();
}

fn register() -> Result<()> {
    // SAFETY: our own classes, registered with procedures of the required signature. A second registration fails and
    // changes nothing.
    unsafe {
        let instance = GetModuleHandleW(None)?.into();
        for (name, procedure) in [(w!("keygate-form"), form_procedure as _), (w!("keygate-servers"), servers_procedure as _)] {
            let class = WNDCLASSW {
                lpfnWndProc: Some(procedure),
                hInstance: instance,
                lpszClassName: name,
                hCursor: LoadCursorW(None, IDC_ARROW)?,
                hIcon: LoadIconW(Some(instance), ui::ICON)?,
                ..Default::default()
            };
            RegisterClassW(&class);
        }
    }
    Ok(())
}

fn create() -> Result<HWND> {
    register()?;
    let dark = super::setup::dark_mode();
    // SAFETY: the class registered above and constant strings. Not owned and never topmost.
    let window = unsafe {
        CreateWindowExW(
            WS_EX_CONTROLPARENT,
            w!("keygate-form"),
            w!("Keygate"),
            STYLE,
            0,
            0,
            100,
            100,
            None,
            None,
            Some(GetModuleHandleW(None)?.into()),
            None,
        )?
    };
    draw::dark_title(window, dark);
    state(|s| {
        s.form = Some(FormView {
            window,
            dark,
            skin: None,
            built: None,
            texts: vec![],
            servers: None,
            ticks: vec![],
            scroll: 0,
            content: 0,
            code: None,
            boxes: vec![],
            focus: HWND::default(),
            copied: Copied::default(),
            pickers: 0,
            source: source::Shape::default(),
        });
    });
    // SAFETY: our own window.
    unsafe { SetTimer(Some(window), TIMER, 100, None) };
    Ok(window)
}

fn child(parent: HWND, class: PCWSTR, label: &str, style: u32, extended: WINDOW_EX_STYLE, id: usize) -> Option<HWND> {
    let label = wide(label);
    // SAFETY: a system class or our own; the label is NUL-terminated and lives through the call.
    unsafe {
        CreateWindowExW(
            extended,
            class,
            PCWSTR(label.as_ptr()),
            WS_CHILD | WS_VISIBLE | WINDOW_STYLE(style),
            0,
            0,
            0,
            0,
            Some(parent),
            Some(HMENU(id as *mut _)),
            Some(GetModuleHandleW(None).ok()?.into()),
            None,
        )
        .ok()
    }
}

/// A button of the form, painted by [`draw_item`].
fn push_button(window: HWND, id: usize, label: &str) {
    let style = WS_TABSTOP.0 | (BS_OWNERDRAW | BS_NOTIFY) as u32;
    child(window, w!("BUTTON"), label, style, WINDOW_EX_STYLE(0), id);
}

/// # Safety
/// `window` must be the form, on its own thread, while the shared state is not borrowed.
unsafe fn push_edit(window: HWND, id: usize, content: &str, style: u32) {
    let style = WS_TABSTOP.0 | ES_AUTOHSCROLL as u32 | style;
    if let Some(edit) = child(window, w!("EDIT"), "", style, WINDOW_EX_STYLE(0), id) {
        let limit = if id == ID_NAME { MAX_KEY_NAME } else { 32767 };
        let content = wide(content);
        // SAFETY: our own control; the text is NUL-terminated and lives through the call.
        unsafe {
            SendMessageW(edit, EM_SETLIMITTEXT, Some(WPARAM(limit)), None);
            let _ = SetWindowTextW(edit, PCWSTR(content.as_ptr()));
        }
    }
}

/// Makes the controls of the page, in the order of the Tab key.
///
/// # Safety
/// Not while the shared state is borrowed.
unsafe fn build() {
    let Some(view) = view() else { return };
    let Some((kind, name, path, servers, public, file, code)) = sheet(|s| {
        let outcome = s.outcome.clone();
        let public = outcome.as_ref().map(|o| {
            let pasted = o.imported_from_clipboard.then(|| s.clipboard_warning.clone().unwrap_or_default());
            (o.did, o.public_line.clone(), pasted)
        });
        let servers: Vec<(String, bool)> =
            s.servers.iter().map(|t| (format!("{}\n{}", t.server.name, t.server.fingerprint), t.ticked)).collect();
        (s.kind, s.name.clone(), s.path.clone(), servers, public, outcome.and_then(|o| o.file), s.code.clone())
    }) else {
        return;
    };
    let Some(scan) = sheet(|s| s.scan.clone()) else { return };
    // SAFETY: our own windows and controls, on the thread that owns them.
    unsafe {
        while let Ok(old) = GetWindow(view.window, GW_CHILD) {
            if DestroyWindow(old).is_err() {
                break;
            }
        }
        let window = view.window;
        let mut texts = vec![];
        let mut next = ID_TEXT;
        let mut text = |label: &str, look: Look| {
            if let Some(control) = child(window, w!("STATIC"), label, STATIC_STYLE, WINDOW_EX_STYLE(0), next) {
                texts.push((control, look));
            }
            next += 1;
        };
        let button = |id, label: &str| push_button(window, id, label);
        let check = |id, label: &str| {
            let style = WS_TABSTOP.0 | (BS_AUTOCHECKBOX | BS_NOTIFY) as u32;
            if let Some(check) = child(window, w!("BUTTON"), label, style, WINDOW_EX_STYLE(0), id) {
                own_look(check);
            }
        };
        let edit = |id, content: &str, style: u32| push_edit(window, id, content, style);
        let mut container = None;
        let mut ticks = vec![];
        let mut sources = vec![];
        let mut another = false;
        let (title, action) = match kind {
            Kind::New => ("New key".to_owned(), "Create"),
            Kind::Import => ("Import key".to_owned(), "Import"),
            Kind::Edit => ("Edit key".to_owned(), "Save"),
            Kind::Remove => (format!("Remove \u{201c}{name}\u{201d}?"), "Remove"),
            Kind::Restore => (format!("Restore \u{201c}{name}\u{201d}?"), "Restore"),
            Kind::Scan => ("Pair a phone".to_owned(), ""),
            Kind::Pair => ("Is this the code on your phone?".to_owned(), "The codes match"),
            Kind::Unpair => (format!("Remove \u{201c}{name}\u{201d}?"), "Remove"),
            Kind::DisablePhoneUnlock => (format!("Disable phone unlock for \u{201c}{name}\u{201d}?"), "Disable"),
            Kind::Result => ("Key added".to_owned(), ""),
        };
        set_text(window, "Keygate");
        text(&title, Look::Title);
        match kind {
            Kind::New | Kind::Import | Kind::Edit => {
                if kind == Kind::Import {
                    sources = source::build(window, &path);
                }
                text("Name", Look::Label);
                edit(ID_NAME, &name, 0);
                text("Servers", Look::Label);
                text("These can be allowed for a time. For any other server you are asked every time.", Look::Faint);
                let style = WS_CLIPCHILDREN.0 | WS_VSCROLL.0;
                container = child(window, w!("keygate-servers"), "", style, WS_EX_CONTROLPARENT, ID_SERVERS);
                if let Some(list) = container {
                    let theme = if view.dark { w!("DarkMode_Explorer") } else { w!("Explorer") };
                    let _ = SetWindowTheme(list, theme, PCWSTR::null());
                    for (n, (label, ticked)) in servers.iter().enumerate() {
                        let style = WS_TABSTOP.0 | (BS_AUTOCHECKBOX | BS_MULTILINE | BS_NOTIFY | BS_TOP) as u32;
                        // An ampersand would underline the next letter instead of showing.
                        let label = label.replace('&', "&&");
                        let tick = child(list, w!("BUTTON"), &label, style, WINDOW_EX_STYLE(0), ID_TICKS + n);
                        if let Some(tick) = tick {
                            own_look(tick);
                            let state = if *ticked { BST_CHECKED } else { BST_UNCHECKED };
                            SendMessageW(tick, BM_SETCHECK, Some(WPARAM(state.0 as usize)), None);
                            ticks.push((tick, 0, 0));
                        }
                    }
                }
                text("Not listed? Connect to the server once with ssh first.", Look::Faint);
                text("Time offered first", Look::Label);
                button(ID_TIME, "");
                check(ID_LOCK, "End allowed times when the screen locks");
                check(ID_SHARED, SHARE);
                if kind == Kind::New {
                    check(ID_BACKUP, "Save a backup file (only possible now)");
                    edit(ID_PATH, &path, 0);
                    text("The backup file is not encrypted. Put it in your password manager, then delete the file.", Look::Faint);
                }
                if kind == Kind::Edit {
                    text("Saving ends what is allowed now with this key.", Look::Faint);
                }
            }
            Kind::Remove => {
                let body = "It can no longer be used, and what is allowed now with it ends. You can restore it for \
                            30 days.";
                text(body, Look::Plain);
            }
            Kind::Restore => {}
            Kind::Scan => {
                let (step, mode, custom) = sheet(|s| (s.scan_step, s.scan_mode, s.scan_custom.clone())).unwrap_or((
                    ScanStep::Choose,
                    ConnectMode::Auto,
                    String::new(),
                ));
                match step {
                    ScanStep::Choose => {
                        text("Choose how your phone will reach this PC. Public and work networks stay blocked.", Look::Faint);
                        let radio = |id: usize, label: &str, selected: bool| {
                            let style = WS_TABSTOP.0 | BS_AUTORADIOBUTTON as u32;
                            let h = child(window, w!("BUTTON"), label, style, WINDOW_EX_STYLE(0), id);
                            if selected && let Some(h) = h {
                                SendMessageW(h, BM_SETCHECK, Some(WPARAM(BST_CHECKED.0 as usize)), None);
                            }
                        };
                        radio(ID_MODE_AUTO, "Automatic (Private Wi-Fi + VPN) — Recommended", mode == ConnectMode::Auto);
                        text(
                            "Fast on home Wi-Fi, automatic failover to Tailscale, WireGuard, or ZeroTier away from home.",
                            Look::Faint,
                        );
                        radio(ID_MODE_VPN, "VPN only (Tailscale / WireGuard / ZeroTier)", mode == ConnectMode::VpnOnly);
                        text("Never listens on LAN. Reaches this PC only over your private VPN tunnel.", Look::Faint);
                        radio(ID_MODE_CUSTOM, "Custom address", mode == ConnectMode::Custom);
                        text("Enter an IP or hostname[:port] for a manual VPN or port forward.", Look::Faint);
                        if mode == ConnectMode::Custom {
                            edit(ID_MANUAL, &custom, 0);
                        }
                        if let Some(err) = &scan.manual_error {
                            text(err, Look::Plain);
                        }
                        button(ID_SHOW_QR, "Show QR code");
                    }
                    ScanStep::Qr => {
                        let (words, command) = scan_words(&scan);
                        text(&words, Look::Plain);
                        if let Some(command) = command {
                            edit(ID_COMMAND, &command, ES_READONLY as u32);
                            button(ID_COPY, "Copy");
                        }
                        button(ID_CHANGE_CONN, "Change connection");
                        #[cfg(feature = "fake-hello")]
                        child(window, w!("STATIC"), scan.qr.as_deref().unwrap_or_default(), 0, WINDOW_EX_STYLE(0), ID_QR_TEXT);
                    }
                }
            }
            Kind::Pair => {
                text(&code, Look::Code);
                let body =
                    format!("Pairing with {name}. Pair only while no coding agents run.\n\nThen confirm with Windows Hello.");
                text(&body, Look::Plain);
            }
            Kind::Unpair => {
                let body = "It can no longer approve anything, and what is allowed now ends. Your keys are not changed.";
                text(body, Look::Plain);
            }
            Kind::DisablePhoneUnlock => {
                let body = "Your phone will no longer be able to unlock Keygate. To turn this back on later, you will have to remove the phone and pair it again.";
                text(body, Look::Plain);
            }
            Kind::Result => {
                let (did, line, pasted) = public.unwrap_or((Did::Created, String::new(), None));
                let imported = did == Did::Imported;
                another = imported;
                let words = match pasted {
                    Some(warning) => format!("Key imported from clipboard. Clipboard cleared. {warning}"),
                    None if imported => "Imported.".into(),
                    None => "Add this public key to the server's authorized_keys (or to your account on GitHub):".into(),
                };
                text(&words, Look::Plain);
                edit(ID_PUBLIC, &line, ES_READONLY as u32);
                button(ID_COPY, "Copy");
                if let Some(file) = &file {
                    text(&file.to_string_lossy(), Look::Faint);
                    text(
                        if imported {
                            "The original file is not protected. Delete it?"
                        } else {
                            "Put this backup in your password manager, then delete it."
                        },
                        Look::Plain,
                    );
                    button(ID_DELETE, "Delete the file");
                }
            }
        }
        if let Some(message) = child(window, w!("STATIC"), "", STATIC_STYLE, WINDOW_EX_STYLE(0), ID_MESSAGE) {
            texts.push((message, Look::Plain));
        }
        texts.extend(sources);
        if another {
            button(ID_IMPORT_ANOTHER, "Import another");
        }
        if !matches!(kind, Kind::Result | Kind::Scan) {
            button(ID_ACTION, action);
        }
        button(IDCANCEL.0 as usize, if kind == Kind::Result { "Close" } else { "Cancel" });
        with_view(|v| {
            (v.built, v.texts, v.servers, v.ticks, v.scroll) = (Some(kind), texts, container, ticks, 0);
        });
    }
}

/// Places everything and sizes the window. With `centre`, it first goes to the screen the pointer is on.
fn layout(centre: bool) {
    let Some(view) = view() else { return };
    let Some(kind) = view.built else { return };
    // SAFETY: our own windows; the device context is released after use.
    unsafe {
        let mut info = MONITORINFO { cbSize: size_of::<MONITORINFO>() as u32, ..Default::default() };
        if centre {
            let mut cursor = POINT::default();
            let _ = GetCursorPos(&mut cursor);
            let _ = GetMonitorInfoW(MonitorFromPoint(cursor, MONITOR_DEFAULTTOPRIMARY), &mut info);
            // There first, so that the DPI is that screen's.
            let _ = SetWindowPos(view.window, None, info.rcWork.left, info.rcWork.top, 0, 0, SWP_NOSIZE | SWP_NOZORDER);
        } else {
            let _ = GetMonitorInfoW(MonitorFromWindow(view.window, MONITOR_DEFAULTTONEAREST), &mut info);
        }
        let work = info.rcWork;
        let dpi = draw::dpi_of(view.window);
        let theme = draw::theme(view.dark);
        let skin = Rc::new(Skin {
            fonts: fonts(dpi),
            background: CreateSolidBrush(draw::colour(theme.bg)),
            panel: CreateSolidBrush(draw::colour(theme.card)),
        });
        let dc = GetDC(Some(view.window));
        let inner = px(INNER, dpi);
        let left = px(MARGIN, dpi);
        let height = |label: &str, font: &draw::Font, width: i32| draw::wrapped(dc, font, theme.ink, label, 0, 0, width, false);

        // The server list: its ticks first, as their height decides the list's.
        let mut content = 0;
        let mut ticks = view.ticks.clone();
        let tick_width = inner - GetSystemMetricsForDpi(SM_CXVSCROLL, dpi as u32);
        for (tick, top, tall) in &mut ticks {
            let lines = read_text(*tick).replace("&&", "&");
            *tall = check_words(dc, &skin.fonts, &theme, dpi, &lines, tick_width, true, false) + px(8, dpi);
            *top = content;
            content += *tall;
        }

        // Every control of the page, top to bottom: (control, x, y, width, height).
        let mut placed: Vec<(HWND, i32, i32, i32, i32)> = vec![];
        let mut boxes = vec![];
        let message = control(view.window, ID_MESSAGE);
        // The texts that are placed in turn; the message and those of the import's source have their own places.
        let in_turn = |c: HWND| (ID_TEXT..source::ID_FIRST).contains(&(GetDlgCtrlID(c) as usize));
        let mut texts = view.texts.iter().filter(|(c, _)| in_turn(*c));
        let mut y = px(14, dpi);
        let gap = px(10, dpi);
        let mut text = |y: &mut i32, placed: &mut Vec<_>, after: i32| {
            if let Some(&(control, look)) = texts.next() {
                let tall = height(&read_text(control), skin.font(look), inner);
                placed.push((control, left, *y, inner, tall));
                *y += tall + px(after, dpi);
            }
        };
        let edit = |y: &mut i32, placed: &mut Vec<_>, boxes: &mut Vec<_>, id: usize, width: i32| {
            place_edit(view.window, dpi, y, placed, boxes, id, width);
        };
        let side = |placed: &mut Vec<_>, id: usize, y: i32, width: i32| {
            if let Some(button) = control(view.window, id) {
                placed.push((button, left + inner - width, y, width, px(BOX, dpi)));
            }
        };
        let row = |y: &mut i32, placed: &mut Vec<_>, id: usize| {
            if let Some(control) = control(view.window, id) {
                placed.push((control, left, *y, inner, px(24, dpi)));
                *y += px(28, dpi);
            }
        };
        let mut list_at = None;
        let mut code = None;
        // The heading.
        text(&mut y, &mut placed, 12);
        match kind {
            Kind::New | Kind::Import | Kind::Edit => {
                if kind == Kind::Import {
                    let tall = |c: HWND, width| {
                        let look = view.texts.iter().find(|t| t.0 == c).map_or(Look::Plain, |t| t.1);
                        height(&read_text(c), skin.font(look), width)
                    };
                    let screen = (work.bottom - work.top) * 96 / dpi;
                    source::layout(&view, dpi, screen, &mut y, &mut placed, &mut boxes, &tall);
                }
                text(&mut y, &mut placed, 4);
                edit(&mut y, &mut placed, &mut boxes, ID_NAME, inner);
                y += gap;
                text(&mut y, &mut placed, 2);
                text(&mut y, &mut placed, 6);
                list_at = Some((y, placed.len()));
                text(&mut y, &mut placed, 12);
                text(&mut y, &mut placed, 4);
                if let Some(button) = control(view.window, ID_TIME) {
                    placed.push((button, left, y, px(160, dpi), px(BOX, dpi)));
                    y += px(BOX, dpi) + gap;
                }
                row(&mut y, &mut placed, ID_LOCK);
                row(&mut y, &mut placed, ID_SHARED);
                if kind == Kind::New {
                    row(&mut y, &mut placed, ID_BACKUP);
                    edit(&mut y, &mut placed, &mut boxes, ID_PATH, inner);
                    y += px(6, dpi);
                    text(&mut y, &mut placed, 0);
                }
                if kind == Kind::Edit {
                    text(&mut y, &mut placed, 0);
                }
            }
            Kind::Remove | Kind::Unpair | Kind::DisablePhoneUnlock => text(&mut y, &mut placed, 0),
            Kind::Restore => {}
            Kind::Scan => {
                let step = sheet(|s| s.scan_step).unwrap_or(ScanStep::Choose);
                match step {
                    ScanStep::Choose => {
                        text(&mut y, &mut placed, 12);
                        for id in [ID_MODE_AUTO, ID_MODE_VPN, ID_MODE_CUSTOM] {
                            if let Some(btn) = control(view.window, id) {
                                placed.push((btn, left, y, inner, px(24, dpi)));
                                y += px(24, dpi);
                            }
                            text(&mut y, &mut placed, 10);
                        }
                        if control(view.window, ID_MANUAL).is_some() {
                            edit(&mut y, &mut placed, &mut boxes, ID_MANUAL, inner);
                        }
                        if sheet(|s| s.scan.manual_error.is_some()) == Some(true) {
                            text(&mut y, &mut placed, 8);
                        }
                        if let Some(show_btn) = control(view.window, ID_SHOW_QR) {
                            y += px(8, dpi);
                            placed.push((show_btn, left, y, px(136, dpi), px(BOX, dpi)));
                            y += px(BOX, dpi);
                        }
                    }
                    ScanStep::Qr => {
                        if sheet(|s| s.scan.qr.is_some()) == Some(true) {
                            let (side, x) = (px(CODE, dpi), left + (inner - px(CODE, dpi)) / 2);
                            code = Some(RECT { left: x, top: y, right: x + side, bottom: y + side });
                            y += side + px(12, dpi);
                        }
                        text(&mut y, &mut placed, 10);
                        if control(view.window, ID_COMMAND).is_some() {
                            side(&mut placed, ID_COPY, y, px(96, dpi));
                            edit(&mut y, &mut placed, &mut boxes, ID_COMMAND, inner - px(104, dpi));
                        }
                        if let Some(chg_btn) = control(view.window, ID_CHANGE_CONN) {
                            y += px(8, dpi);
                            placed.push((chg_btn, left, y, px(150, dpi), px(BOX, dpi)));
                            y += px(BOX, dpi);
                        }
                    }
                }
            }
            Kind::Pair => {
                text(&mut y, &mut placed, 8);
                text(&mut y, &mut placed, 0);
            }
            Kind::Result => {
                text(&mut y, &mut placed, 8);
                side(&mut placed, ID_COPY, y, px(96, dpi));
                edit(&mut y, &mut placed, &mut boxes, ID_PUBLIC, inner - px(104, dpi));
                if let Some(delete) = control(view.window, ID_DELETE) {
                    y += px(16, dpi);
                    text(&mut y, &mut placed, 6);
                    text(&mut y, &mut placed, 8);
                    placed.push((delete, left, y, px(180, dpi), px(BOX, dpi)));
                    y += px(BOX, dpi);
                }
            }
        }
        // Room for two lines whether or not there are any, so that the buttons do not move under the pointer.
        y += gap;
        if let Some(message) = message {
            let tall = height(&read_text(message), &skin.fonts.body, inner).max(px(40, dpi));
            placed.push((message, left, y, inner, tall));
            y += tall + gap;
        }
        ReleaseDC(Some(view.window), dc);

        let button = px(BOX, dpi);
        let mut full = y + button + px(16, dpi);
        let mut frame = RECT { left: 0, top: 0, right: px(WIDTH, dpi), bottom: 0 };
        let _ = AdjustWindowRectExForDpi(&mut frame, STYLE, false, WS_EX_CONTROLPARENT, dpi as u32);
        let (frame_width, frame_height) = (frame.right - frame.left, frame.bottom - frame.top);

        // The server list takes what the screen still has room for, and scrolls beyond that.
        let mut shown = 0;
        if let (Some(list), Some((at, after))) = (view.servers, list_at) {
            let room = (work.bottom - work.top - frame_height - full).max(px(44, dpi));
            shown = content.min(px(SERVERS, dpi)).min(room);
            let below = if shown > 0 { shown + px(4, dpi) } else { 0 };
            for (control, _, y, ..) in placed.iter_mut().skip(after) {
                if *control != list {
                    *y += below;
                }
            }
            for (_, frame) in boxes.iter_mut().filter(|(_, f)| f.top >= at) {
                frame.top += below;
                frame.bottom += below;
            }
            placed.push((list, left, at, inner, shown));
            full += below;
            y += below;
        }
        // At the right, as wide as their words: the action last.
        let dc = GetDC(Some(view.window));
        let mut right = left + inner;
        for id in [ID_ACTION, IDCANCEL.0 as usize, ID_IMPORT_ANOTHER] {
            if let Some(control) = control(view.window, id) {
                let width = (draw::size(dc, &skin.fonts.body, &read_text(control)).0 + px(30, dpi)).max(px(92, dpi));
                placed.push((control, right - width, y, width, button));
                right -= width + px(8, dpi);
            }
        }
        ReleaseDC(Some(view.window), dc);

        let font_of =
            |control: HWND| view.texts.iter().find(|t| t.0 == control).map_or(skin.fonts.body.0, |&(_, look)| skin.font(look).0);
        let set_font = |control: HWND, font: HFONT| {
            SendMessageW(control, WM_SETFONT, Some(WPARAM(font.0 as usize)), Some(LPARAM(1)));
        };
        for &(control, x, y, w, h) in &placed {
            set_font(control, font_of(control));
            let _ = SetWindowPos(control, None, x, y, w, h, SWP_NOZORDER | SWP_NOACTIVATE);
        }
        for &(tick, ..) in &ticks {
            set_font(tick, skin.fonts.body.0);
        }
        let content_scrolls = content > shown;
        if let Some(list) = view.servers {
            let _ = ShowScrollBar(list, SB_VERT, content_scrolls);
        }
        with_view(|v| (v.skin, v.boxes, v.code, v.ticks, v.content) = (Some(skin), boxes, code, ticks, content));

        let (w, h) = (frame_width, full + frame_height);
        let mut at = RECT::default();
        let _ = GetWindowRect(view.window, &mut at);
        let (x, y) = match centre {
            true => (work.left + (work.right - work.left - w) / 2, work.top + (work.bottom - work.top - h) / 2),
            // Where it is, but all of it on the screen.
            false => (at.left, at.top.min(work.bottom - h)),
        };
        let _ = SetWindowPos(view.window, None, x, y.max(work.top), w, h, SWP_NOZORDER | SWP_NOACTIVATE);
        let _ = InvalidateRect(Some(view.window), None, true);
    }
    place_ticks();
    refresh();
}

/// An edit in its painted box, at `y`, which moves below it.
fn place_edit(
    window: HWND,
    dpi: i32,
    y: &mut i32,
    placed: &mut Vec<(HWND, i32, i32, i32, i32)>,
    boxes: &mut Vec<(HWND, RECT)>,
    id: usize,
    width: i32,
) {
    if let Some(edit) = control(window, id) {
        let left = px(MARGIN, dpi);
        let frame = RECT { left, top: *y, right: left + width, bottom: *y + px(BOX, dpi) };
        let (pad, line) = (px(PAD, dpi), px(20, dpi));
        placed.push((edit, left + pad, *y + (px(BOX, dpi) - line) / 2, width - 2 * pad, line));
        boxes.push((edit, frame));
        *y += px(BOX, dpi);
    }
}

fn place_ticks() {
    let Some(view) = view() else { return };
    let Some(list) = view.servers else { return };
    let mut area = RECT::default();
    // SAFETY: our own windows and structures of the stated size.
    unsafe {
        let _ = GetClientRect(list, &mut area);
        let scroll = view.scroll.clamp(0, (view.content - area.bottom).max(0));
        with_view(|v| v.scroll = scroll);
        if view.content > area.bottom {
            let info = SCROLLINFO {
                cbSize: size_of::<SCROLLINFO>() as u32,
                fMask: SIF_RANGE | SIF_PAGE | SIF_POS,
                nMax: view.content - 1,
                nPage: area.bottom.max(0) as u32,
                nPos: scroll,
                ..Default::default()
            };
            SetScrollInfo(list, SB_VERT, &info, true);
        }
        for &(tick, top, tall) in &view.ticks {
            let _ = SetWindowPos(tick, None, 0, top - scroll, area.right, tall, SWP_NOZORDER | SWP_NOACTIVATE);
        }
        let _ = InvalidateRect(Some(list), None, true);
    }
}

fn scroll_by(delta: i32) {
    with_view(|v| v.scroll += delta);
    place_ticks();
}

/// The tick that got the keyboard is scrolled to.
fn reveal(at: usize) {
    let Some(view) = view() else { return };
    let (Some(list), Some(&(_, top, tall))) = (view.servers, view.ticks.get(at)) else { return };
    let mut area = RECT::default();
    // SAFETY: our own window.
    let _ = unsafe { GetClientRect(list, &mut area) };
    if top < view.scroll {
        scroll_by(top - view.scroll);
    } else if top + tall > view.scroll + area.bottom {
        scroll_by(top + tall - view.scroll - area.bottom);
    }
}

fn focus_first() {
    let Some(view) = view() else { return };
    let id = match view.built {
        Some(Kind::New | Kind::Edit) => ID_NAME,
        Some(Kind::Import) => ID_PATH,
        // A stray Space must not close the page that names the backup.
        Some(Kind::Result) => ID_PUBLIC,
        _ => IDCANCEL.0 as usize,
    };
    if let Some(control) = control(view.window, id) {
        // SAFETY: our own controls.
        unsafe {
            let _ = SetFocus(Some(control));
            if id == ID_PUBLIC {
                SendMessageW(control, EM_SETSEL, Some(WPARAM(0)), Some(LPARAM(-1)));
            }
        }
    }
}

/// Brings the controls in step with the state: what is in them and what can be clicked.
fn refresh() {
    let Some(view) = view() else { return };
    let now = SystemClock.now();
    let Some(((editable, path_on, path, backup, lock, time, note, confirm_delete, deleted, copied), (shared, shareable, name))) =
        state(|s| {
            let editable = s.forms.editable();
            s.forms.sheet().map(|f| {
                let path_on = f.kind == Kind::Import || f.backup;
                let confirm_delete = f.outcome.as_ref().is_some_and(|o| o.confirm_delete);
                let deleted = f.outcome.as_ref().is_some_and(|o| o.deleted);
                let copied = f.outcome.as_ref().is_some_and(|o| view.copied.shows(o.key, now));
                let shown = (
                    editable,
                    path_on,
                    f.path.clone(),
                    f.backup,
                    f.end_on_lock,
                    f.time,
                    f.note.clone(),
                    confirm_delete,
                    deleted,
                    copied,
                );
                (shown, (f.shared && f.shareable(), f.shareable(), f.name.clone()))
            })
        })
        .flatten()
    else {
        return;
    };
    let find = |id| control(view.window, id);
    for id in [ID_NAME, ID_TIME, ID_LOCK, ID_BACKUP, ID_BROWSE, ID_ACTION, ID_DELETE] {
        if let Some(control) = find(id) {
            enable(control, editable);
        }
    }
    for &(tick, ..) in &view.ticks {
        enable(tick, editable);
    }
    if let Some(control) = find(ID_PATH) {
        enable(control, editable && path_on);
        set_text(control, &path);
    }
    // Filled in from an imported key, until one is typed.
    if let Some(control) = find(ID_NAME) {
        set_text(control, &name);
    }
    if let Some(check) = find(ID_SHARED) {
        enable(check, editable && shareable);
        set_text(check, if shareable { SHARE } else { SHARE_NEEDS_SERVER });
    }
    for (id, on) in [(ID_BACKUP, backup), (ID_LOCK, lock), (ID_SHARED, shared)] {
        if let Some(check) = find(id) {
            let wanted = if on { BST_CHECKED } else { BST_UNCHECKED };
            // SAFETY: our own control. Only a change is sent, as each one repaints.
            unsafe {
                if SendMessageW(check, BM_GETCHECK, None, None).0 != wanted.0 as isize {
                    SendMessageW(check, BM_SETCHECK, Some(WPARAM(wanted.0 as usize)), None);
                }
            }
        }
    }
    if let Some(button) = find(ID_TIME) {
        set_text(button, &format!("{}  \u{25BE}", time_label(time)));
    }
    if let Some(button) = find(ID_COPY) {
        let copied = copied || view.copied.shows(NO_KEY, now);
        set_text(button, if copied { "Copied" } else { "Copy" });
    }
    if let Some(button) = find(ID_DELETE) {
        if deleted {
            // SAFETY: our own control.
            unsafe {
                if GetFocus() == button {
                    let _ = SetFocus(Some(view.window));
                }
                let _ = ShowWindow(button, SW_HIDE);
            }
        } else {
            set_text(button, if confirm_delete { "Delete the file now?" } else { "Delete the file" });
        }
    }
    if let Some(message) = find(ID_MESSAGE) {
        let words = match note {
            Note::None => String::new(),
            Note::Waiting => "Waiting for Windows Hello...".into(),
            Note::Error(why) => why,
            Note::Deleted => "The file was deleted.".into(),
        };
        if read_text(message) != words {
            set_text(message, &words);
        }
    }
    // Last, as it may place everything again.
    source::refresh(&view, editable);
}

/// Makes the form show what the state says, or go.
pub fn sync() {
    let Some(view) = view() else { return };
    let Some(kind) = sheet(|s| s.kind) else {
        stop_picker();
        source::wipe(view.window);
        state(|s| s.form = None);
        // SAFETY: our own window, no longer in the state.
        let _ = unsafe { DestroyWindow(view.window) };
        return;
    };
    if view.built != Some(kind) {
        // SAFETY: the state is not borrowed here.
        unsafe {
            build();
            layout(false);
            // Only if the form has the keyboard: this must not take it from another window.
            if GetForegroundWindow() == view.window {
                focus_first();
            }
        }
        return;
    }
    refresh();
}

/// A button, a tick or typing.
fn command(id: usize, code: u32) {
    let now = SystemClock.now();
    let Some(view) = view() else { return };
    let checked = |control: Option<HWND>| {
        // SAFETY: our own control.
        control.is_some_and(|c| unsafe { SendMessageW(c, BM_GETCHECK, None, None) }.0 == BST_CHECKED.0 as isize)
    };
    if source::command(&view, id, code) {
        return refresh();
    }
    match (id, code) {
        (ID_NAME, EN_CHANGE) => {
            if let Some(edit) = control(view.window, ID_NAME) {
                let name = read_text(edit);
                state(|s| s.forms.set_name(&name));
            }
        }
        (ID_PATH, EN_CHANGE) => {
            if let Some(edit) = control(view.window, ID_PATH) {
                let path = read_text(edit);
                state(|s| s.forms.set_path(&path));
            }
        }
        (ID_LOCK, BN_CLICKED) => {
            let on = checked(control(view.window, id));
            state(|s| s.forms.set_lock(on));
        }
        (ID_SHARED, BN_CLICKED) => {
            let on = checked(control(view.window, id));
            state(|s| s.forms.set_shared(on));
        }
        (ID_BACKUP, BN_CLICKED) => {
            let on = checked(control(view.window, id));
            state(|s| s.forms.set_backup(on));
        }
        (ID_TICKS.., BN_CLICKED) => {
            let at = id - ID_TICKS;
            let on = checked(view.ticks.get(at).map(|t| t.0));
            state(|s| s.forms.tick(at, on));
        }
        (ID_TICKS.., BN_SETFOCUS) => return reveal(id - ID_TICKS),
        // A double click on an owner-drawn button reports its second click this way.
        (ID_ACTION, BN_CLICKED | BN_DOUBLECLICKED) => {
            if let Some(msg) = state(|s| s.forms.submit(now)).flatten() {
                tell(msg);
            }
        }
        (ID_DELETE, BN_CLICKED | BN_DOUBLECLICKED) => {
            if let Some(msg) = state(|s| s.forms.delete_file(now)).flatten() {
                tell(msg);
            }
        }
        (ID_TIME, BN_CLICKED | BN_DOUBLECLICKED) => {
            let current = state(|s| s.forms.editable().then(|| s.forms.sheet().map(|f| f.time))).flatten().flatten();
            let (Some(button), Some(current)) = (control(view.window, ID_TIME), current) else { return };
            if let Some(time) = times::pick(button, current) {
                state(|s| s.forms.set_time(time));
            }
        }
        (ID_BROWSE, BN_CLICKED | BN_DOUBLECLICKED) => browse(),
        (ID_COPY, BN_CLICKED | BN_DOUBLECLICKED) => {
            let copy = sheet(|s| match s.kind {
                Kind::Scan => scan_words(&s.scan).1.map(|command| (NO_KEY, command)),
                _ => s.outcome.as_ref().map(|o| (o.key, o.public_line.clone())),
            })
            .flatten();
            if let Some((key, line)) = copy
                && sys::copy_text(view.window, &line)
            {
                with_view(|v| v.copied.set(key, now));
            }
        }
        (ID_MANUAL, EN_CHANGE) => {
            if let Some(box_w) = control(view.window, ID_MANUAL) {
                let raw = read_text(box_w);
                state(|s| s.forms.set_scan_custom(&raw));
            }
        }
        (ID_MODE_AUTO, BN_CLICKED) => {
            state(|s| s.forms.set_scan_mode(ConnectMode::Auto));
            rebuild();
            return;
        }
        (ID_MODE_VPN, BN_CLICKED) => {
            state(|s| s.forms.set_scan_mode(ConnectMode::VpnOnly));
            rebuild();
            return;
        }
        (ID_MODE_CUSTOM, BN_CLICKED) => {
            state(|s| s.forms.set_scan_mode(ConnectMode::Custom));
            rebuild();
            return;
        }
        (ID_SHOW_QR, BN_CLICKED | BN_DOUBLECLICKED) => {
            if let Some((mode, custom)) = sheet(|s| (s.scan_mode, s.scan_custom.clone())) {
                let custom_opt = (mode == ConnectMode::Custom).then_some(custom);
                tell(Msg::ApplyConnectMode { mode, custom: custom_opt });
            }
        }
        (ID_CHANGE_CONN, BN_CLICKED | BN_DOUBLECLICKED) => {
            tell(Msg::CancelPairing);
            state(|s| s.forms.back_to_choose());
            rebuild();
            return;
        }
        (id, BN_CLICKED | BN_DOUBLECLICKED) if id == IDCANCEL.0 as usize => return cancel(),
        _ => return,
    }
    refresh();
}

/// Cancel, Esc and the X.
fn cancel() {
    match state(|s| s.forms.cancel()) {
        Some(Cancel::Send(ticket)) => tell(Msg::CancelJob { ticket }),
        Some(Cancel::StopPairing) => {
            tell(Msg::CancelPairing);
            sync();
        }
        Some(Cancel::Refuse(offer)) => {
            tell(Msg::RefusePairing { offer });
            sync();
        }
        Some(Cancel::Closed) => sync(),
        Some(Cancel::Nothing) | None => {}
    }
}

/// Asks for the file in a process of its own, and waits for it on a thread of its own.
fn browse() {
    if state(|s| s.forms.browse()) != Some(true) {
        return;
    }
    let started = std::env::current_exe().and_then(|own| {
        super::harden::with_child_dacl(|| {
            Command::new(own)
                .arg("pick-key-file")
                .stdin(Stdio::null())
                .stdout(Stdio::piped())
                .stderr(Stdio::null())
                .creation_flags(CREATE_NO_WINDOW)
                .spawn()
        })
    });
    let (mut child, link) = match (started, ui::link()) {
        (Ok(child), Some(link)) => (child, link),
        (Err(e), _) => {
            state(|s| s.forms.browse_failed(format!("Could not open the file dialog: {e}")));
            return;
        }
        _ => return,
    };
    // SAFETY: takes a number. Without it the dialog of another process may open behind this window.
    let _ = unsafe { AllowSetForegroundWindow(child.id()) };
    let number = with_view(|v| {
        v.pickers += 1;
        v.pickers
    })
    .unwrap_or_default();
    let output = child.stdout.take();
    state(|s| s.picker = Some((number, child)));
    std::thread::spawn(move || {
        let mut path = String::new();
        let read = output.map(|mut o| o.read_to_string(&mut path));
        let chosen = matches!(read, Some(Ok(_))) && !path.is_empty();
        link.picked(number, chosen.then_some(path));
    });
}

/// The dialog of this number has ended.
pub fn picked(number: u64, path: Option<String>) {
    let ended = state(|s| s.picker.take_if(|p| p.0 == number)).flatten();
    let Some((_, mut child)) = ended else { return };
    let _ = child.wait();
    state(|s| s.forms.picked(path));
    refresh();
}

/// The dialog goes with the form.
pub fn stop_picker() {
    if let Some((_, mut child)) = state(|s| s.picker.take()).flatten() {
        let _ = child.kill();
        let _ = child.wait();
    }
}

fn paint(window: HWND) {
    let view = view();
    // SAFETY: called while handling WM_PAINT for this window; BeginPaint is matched by EndPaint.
    unsafe {
        let mut ps = PAINTSTRUCT::default();
        let dc = BeginPaint(window, &mut ps);
        if let Some(view) = view {
            let theme = draw::theme(view.dark);
            let mut client = RECT::default();
            let _ = GetClientRect(window, &mut client);
            draw::fill(dc, client, theme.bg);
            if let (Some(area), Some(text)) = (view.code, sheet(|s| s.scan.qr.clone()).flatten()) {
                paint_code(dc, area, &text);
            }
            let dpi = draw::dpi_of(window);
            for (edit, area) in view.boxes {
                let edge = if IsWindowEnabled(edit).as_bool() { theme.dim } else { theme.line };
                draw::rounded(dc, area, px(5, dpi), theme.card, Some((edge, px(1, dpi).max(1))), theme.bg, ROUND);
            }
        }
        let _ = EndPaint(window, &ps);
    }
}

/// The QR code, black on white in either theme with its quiet zone of four modules, as a camera expects it.
///
/// # Safety
/// `dc` must be a valid device context.
unsafe fn paint_code(dc: HDC, area: RECT, text: &str) {
    let Ok(code) = QrCode::encode_text(text, QrCodeEcc::Medium) else { return };
    let (white, black) = (Rgb(255, 255, 255), Rgb(0, 0, 0));
    let modules = code.size() + 8;
    let side = area.right - area.left;
    // Whole pixels for each module, and the rest around them.
    let module = (side / modules).max(1);
    let start = (side - module * modules) / 2 + module * 4;
    // SAFETY: the caller's context.
    unsafe {
        draw::fill(dc, area, white);
        for y in 0..code.size() {
            for x in (0..code.size()).filter(|&x| code.get_module(x, y)) {
                let (left, top) = (area.left + start + x * module, area.top + start + y * module);
                draw::fill(dc, RECT { left, top, right: left + module, bottom: top + module }, black);
            }
        }
    }
}

/// The colours of texts, ticks and edits.
fn colours(dc: HDC, control: HWND) -> Option<LRESULT> {
    let view = view()?;
    let skin = view.skin?;
    let theme = draw::theme(view.dark);
    // SAFETY: asks for the id of our own control.
    let id = unsafe { GetDlgCtrlID(control) } as usize;
    let edit = matches!(id, ID_NAME | ID_PATH | ID_PUBLIC | ID_COMMAND | ID_MANUAL | source::ID_PASSPHRASE);
    let colour = match view.texts.iter().find(|t| t.0 == control) {
        _ if id == ID_MESSAGE => match sheet(|s| s.note.clone()) {
            Some(Note::Error(_)) => theme.warn,
            Some(Note::Waiting) => theme.accent,
            _ => theme.ink,
        },
        _ if id == source::ID_CLIP_WARNING => theme.warn,
        Some((_, Look::Faint)) => theme.dim,
        _ => theme.ink,
    };
    let (background, brush) = if edit { (theme.card, skin.panel) } else { (theme.bg, skin.background) };
    // SAFETY: the context that came with the message.
    unsafe {
        SetTextColor(dc, draw::colour(colour));
        SetBkColor(dc, draw::colour(background));
    }
    Some(LRESULT(brush.0 as isize))
}

/// # Safety
/// `item` must be the structure that came with WM_DRAWITEM for one of our buttons.
unsafe fn draw_item(item: &DRAWITEMSTRUCT) {
    let Some(view) = view() else { return };
    let theme = draw::theme(view.dark);
    let label = read_text(item.hwndItem);
    let state = Press {
        pressed: item.itemState.0 & ODS_SELECTED.0 != 0,
        disabled: item.itemState.0 & ODS_DISABLED.0 != 0,
        focused: item.itemState.0 & ODS_FOCUS.0 != 0 && item.itemState.0 & ODS_NOFOCUSRECT.0 == 0,
    };
    // Removing is not the coloured button.
    let primary =
        item.CtlID as usize == ID_ACTION && !matches!(view.built, Some(Kind::Remove | Kind::Unpair | Kind::DisablePhoneUnlock));
    let look = if primary { ButtonLook::Primary } else { ButtonLook::Plain };
    let area = item.rcItem;
    // SAFETY: the context and window of the structure are valid while the message is handled.
    unsafe {
        let dpi = draw::dpi_of(item.hwndItem);
        draw::offscreen(item.hDC, area, |dc| {
            let area = RECT { left: 0, top: 0, right: area.right - area.left, bottom: area.bottom - area.top };
            match source::is_row(item.CtlID as usize) {
                true => source::draw_row(dc, area, &label, &theme, dpi, &state),
                false => draw::button(dc, area, &label, &theme, dpi, theme.bg, look, ROUND, &state),
            }
        });
    }
}

/// The words of a tick box, and their height. A server has two lines: its name and its fingerprint.
///
/// # Safety
/// `dc` must be a valid device context.
#[allow(clippy::too_many_arguments)]
unsafe fn check_words(
    dc: HDC,
    fonts: &draw::Fonts,
    theme: &Theme,
    dpi: i32,
    label: &str,
    width: i32,
    enabled: bool,
    paint: bool,
) -> i32 {
    let (name, more) = label.split_once('\n').unwrap_or((label, ""));
    let (left, top) = (px(CHECK_TEXT, dpi), px(2, dpi));
    let (ink, dim) = if enabled { (theme.ink, theme.dim) } else { (theme.disabled, theme.disabled) };
    // SAFETY: the caller's context.
    unsafe {
        let mut bottom = draw::wrapped(dc, &fonts.body, ink, name, left, top, width, paint);
        if !more.is_empty() {
            bottom = draw::wrapped(dc, &fonts.mono, dim, more, left, bottom, width, paint);
        }
        bottom.max(px(22, dpi))
    }
}

/// Makes a check box look like the rows' ticks, in both themes. It stays the system's check box, with its state, its
/// keys and its name for screen readers; only the painting is ours.
///
/// # Safety
/// `check` must be a button of this thread that has not been given its own look before.
unsafe fn own_look(check: HWND) {
    // SAFETY: the old procedure is kept in the control's user data, which the button class does not use, before anything
    // can reach the new one, as both calls are made on the control's own thread.
    unsafe {
        SetWindowLongPtrW(check, GWLP_USERDATA, GetWindowLongPtrW(check, GWLP_WNDPROC));
        SetWindowLongPtrW(check, GWLP_WNDPROC, check_procedure as *const () as isize);
    }
}

fn paint_check(check: HWND) {
    let view = view();
    let label = read_text(check).replace("&&", "&");
    // SAFETY: called while handling WM_PAINT for this control; BeginPaint is matched by EndPaint.
    unsafe {
        let mut ps = PAINTSTRUCT::default();
        let dc = BeginPaint(check, &mut ps);
        if let Some(view) = view {
            let theme = draw::theme(view.dark);
            let dpi = draw::dpi_of(check);
            let mut area = RECT::default();
            let _ = GetClientRect(check, &mut area);
            draw::fill(dc, area, theme.bg);
            let enabled = IsWindowEnabled(check).as_bool();
            let ticked = SendMessageW(check, BM_GETCHECK, None, None).0 == BST_CHECKED.0 as isize;
            let state = Press { pressed: false, disabled: !enabled, focused: GetFocus() == check };
            draw::tick(dc, px(2, dpi), px(3, dpi), &theme, dpi, theme.bg, ticked, &state);
            check_words(dc, &fonts(dpi), &theme, dpi, &label, area.right, enabled, true);
        }
        let _ = EndPaint(check, &ps);
    }
}

// SAFETY: set as a window procedure by `own_look`, so the system calls it with valid arguments.
unsafe extern "system" fn check_procedure(window: HWND, message: u32, wparam: WPARAM, lparam: LPARAM) -> LRESULT {
    match message {
        WM_PAINT => {
            paint_check(window);
            return LRESULT(0);
        }
        WM_ERASEBKGND => return LRESULT(1),
        _ => {}
    }
    // SAFETY: the user data holds the button's own procedure, put there by `own_look`.
    unsafe {
        let old = GetWindowLongPtrW(window, GWLP_USERDATA);
        let old: WNDPROC = std::mem::transmute::<isize, WNDPROC>(old);
        let result = CallWindowProcW(old, window, message, wparam, lparam);
        // The button also draws itself outside WM_PAINT when its state changes; ours goes over that.
        let redraws = [BM_SETCHECK, BM_SETSTATE, WM_SETFOCUS, WM_KILLFOCUS, WM_ENABLE, WM_UPDATEUISTATE];
        let input = [WM_LBUTTONDOWN, WM_LBUTTONUP, WM_LBUTTONDBLCLK, WM_KEYDOWN, WM_KEYUP, WM_CAPTURECHANGED];
        let dragged = message == WM_MOUSEMOVE && GetCapture() == window;
        if dragged || redraws.contains(&message) || input.contains(&message) {
            let _ = InvalidateRect(Some(window), None, false);
        }
        result
    }
}

fn wheel(wparam: WPARAM) {
    if let Some(view) = view() {
        let notches = i32::from((wparam.0 >> 16) as u16 as i16);
        // SAFETY: our own window.
        let dpi = draw::dpi_of(view.window);
        scroll_by(-notches * px(44, dpi) / WHEEL_DELTA as i32);
    }
}

// SAFETY: registered as a window procedure, so the system calls it with valid arguments.
unsafe extern "system" fn servers_procedure(window: HWND, message: u32, wparam: WPARAM, lparam: LPARAM) -> LRESULT {
    match message {
        // The form handles what the ticks say and how they look.
        // SAFETY: passing the message with its own arguments to our parent.
        WM_COMMAND | WM_CTLCOLORSTATIC | WM_CTLCOLORBTN => unsafe {
            return GetParent(window).map_or(LRESULT(0), |p| SendMessageW(p, message, Some(wparam), Some(lparam)));
        },
        WM_ERASEBKGND => {
            if let Some(skin) = view().and_then(|v| v.skin) {
                let mut area = RECT::default();
                // SAFETY: our own window and the context that came with the message.
                unsafe {
                    let _ = GetClientRect(window, &mut area);
                    FillRect(HDC(wparam.0 as *mut _), &area, skin.background);
                }
                return LRESULT(1);
            }
        }
        WM_MOUSEWHEEL => wheel(wparam),
        WM_VSCROLL => {
            let mut info = SCROLLINFO { cbSize: size_of::<SCROLLINFO>() as u32, fMask: SIF_ALL, ..Default::default() };
            // SAFETY: our own window and a structure of the stated size.
            let _ = unsafe { GetScrollInfo(window, SB_VERT, &mut info) };
            let page = info.nPage as i32;
            let to = match SCROLLBAR_COMMAND((wparam.0 & 0xffff) as i32) {
                SB_LINEUP => info.nPos - 20,
                SB_LINEDOWN => info.nPos + 20,
                SB_PAGEUP => info.nPos - page,
                SB_PAGEDOWN => info.nPos + page,
                SB_THUMBTRACK | SB_THUMBPOSITION => info.nTrackPos,
                _ => info.nPos,
            };
            scroll_by(to - info.nPos);
        }
        // SAFETY: passing on the arguments we were given.
        _ => return unsafe { DefWindowProcW(window, message, wparam, lparam) },
    }
    LRESULT(0)
}

// SAFETY: registered as a window procedure, so the system calls it with valid arguments.
unsafe extern "system" fn form_procedure(window: HWND, message: u32, wparam: WPARAM, lparam: LPARAM) -> LRESULT {
    match message {
        WM_PAINT => paint(window),
        WM_ERASEBKGND => return LRESULT(1),
        WM_COMMAND => command(wparam.0 & 0xffff, (wparam.0 >> 16) as u32),
        // SAFETY: for WM_DRAWITEM the parameter points to a DRAWITEMSTRUCT of one of our buttons.
        WM_DRAWITEM => unsafe {
            draw_item(&*(lparam.0 as *const DRAWITEMSTRUCT));
            return LRESULT(1);
        },
        WM_CTLCOLORSTATIC | WM_CTLCOLOREDIT | WM_CTLCOLORBTN => {
            if let Some(brush) = colours(HDC(wparam.0 as *mut _), HWND(lparam.0 as *mut _)) {
                return brush;
            }
            // SAFETY: passing on the arguments we were given.
            return unsafe { DefWindowProcW(window, message, wparam, lparam) };
        }
        // The keyboard goes back to where it was, after a request took it away.
        WM_ACTIVATE => {
            // SAFETY: only our own windows, and the one that had the keyboard is checked to still be one of them.
            unsafe {
                if wparam.0 & 0xffff == 0 {
                    let had = GetFocus();
                    with_view(|v| v.focus = had);
                } else if let Some(had) = view().map(|v| v.focus)
                    && IsChild(window, had).as_bool()
                    && IsWindowEnabled(had).as_bool()
                {
                    let _ = SetFocus(Some(had));
                }
            }
        }
        WM_MOUSEWHEEL => wheel(wparam),
        WM_TIMER => refresh(),
        WM_CLOSE => cancel(),
        WM_DPICHANGED => {
            // SAFETY: for WM_DPICHANGED the parameter points to the suggested rectangle. The layout follows later, as this
            // can arrive in the middle of one.
            unsafe {
                let area = *(lparam.0 as *const RECT);
                let _ = SetWindowPos(window, None, area.left, area.top, 0, 0, SWP_NOSIZE | SWP_NOZORDER | SWP_NOACTIVATE);
                let _ = PostMessageW(Some(window), WM_RELAYOUT, WPARAM(0), LPARAM(0));
            }
        }
        WM_RELAYOUT => layout(false),
        // SAFETY: passing on the arguments we were given.
        _ => return unsafe { DefWindowProcW(window, message, wparam, lparam) },
    }
    LRESULT(0)
}
