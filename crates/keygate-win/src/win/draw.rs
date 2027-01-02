//! Colours, fonts and the shapes everything is painted with. Sizes are given at 96 DPI and scaled with [`px`].

use std::cell::RefCell;

use keygate_win::style::{self, Palette, Rgb};
use windows::Win32::Foundation::{COLORREF, HWND, RECT, SIZE};
use windows::Win32::Graphics::Dwm::{
    DWMWA_BORDER_COLOR, DWMWA_CAPTION_COLOR, DWMWA_COLOR_DEFAULT, DWMWA_TEXT_COLOR, DWMWA_USE_IMMERSIVE_DARK_MODE,
    DwmSetWindowAttribute,
};
use windows::Win32::Graphics::Gdi::*;
use windows::Win32::System::LibraryLoader::GetModuleHandleW;
use windows::Win32::UI::Accessibility::{HCF_HIGHCONTRASTON, HIGHCONTRASTW};
use windows::Win32::UI::HiDpi::GetDpiForWindow;
use windows::Win32::UI::WindowsAndMessaging::{
    DI_NORMAL, DrawIconEx, GetClientRect, HICON, IMAGE_ICON, LR_DEFAULTCOLOR, LoadImageW, SPI_GETHIGHCONTRAST,
    SYSTEM_PARAMETERS_INFO_UPDATE_FLAGS, SystemParametersInfoW,
};
use windows::core::{PCWSTR, w};

pub fn px(v: i32, dpi: i32) -> i32 {
    v * dpi / 96
}

pub fn dpi_of(window: HWND) -> i32 {
    // Test builds only: to look at the windows at another scale without changing the user's setting.
    #[cfg(feature = "fake-hello")]
    if let Some(dpi) = std::env::var("KEYGATE_TEST_DPI").ok().and_then(|v| v.parse().ok()) {
        return dpi;
    }
    // SAFETY: asks about a window.
    unsafe { GetDpiForWindow(window) as i32 }
}

#[derive(Clone, Copy)]
pub struct Theme {
    pub dark: bool,
    /// Windows' high contrast: only the system's colours, and every shape gets an edge.
    pub contrast: bool,
    pub bg: Rgb,
    pub card: Rgb,
    pub ink: Rgb,
    pub dim: Rgb,
    pub disabled: Rgb,
    pub line: Rgb,
    /// Control borders that must stay >= 3:1 against bg and card.
    pub edge: Rgb,
    pub soft: Rgb,
    pub press: Rgb,
    pub good: Rgb,
    pub good_bg: Rgb,
    pub warn: Rgb,
    pub warn_bg: Rgb,
    pub warn_press: Rgb,
    pub accent: Rgb,
    pub accent_press: Rgb,
    pub on_accent: Rgb,
    pub accent_soft: Rgb,
}

impl From<Palette> for Theme {
    fn from(p: Palette) -> Theme {
        Theme {
            dark: false,
            contrast: false,
            bg: p.bg,
            card: p.card,
            ink: p.ink,
            dim: p.dim,
            disabled: p.disabled,
            line: p.line,
            edge: p.edge,
            soft: p.soft,
            press: p.press,
            good: p.good,
            good_bg: p.good_bg,
            warn: p.warn,
            warn_bg: p.warn_bg,
            warn_press: p.warn_press,
            accent: p.accent,
            accent_press: p.accent_press,
            on_accent: p.on_accent,
            accent_soft: p.accent_soft,
        }
    }
}

pub fn colour(c: Rgb) -> COLORREF {
    COLORREF(u32::from(c.0) | u32::from(c.1) << 8 | u32::from(c.2) << 16)
}

fn system(which: SYS_COLOR_INDEX) -> Rgb {
    // SAFETY: takes a number.
    let c = unsafe { GetSysColor(which) };
    Rgb(c as u8, (c >> 8) as u8, (c >> 16) as u8)
}

fn high_contrast() -> bool {
    // Test builds only: the colours of high contrast as they are without the user's setting, the system's own.
    #[cfg(feature = "fake-hello")]
    if std::env::var_os("KEYGATE_TEST_CONTRAST").is_some() {
        return true;
    }
    let mut info = HIGHCONTRASTW { cbSize: size_of::<HIGHCONTRASTW>() as u32, ..Default::default() };
    // SAFETY: a structure of the stated size.
    let got = unsafe {
        SystemParametersInfoW(
            SPI_GETHIGHCONTRAST,
            info.cbSize,
            Some((&raw mut info).cast()),
            SYSTEM_PARAMETERS_INFO_UPDATE_FLAGS(0),
        )
    };
    got.is_ok() && info.dwFlags.contains(HCF_HIGHCONTRASTON)
}

pub fn theme(dark: bool) -> Theme {
    if high_contrast() {
        let (window, text) = (system(COLOR_WINDOW), system(COLOR_WINDOWTEXT));
        let face = system(COLOR_BTNFACE);
        let highlight = system(COLOR_HIGHLIGHT);
        return Theme {
            dark: u32::from(window.0) + u32::from(window.1) + u32::from(window.2) < 384,
            contrast: true,
            bg: window,
            card: face,
            ink: text,
            dim: text,
            disabled: system(COLOR_GRAYTEXT),
            line: text,
            edge: text,
            soft: window,
            press: face,
            good: text,
            good_bg: window,
            warn: text,
            warn_bg: window,
            warn_press: face,
            accent: highlight,
            accent_press: highlight,
            on_accent: system(COLOR_HIGHLIGHTTEXT),
            accent_soft: window,
        };
    }
    let base = Theme::from(if dark { style::DARK } else { style::LIGHT });
    Theme { dark, ..base }
}

/// The title bar in the colours of the window.
pub fn dark_title(window: HWND, dark: bool) {
    let value: windows::core::BOOL = dark.into();
    let t = theme(dark);
    let (caption, text, border) = if t.contrast {
        (DWMWA_COLOR_DEFAULT, DWMWA_COLOR_DEFAULT, DWMWA_COLOR_DEFAULT)
    } else {
        (colour(t.bg).0, colour(t.ink).0, colour(t.line).0)
    };
    // SAFETY: valid DWM attributes and sizes for a window of ours.
    unsafe {
        let _ =
            DwmSetWindowAttribute(window, DWMWA_USE_IMMERSIVE_DARK_MODE, (&raw const value).cast(), size_of_val(&value) as u32);
        let _ = DwmSetWindowAttribute(window, DWMWA_CAPTION_COLOR, (&raw const caption).cast(), size_of_val(&caption) as u32);
        let _ = DwmSetWindowAttribute(window, DWMWA_TEXT_COLOR, (&raw const text).cast(), size_of_val(&text) as u32);
        let _ = DwmSetWindowAttribute(window, DWMWA_BORDER_COLOR, (&raw const border).cast(), size_of_val(&border) as u32);
    }
}

/// A font that is deleted when dropped.
pub struct Font(pub HFONT);

impl Drop for Font {
    fn drop(&mut self) {
        // SAFETY: our own font, which no context has selected any more.
        let _ = unsafe { DeleteObject(self.0.into()) };
    }
}

fn create(face: PCWSTR, size: i32, weight: u32, dpi: i32) -> Font {
    // SAFETY: the face name is a constant string.
    Font(unsafe {
        CreateFontW(
            -px(size, dpi),
            0,
            0,
            0,
            weight as i32,
            0,
            0,
            0,
            DEFAULT_CHARSET,
            OUT_DEFAULT_PRECIS,
            CLIP_DEFAULT_PRECIS,
            CLEARTYPE_QUALITY,
            0,
            face,
        )
    })
}

/// Whether the system has a font of this name, rather than giving another in its place.
fn installed(face: PCWSTR) -> bool {
    let font = create(face, 14, FW_NORMAL.0, 96);
    let mut got = [0u16; 64];
    // SAFETY: a screen context that is released, and the font is taken out of it again.
    unsafe {
        let dc = GetDC(None);
        let old = SelectObject(dc, font.0.into());
        let length = GetTextFaceW(dc, Some(&mut got));
        SelectObject(dc, old);
        ReleaseDC(None, dc);
        let asked = face.to_string().unwrap_or_default();
        String::from_utf16_lossy(&got[..(length.max(1) - 1) as usize]).eq_ignore_ascii_case(&asked)
    }
}

/// The names to use: "Segoe UI Variable" and "Cascadia Mono" where the system has them.
fn faces() -> (PCWSTR, PCWSTR, PCWSTR) {
    thread_local!(static FOUND: std::cell::OnceCell<(bool, bool, bool)> = const { std::cell::OnceCell::new() });
    let (text, display, mono) = FOUND.with(|f| {
        *f.get_or_init(|| {
            (installed(w!("Segoe UI Variable Text")), installed(w!("Segoe UI Variable Display")), installed(w!("Cascadia Mono")))
        })
    });
    (
        if text { w!("Segoe UI Variable Text") } else { w!("Segoe UI") },
        if display { w!("Segoe UI Variable Display") } else { w!("Segoe UI") },
        if mono { w!("Cascadia Mono") } else { w!("Consolas") },
    )
}

/// The fonts, by what they are used for.
pub struct Fonts {
    pub small: Font,
    pub small_bold: Font,
    pub body: Font,
    pub bold: Font,
    /// A heading of a page or a form, and "3 requests".
    pub heading: Font,
    pub welcome: Font,
    /// The server, the largest thing of a request.
    pub server: Font,
    pub mono: Font,
    /// The ticks' mark.
    pub mark: Font,
}

impl Fonts {
    fn new(dpi: i32) -> Fonts {
        let (text, display, mono) = faces();
        let (normal, semi) = (FW_NORMAL.0, FW_SEMIBOLD.0);
        Fonts {
            small: create(text, 12, normal, dpi),
            small_bold: create(text, 12, semi, dpi),
            body: create(text, 14, normal, dpi),
            bold: create(text, 14, semi, dpi),
            heading: create(display, 19, semi, dpi),
            welcome: create(display, 22, semi, dpi),
            server: create(display, 25, semi, dpi),
            mono: create(mono, 12, normal, dpi),
            mark: create(w!("Segoe UI Symbol"), 13, FW_BOLD.0, dpi),
        }
    }
}

/// Made once for each DPI and kept for the life of the program.
pub fn fonts(dpi: i32) -> std::rc::Rc<Fonts> {
    thread_local!(static MADE: RefCell<Vec<(i32, std::rc::Rc<Fonts>)>> = const { RefCell::new(vec![]) });
    MADE.with_borrow_mut(|made| {
        if let Some((_, fonts)) = made.iter().find(|(d, _)| *d == dpi) {
            return fonts.clone();
        }
        let fonts = std::rc::Rc::new(Fonts::new(dpi));
        made.push((dpi, fonts.clone()));
        fonts
    })
}

/// # Safety
/// `dc` must be a valid device context.
pub unsafe fn fill(dc: HDC, area: RECT, color: Rgb) {
    // SAFETY: the caller's context, and a brush of our own that is deleted after use.
    unsafe {
        let brush = CreateSolidBrush(colour(color));
        FillRect(dc, &area, brush);
        let _ = DeleteObject(brush.into());
    }
}

/// Draws `text` in `area` with `format`, leaving the context's font as it was. With `DT_CALCRECT` it only measures and
/// returns the rectangle it needs.
///
/// # Safety
/// `dc` must be a valid device context.
pub unsafe fn words(dc: HDC, font: &Font, color: Rgb, text: &str, mut area: RECT, format: DRAW_TEXT_FORMAT) -> RECT {
    let mut units: Vec<u16> = text.encode_utf16().collect();
    if units.is_empty() {
        units.push(b' ' as u16);
    }
    // SAFETY: the caller's context; the font is put back before this returns.
    unsafe {
        let original = SelectObject(dc, font.0.into());
        SetBkMode(dc, TRANSPARENT);
        SetTextColor(dc, colour(color));
        DrawTextW(dc, &mut units, &mut area, format | DT_NOPREFIX);
        SelectObject(dc, original);
    }
    area
}

/// The width and height of one line.
///
/// # Safety
/// `dc` must be a valid device context.
pub unsafe fn size(dc: HDC, font: &Font, text: &str) -> (i32, i32) {
    let units: Vec<u16> = text.encode_utf16().collect();
    let mut size = SIZE::default();
    // SAFETY: the caller's context; the font is put back before this returns.
    unsafe {
        let original = SelectObject(dc, font.0.into());
        let _ = GetTextExtentPoint32W(dc, if units.is_empty() { &[32] } else { &units }, &mut size);
        SelectObject(dc, original);
    }
    (size.cx, size.cy)
}

/// Wrapped text from `top` between `left` and `right`; returns where it ends. With `paint` false it only measures. A word
/// longer than the line is broken, so nothing leaves the sides.
///
/// # Safety
/// `dc` must be a valid device context.
#[allow(clippy::too_many_arguments)]
pub unsafe fn wrapped(dc: HDC, font: &Font, color: Rgb, text: &str, left: i32, top: i32, right: i32, paint: bool) -> i32 {
    let area = RECT { left, top, right, bottom: top };
    let format = DT_WORDBREAK | DT_EDITCONTROL;
    // SAFETY: the caller's context.
    unsafe {
        let bottom = words(dc, font, color, text, area, format | DT_CALCRECT).bottom;
        if paint {
            words(dc, font, color, text, RECT { bottom, ..area }, format);
        }
        bottom
    }
}

/// The same, but of at most `lines` lines; what is left out ends in "…".
///
/// # Safety
/// `dc` must be a valid device context.
#[allow(clippy::too_many_arguments)]
pub unsafe fn clamped(
    dc: HDC,
    font: &Font,
    color: Rgb,
    text: &str,
    left: i32,
    top: i32,
    right: i32,
    lines: i32,
    paint: bool,
) -> i32 {
    // SAFETY: the caller's context.
    unsafe {
        let line = size(dc, font, "Ag").1;
        let full = wrapped(dc, font, color, text, left, top, right, false);
        let bottom = full.min(top + lines * line);
        if paint {
            let format = DT_WORDBREAK | DT_EDITCONTROL | DT_END_ELLIPSIS;
            words(dc, font, color, text, RECT { left, top, right, bottom }, format);
        }
        bottom
    }
}

/// Which sides of a box are round.
#[derive(Clone, Copy)]
pub struct Sides {
    pub left: bool,
    pub right: bool,
}

pub const ROUND: Sides = Sides { left: true, right: true };

/// A box with smooth round corners over `behind`, filled, and with an edge if one is given.
///
/// # Safety
/// `dc` must be a valid device context.
#[allow(clippy::too_many_arguments)]
pub unsafe fn rounded(dc: HDC, area: RECT, radius: i32, inside: Rgb, edge: Option<(Rgb, i32)>, behind: Rgb, sides: Sides) {
    let radius = radius.min((area.right - area.left) / 2).min((area.bottom - area.top) / 2).max(0);
    let (color, width) = edge.unwrap_or((inside, 0));
    // SAFETY: the caller's context.
    unsafe {
        fill(dc, area, color);
        let inner =
            RECT { left: area.left + width, top: area.top + width, right: area.right - width, bottom: area.bottom - width };
        fill(dc, inner, inside);
        for x in 0..radius {
            for y in 0..radius {
                let (outline, within) = style::corner(x, y, radius, width);
                let paint = match outline > 0.0 {
                    true => style::mix(behind, style::mix(color, inside, within / outline), outline),
                    false => behind,
                };
                let paint = colour(paint);
                let (top, bottom) = (area.top + y, area.bottom - 1 - y);
                if sides.left {
                    let _ = SetPixelV(dc, area.left + x, top, paint);
                    let _ = SetPixelV(dc, area.left + x, bottom, paint);
                }
                if sides.right {
                    let _ = SetPixelV(dc, area.right - 1 - x, top, paint);
                    let _ = SetPixelV(dc, area.right - 1 - x, bottom, paint);
                }
            }
        }
    }
}

/// How a button looks.
#[derive(Clone, Copy, PartialEq, Eq)]
pub enum Look {
    Plain,
    /// The coloured main button.
    Primary,
    /// Danger / warning confirmation button (e.g. Deny on unknown server).
    Danger,
    /// Looks like text until it has the keyboard: "Back to the list", the X.
    Quiet,
    /// An item of the main window's menu; the flag: this is the page shown.
    Page(bool),
}

pub struct Press {
    pub pressed: bool,
    pub disabled: bool,
    pub focused: bool,
}

/// # Safety
/// `dc` must be a valid device context.
#[allow(clippy::too_many_arguments)]
pub unsafe fn button(
    dc: HDC,
    area: RECT,
    label: &str,
    theme: &Theme,
    dpi: i32,
    behind: Rgb,
    look: Look,
    sides: Sides,
    state: &Press,
) {
    let fonts = fonts(dpi);
    let (radius, hair) = (px(8, dpi), px(1, dpi).max(1));
    let primary = look == Look::Primary;
    let (inside, text, edge) = match look {
        Look::Primary if state.disabled => (theme.soft, theme.disabled, Some(theme.line)),
        Look::Primary if state.pressed => (theme.accent_press, theme.on_accent, Some(theme.accent_press)),
        Look::Primary => (theme.accent, theme.on_accent, Some(theme.accent)),
        Look::Danger if state.disabled => (theme.soft, theme.disabled, Some(theme.line)),
        Look::Danger if state.pressed => (theme.warn_press, theme.warn, Some(theme.warn)),
        Look::Danger => (theme.warn_bg, theme.warn, Some(theme.warn)),
        Look::Plain if state.disabled => (theme.card, theme.disabled, Some(theme.line)),
        Look::Plain if state.pressed => (theme.press, theme.ink, Some(theme.edge)),
        Look::Plain => (theme.card, theme.ink, Some(theme.edge)),
        Look::Quiet => (behind, if state.disabled { theme.disabled } else { theme.dim }, None),
        Look::Page(true) => (theme.soft, theme.ink, theme.contrast.then_some(theme.ink)),
        Look::Page(false) => (behind, theme.ink, None),
    };
    let inside = match state.pressed && !state.disabled && matches!(look, Look::Quiet | Look::Page(_)) {
        true => style::mix(inside, theme.ink, 0.12),
        false => inside,
    };
    let font = match look {
        Look::Page(true) => &fonts.bold,
        _ => &fonts.body,
    };
    // SAFETY: the caller's context.
    unsafe {
        fill(dc, area, behind);
        rounded(dc, area, radius, inside, edge.map(|c| (c, hair)), behind, sides);
        if look == Look::Page(true) {
            let bar = RECT {
                left: area.left,
                top: area.top + px(7, dpi),
                right: area.left + px(3, dpi),
                bottom: area.bottom - px(7, dpi),
            };
            fill(dc, bar, theme.accent);
        }
        if state.focused {
            // Two rings, so that it shows on the coloured button too.
            let ring = px(2, dpi).max(2);
            let gap = RECT { left: area.left + ring, top: area.top + ring, right: area.right - ring, bottom: area.bottom - ring };
            rounded(dc, area, radius, inside, Some((theme.ink, ring)), behind, sides);
            if primary {
                frame(dc, gap, theme.bg);
            }
        }
        let format = match look {
            Look::Page(_) => DT_LEFT | DT_VCENTER | DT_SINGLELINE | DT_END_ELLIPSIS,
            _ => DT_CENTER | DT_VCENTER | DT_SINGLELINE | DT_END_ELLIPSIS,
        };
        let inner = match look {
            Look::Page(_) => RECT { left: area.left + px(12, dpi), ..area },
            _ => area,
        };
        words(dc, font, text, label, inner, format);
    }
}

/// Width and height of a [`StatusPill`] at `dpi`.
///
/// # Safety
/// `dc` must be a valid device context.
pub unsafe fn pill_size(dc: HDC, fonts: &Fonts, label: &str, dot: bool, dpi: i32) -> (i32, i32) {
    // SAFETY: caller's context.
    let (tw, th) = unsafe { size(dc, &fonts.small_bold, label) };
    let pad_x = px(9, dpi);
    let dot_space = if dot { px(6, dpi) + px(5, dpi) } else { 0 };
    let height = (th + px(4, dpi)).max(px(20, dpi));
    (pad_x * 2 + dot_space + tw, height)
}

/// A full-radius status pill (`radius = height / 2`) with an optional 6px status dot and bold label.
///
/// # Safety
/// `dc` must be a valid device context.
#[allow(clippy::too_many_arguments)]
pub unsafe fn pill(
    dc: HDC,
    x: i32,
    y: i32,
    label: &str,
    fg: Rgb,
    bg: Rgb,
    dot: Option<Rgb>,
    theme: &Theme,
    fonts: &Fonts,
    dpi: i32,
    behind: Rgb,
) -> RECT {
    // SAFETY: caller's context.
    unsafe {
        let (width, height) = pill_size(dc, fonts, label, dot.is_some(), dpi);
        let area = RECT { left: x, top: y, right: x + width, bottom: y + height };
        let radius = height / 2;
        let edge = theme.contrast.then_some((theme.ink, px(1, dpi).max(1)));
        rounded(dc, area, radius, bg, edge, behind, ROUND);
        let mut tx = x + px(9, dpi);
        if let Some(dot_color) = dot {
            let side = px(6, dpi).max(4);
            let dy = y + (height - side) / 2;
            let dot_area = RECT { left: tx, top: dy, right: tx + side, bottom: dy + side };
            rounded(dc, dot_area, side / 2, dot_color, None, bg, ROUND);
            tx += side + px(5, dpi);
        }
        let text_area = RECT { left: tx, top: y, right: area.right - px(8, dpi), bottom: area.bottom };
        words(dc, &fonts.small_bold, fg, label, text_area, DT_LEFT | DT_VCENTER | DT_SINGLELINE);
        area
    }
}

/// A tick box of 18 by 18 with its top left corner at `(x, y)`.
///
/// # Safety
/// `dc` must be a valid device context.
#[allow(clippy::too_many_arguments)]
pub unsafe fn tick(dc: HDC, x: i32, y: i32, theme: &Theme, dpi: i32, behind: Rgb, ticked: bool, state: &Press) {
    let side = px(18, dpi);
    let area = RECT { left: x, top: y, right: x + side, bottom: y + side };
    let width = ((dpi * 3 + 96) / 192).max(1);
    let filled = ticked && !state.disabled;
    let edge = match () {
        () if state.focused => theme.ink,
        () if filled => theme.accent,
        () => theme.dim,
    };
    let inside = if filled { theme.accent } else { theme.card };
    // SAFETY: the caller's context.
    unsafe {
        rounded(dc, area, px(4, dpi), inside, Some((edge, width)), behind, ROUND);
        if ticked {
            let mark = if filled { theme.on_accent } else { theme.disabled };
            words(dc, &fonts(dpi).mark, mark, "\u{2713}", area, DT_CENTER | DT_VCENTER | DT_SINGLELINE);
        }
    }
}

/// A line of one pixel around `area`.
///
/// # Safety
/// `dc` must be a valid device context.
pub unsafe fn frame(dc: HDC, area: RECT, color: Rgb) {
    // SAFETY: the caller's context, and a brush of our own that is deleted after use.
    unsafe {
        let brush = CreateSolidBrush(colour(color));
        FrameRect(dc, &area, brush);
        let _ = DeleteObject(brush.into());
    }
}

/// The program's icon, blue for light and dark backgrounds alike as the icon files say: 1 on light, 3 on dark.
///
/// # Safety
/// `dc` must be a valid device context.
pub unsafe fn icon(dc: HDC, x: i32, y: i32, side: i32, dark: bool) {
    let number: usize = if dark { 3 } else { 1 };
    // SAFETY: an icon of this program's own resources, destroyed by the system with the shared handle.
    unsafe {
        let Ok(module) = GetModuleHandleW(None) else { return };
        let loaded = LoadImageW(
            Some(module.into()),
            PCWSTR(std::ptr::without_provenance(number)),
            IMAGE_ICON,
            side,
            side,
            LR_DEFAULTCOLOR,
        );
        if let Ok(icon) = loaded {
            let _ = DrawIconEx(dc, x, y, HICON(icon.0), side, side, 0, None, DI_NORMAL);
            let _ = windows::Win32::UI::WindowsAndMessaging::DestroyIcon(HICON(icon.0));
        }
    }
}

/// Paints a window without flicker: `draw` gets a context of the window's size.
pub fn buffered(window: HWND, draw: impl FnOnce(HDC, RECT)) {
    // SAFETY: called while handling WM_PAINT for this window; BeginPaint is matched by EndPaint, and the context and
    // bitmap used to draw without flicker are freed.
    unsafe {
        let mut ps = PAINTSTRUCT::default();
        let screen = BeginPaint(window, &mut ps);
        let mut area = RECT::default();
        let _ = GetClientRect(window, &mut area);
        offscreen(screen, area, |dc| draw(dc, area));
        let _ = EndPaint(window, &ps);
    }
}

/// Draws into a bitmap of the size of `area`, whose top left corner is `(0, 0)` there, and copies it to `screen`.
///
/// # Safety
/// `screen` must be a valid device context.
pub unsafe fn offscreen(screen: HDC, area: RECT, draw: impl FnOnce(HDC)) {
    let (width, height) = (area.right - area.left, area.bottom - area.top);
    // SAFETY: the caller's context; what is made here is freed here.
    unsafe {
        let dc = CreateCompatibleDC(Some(screen));
        let bitmap = CreateCompatibleBitmap(screen, width.max(1), height.max(1));
        let original = SelectObject(dc, bitmap.into());
        draw(dc);
        let _ = BitBlt(screen, area.left, area.top, width, height, Some(dc), 0, 0, SRCCOPY);
        SelectObject(dc, original);
        let _ = DeleteObject(bitmap.into());
        let _ = DeleteDC(dc);
    }
}
