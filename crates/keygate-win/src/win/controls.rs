//! The child windows both of keygate's windows are made of, and the area in them that scrolls.

use keygate_win::broker::Clock as _;
use windows::Win32::Foundation::{HWND, LPARAM, RECT, WPARAM};
use windows::Win32::Graphics::Gdi::InvalidateRect;
use windows::Win32::System::LibraryLoader::GetModuleHandleW;
use windows::Win32::UI::Controls::{SetScrollInfo, ShowScrollBar};
use windows::Win32::UI::Input::KeyboardAndMouse::{EnableWindow, GetFocus, IsWindowEnabled, SetFocus};
use windows::Win32::UI::WindowsAndMessaging::*;
use windows::core::{PCWSTR, Result, w};

use super::sys::wide;

pub fn child(parent: HWND, class: PCWSTR, label: &str, style: u32, extended: WINDOW_EX_STYLE, id: usize) -> Result<HWND> {
    let label = wide(label);
    // SAFETY: a system class or our own; the label is NUL-terminated and lives through the call.
    unsafe {
        CreateWindowExW(
            extended,
            class,
            PCWSTR(label.as_ptr()),
            WS_CHILD | WINDOW_STYLE(style),
            0,
            0,
            0,
            0,
            Some(parent),
            Some(HMENU(id as *mut _)),
            Some(GetModuleHandleW(None)?.into()),
            None,
        )
    }
}

/// A button that keygate paints, hidden until it is placed.
pub fn button(parent: HWND, id: usize, label: &str) -> Result<HWND> {
    let style = WS_TABSTOP.0 | (BS_OWNERDRAW | BS_NOTIFY) as u32;
    child(parent, w!("BUTTON"), label, style, WINDOW_EX_STYLE(0), id)
}

pub fn find(parent: HWND, id: usize) -> Option<HWND> {
    // SAFETY: asks for a child of our own window.
    unsafe { GetDlgItem(Some(parent), id as i32).ok() }
}

pub fn read_text(window: HWND) -> String {
    // SAFETY: reads the text of our own window into a buffer of the length the system said.
    unsafe {
        let mut units = vec![0u16; GetWindowTextLengthW(window) as usize + 1];
        let length = GetWindowTextW(window, &mut units) as usize;
        String::from_utf16_lossy(&units[..length])
    }
}

/// Changes a control's text only if it differs, so that nothing flickers.
pub fn set_text(window: HWND, text: &str) {
    if read_text(window) != text {
        let text = wide(text);
        // SAFETY: our own window; the text is NUL-terminated and lives through the call.
        unsafe {
            let _ = SetWindowTextW(window, PCWSTR(text.as_ptr()));
            let _ = InvalidateRect(Some(window), None, false);
        }
    }
}

pub fn enable(window: HWND, on: bool) {
    // SAFETY: our own controls.
    unsafe {
        if IsWindowEnabled(window).as_bool() == on {
            return;
        }
        // A disabled control cannot keep the keyboard.
        if !on && GetFocus() == window {
            let _ = SetFocus(Some(GetAncestor(window, GA_ROOT)));
        }
        let _ = EnableWindow(window, on);
    }
}

/// Puts a control where it goes, or hides it. A window that does not have the keyboard is not given it by this.
pub fn place(control: HWND, at: Option<RECT>) {
    // SAFETY: our own controls.
    unsafe {
        match at {
            Some(r) => {
                let _ =
                    SetWindowPos(control, None, r.left, r.top, r.right - r.left, r.bottom - r.top, SWP_NOZORDER | SWP_NOACTIVATE);
                let _ = ShowWindow(control, SW_SHOWNA);
            }
            None => {
                if GetFocus() == control {
                    let _ = SetFocus(Some(GetAncestor(control, GA_ROOT)));
                }
                let _ = ShowWindow(control, SW_HIDE);
            }
        }
    }
}

/// Destroys a control that goes. If it had the keyboard, its window keeps it.
pub fn destroy(control: HWND) {
    // SAFETY: our own control, taken off its list by the caller.
    unsafe {
        if GetFocus() == control {
            let _ = SetFocus(Some(GetAncestor(control, GA_ROOT)));
        }
        let _ = DestroyWindow(control);
    }
}

pub fn rect(x: i32, y: i32, width: i32, height: i32) -> RECT {
    RECT { left: x, top: y, right: x + width, bottom: y + height }
}

pub fn client(window: HWND) -> RECT {
    let mut area = RECT::default();
    // SAFETY: our own window.
    let _ = unsafe { GetClientRect(window, &mut area) };
    area
}

/// Sets the scroll bar of a list of `content` pixels, shows it only if they do not fit, and returns where the list is
/// scrolled to, which is `at` or as near as there is.
pub fn scroll_bar(list: HWND, at: i32, content: i32) -> i32 {
    let height = client(list).bottom;
    let at = at.clamp(0, (content - height).max(0));
    let info = SCROLLINFO {
        cbSize: size_of::<SCROLLINFO>() as u32,
        fMask: SIF_RANGE | SIF_PAGE | SIF_POS,
        nMin: 0,
        nMax: (content - 1).max(0),
        nPage: height.max(0) as u32,
        nPos: at,
        ..Default::default()
    };
    // SAFETY: our own window and a structure of the stated size.
    unsafe {
        let _ = ShowScrollBar(list, SB_VERT, content > height);
        if content > height {
            SetScrollInfo(list, SB_VERT, &info, true);
        }
    }
    at
}

/// Where a scroll bar message or a turn of the wheel asks to go from `at`.
pub fn scrolled(list: HWND, message: u32, wparam: WPARAM, at: i32, step: i32) -> Option<i32> {
    if message == WM_MOUSEWHEEL {
        let turn = i32::from((wparam.0 >> 16) as u16 as i16);
        return Some(at - turn * step * 3 / WHEEL_DELTA as i32);
    }
    let height = client(list).bottom;
    let mut info = SCROLLINFO { cbSize: size_of::<SCROLLINFO>() as u32, fMask: SIF_TRACKPOS, ..Default::default() };
    // SAFETY: our own window and a structure of the stated size.
    let _ = unsafe { GetScrollInfo(list, SB_VERT, &mut info) };
    Some(match SCROLLBAR_COMMAND((wparam.0 & 0xffff) as i32) {
        SB_LINEUP => at - step,
        SB_LINEDOWN => at + step,
        SB_PAGEUP => at - height,
        SB_PAGEDOWN => at + height,
        SB_THUMBTRACK | SB_THUMBPOSITION => info.nTrackPos,
        SB_TOP => 0,
        SB_BOTTOM => i32::MAX / 2,
        _ => return None,
    })
}

/// A message passed to the parent, which handles what a list's controls say and how they look.
///
/// # Safety
/// The arguments must be those the system gave for this message.
pub unsafe fn to_parent(window: HWND, message: u32, wparam: WPARAM, lparam: LPARAM) -> windows::Win32::Foundation::LRESULT {
    // SAFETY: passing the message with its own arguments to our parent.
    unsafe { GetParent(window).map_or(Default::default(), |p| SendMessageW(p, message, Some(wparam), Some(lparam))) }
}

pub fn now() -> std::time::Duration {
    super::sys::SystemClock.now()
}
