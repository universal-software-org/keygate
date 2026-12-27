//! The small menus: of times, beside a request's time button, in the forms and beside Unlock; and of a key.

use keygate_core::machine::{VaultTime, WindowTime};
use keygate_win::text::{time_label, vault_time};
use windows::Win32::Foundation::{HWND, RECT};
use windows::Win32::UI::WindowsAndMessaging::{
    AppendMenuW, CreatePopupMenu, DestroyMenu, GA_ROOT, GetAncestor, GetWindowRect, MF_CHECKED, MF_STRING, TPM_NONOTIFY,
    TPM_RETURNCMD, TPM_RIGHTALIGN, TrackPopupMenu,
};
use windows::core::PCWSTR;

use super::sys::wide;

/// Lets the user pick a window time below `button`; `None` if they pick none. `current` is marked.
pub fn pick(button: HWND, current: WindowTime) -> Option<WindowTime> {
    let labels: Vec<&str> = WindowTime::ALL.into_iter().map(time_label).collect();
    let marked = WindowTime::ALL.into_iter().position(|t| t == current);
    WindowTime::ALL.get(menu(button, &labels, marked)?).copied()
}

/// The same for the time to unlock the vault for.
pub fn pick_unlock(button: HWND, current: VaultTime) -> Option<VaultTime> {
    let labels: Vec<&str> = VaultTime::ALL.into_iter().map(vault_time).collect();
    let marked = VaultTime::ALL.into_iter().position(|t| t == current);
    VaultTime::ALL.get(menu(button, &labels, marked)?).copied()
}

/// "Edit" or "Remove" below `button`; true: edit.
pub fn pick_key(button: HWND) -> Option<bool> {
    Some(menu(button, &["Edit", "Remove"], None)? == 0)
}

/// Messages are handled while the menu is open, so the button and the state can have changed when this returns.
fn menu(button: HWND, labels: &[&str], marked: Option<usize>) -> Option<usize> {
    // SAFETY: our own window; the menu is made, shown and destroyed here, and the strings live through the calls that copy
    // them.
    unsafe {
        let mut area = RECT::default();
        GetWindowRect(button, &mut area).ok()?;
        let menu = CreatePopupMenu().ok()?;
        for (n, label) in labels.iter().enumerate() {
            let label = wide(label);
            let mark = if marked == Some(n) { MF_CHECKED } else { Default::default() };
            let _ = AppendMenuW(menu, MF_STRING | mark, n + 1, PCWSTR(label.as_ptr()));
        }
        let flags = TPM_RETURNCMD | TPM_NONOTIFY | TPM_RIGHTALIGN;
        let owner = GetAncestor(button, GA_ROOT);
        let chosen = TrackPopupMenu(menu, flags, area.right, area.bottom, None, owner, None).0;
        let _ = DestroyMenu(menu);
        // 0: nothing was picked.
        usize::try_from(chosen).ok()?.checked_sub(1)
    }
}
