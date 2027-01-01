//! Small wrappers around the system: strings, the clock, the lock state, the theme and the current user.

use std::time::{Duration, SystemTime, UNIX_EPOCH};

use keygate_win::broker::Clock;
use windows::Win32::Foundation::{CloseHandle, GlobalFree, HANDLE, HGLOBAL, HLOCAL, HWND, LocalFree};
use windows::Win32::Security::Authorization::{
    ConvertSidToStringSidW, ConvertStringSecurityDescriptorToSecurityDescriptorW, SDDL_REVISION_1,
};
use windows::Win32::Security::{GetTokenInformation, PSECURITY_DESCRIPTOR, TOKEN_QUERY, TOKEN_USER, TokenUser};
use windows::Win32::System::DataExchange::{CloseClipboard, EmptyClipboard, GetClipboardData, OpenClipboard, SetClipboardData};
use windows::Win32::System::Memory::{GMEM_MOVEABLE, GlobalAlloc, GlobalLock, GlobalSize, GlobalUnlock};
use windows::Win32::System::Registry::{HKEY_CURRENT_USER, RRF_RT_REG_DWORD, RegGetValueW};
use windows::Win32::System::RemoteDesktop::{
    WTS_CURRENT_SESSION, WTSFreeMemory, WTSINFOEXW, WTSQuerySessionInformationW, WTSSessionInfoEx,
};
use windows::Win32::System::Threading::{
    GetCurrentProcess, OpenProcess, OpenProcessToken, PROCESS_NAME_WIN32, PROCESS_QUERY_LIMITED_INFORMATION,
    QueryFullProcessImageNameW,
};
use windows::Win32::System::WindowsProgramming::QueryInterruptTimePrecise;
use windows::core::{PCWSTR, PWSTR, Result, w};
use zeroize::Zeroizing;

/// `CF_UNICODETEXT`
const UNICODE_TEXT: u32 = 13;

/// A NUL-terminated UTF-16 copy.
pub fn wide(text: &str) -> Vec<u16> {
    text.encode_utf16().chain([0]).collect()
}

/// Puts `text` on the clipboard, for `owner`. False: another program holds it.
pub fn copy_text(owner: HWND, text: &str) -> bool {
    let units = wide(text);
    // SAFETY: the block is as large as what is copied into it. The clipboard takes it over if it accepts it, and it is
    // freed here if it does not. The clipboard is closed again.
    unsafe {
        if OpenClipboard(Some(owner)).is_err() {
            return false;
        }
        let mut copied = false;
        if EmptyClipboard().is_ok()
            && let Ok(block) = GlobalAlloc(GMEM_MOVEABLE, units.len() * 2)
        {
            let target = GlobalLock(block).cast::<u16>();
            if !target.is_null() {
                std::ptr::copy_nonoverlapping(units.as_ptr(), target, units.len());
                let _ = GlobalUnlock(block);
                copied = SetClipboardData(UNICODE_TEXT, Some(HANDLE(block.0))).is_ok();
            }
            if !copied {
                let _ = GlobalFree(Some(block));
            }
        }
        let _ = CloseClipboard();
        copied
    }
}

/// The text of a secret, made without leaving a copy behind.
pub fn secret_text(units: &[u16]) -> Zeroizing<String> {
    // No unit takes more than three bytes, so the string never moves.
    let mut text = Zeroizing::new(String::with_capacity(units.len() * 3));
    text.extend(char::decode_utf16(units.iter().copied()).map(|c| c.unwrap_or(char::REPLACEMENT_CHARACTER)));
    text
}

/// Takes the text off the clipboard and empties it. `None`: it holds no text, more than `limit` units of it, or another
/// program holds it.
pub fn take_text(owner: HWND, limit: usize) -> Option<Zeroizing<String>> {
    // SAFETY: the clipboard's block is locked while it is read, no further than its size, and stays the clipboard's. The
    // clipboard is closed again.
    unsafe {
        OpenClipboard(Some(owner)).ok()?;
        let mut taken = None;
        if let Ok(data) = GetClipboardData(UNICODE_TEXT) {
            let block = HGLOBAL(data.0);
            let source = GlobalLock(block).cast::<u16>();
            if !source.is_null() {
                let units = std::slice::from_raw_parts(source, GlobalSize(block) / 2);
                let length = units.iter().position(|&u| u == 0).unwrap_or(units.len());
                taken = (length <= limit).then(|| secret_text(&units[..length]));
                let _ = GlobalUnlock(block);
            }
            if taken.as_ref().is_some_and(|s| s.contains("PRIVATE KEY")) {
                let _ = EmptyClipboard();
            }
        }
        let _ = CloseClipboard();
        taken
    }
}

/// Whether Windows keeps what was on the clipboard: its history, or the copy it sends to other devices.
pub fn clipboard_history_on() -> bool {
    let key = w!(r"Software\Microsoft\Clipboard");
    let on = |name| user_dword(key, name) == Some(1);
    on(w!("EnableClipboardHistory")) || on(w!("EnableCloudClipboard"))
}

/// A number from the user's part of the registry.
fn user_dword(key: PCWSTR, name: PCWSTR) -> Option<u32> {
    let (mut value, mut size) = (0u32, size_of::<u32>() as u32);
    // SAFETY: the value and its size are locals of the type asked for, and RRF_RT_REG_DWORD limits the type to that.
    let read = unsafe {
        RegGetValueW(HKEY_CURRENT_USER, key, name, RRF_RT_REG_DWORD, None, Some((&raw mut value).cast()), Some(&mut size))
    };
    read.is_ok().then_some(value)
}

/// Time since boot, counting sleep, and the wall clock.
#[derive(Clone, Copy)]
pub struct SystemClock;

impl Clock for SystemClock {
    fn now(&self) -> Duration {
        // SAFETY: takes nothing and only returns a number.
        let units = unsafe { QueryInterruptTimePrecise() };
        // Units of 100 ns.
        Duration::from_nanos(units.saturating_mul(100))
    }
    fn wall(&self) -> u64 {
        SystemTime::now().duration_since(UNIX_EPOCH).map_or(0, |d| d.as_secs())
    }
    fn local(&self) -> u64 {
        let wall = self.wall();
        let shown = super::paint::local(wall);
        keygate_win::text::parse_utc(&format!("{}:00Z", shown.replace(' ', "T"))).unwrap_or(wall)
    }
}

/// Whether this Windows session is locked. Anything but a clear "unlocked" counts as locked.
pub fn session_locked() -> bool {
    /// `WTS_SESSIONSTATE_UNLOCK`
    const UNLOCKED: i32 = 1;
    let mut buffer = PWSTR::null();
    let mut bytes = 0;
    // SAFETY: on success the system gives a buffer of `bytes` bytes that we free with WTSFreeMemory. It is read as a
    // WTSINFOEXW only when it is large enough and says it holds level 1.
    unsafe {
        if WTSQuerySessionInformationW(None, WTS_CURRENT_SESSION, WTSSessionInfoEx, &mut buffer, &mut bytes).is_err() {
            return true;
        }
        let mut unlocked = false;
        if bytes as usize >= size_of::<WTSINFOEXW>() {
            let info = &*(buffer.0 as *const WTSINFOEXW);
            unlocked = info.Level == 1 && info.Data.WTSInfoExLevel1.SessionFlags == UNLOCKED;
        }
        WTSFreeMemory(buffer.0.cast());
        !unlocked
    }
}

/// Whether that process runs the same program file as this one.
pub fn same_program(process: u32) -> bool {
    let file = |handle: HANDLE| {
        let mut path = [0u16; 1024];
        let mut length = path.len() as u32;
        // SAFETY: the buffer and its length belong together.
        let got = unsafe { QueryFullProcessImageNameW(handle, PROCESS_NAME_WIN32, PWSTR(path.as_mut_ptr()), &mut length) };
        got.ok().map(|()| String::from_utf16_lossy(&path[..length as usize]))
    };
    // SAFETY: only asks for the right to query limited information; the handle is closed, and the other is a constant.
    unsafe {
        let Ok(other) = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, false, process) else { return false };
        let theirs = file(other);
        let _ = CloseHandle(other);
        theirs.is_some() && theirs == file(GetCurrentProcess())
    }
}

/// Whether the taskbar is light; it has its own setting.
pub fn taskbar_light() -> bool {
    let key = w!(r"Software\Microsoft\Windows\CurrentVersion\Themes\Personalize");
    user_dword(key, w!("SystemUsesLightTheme")).is_some_and(|light| light != 0)
}

/// Whether apps are set to dark mode.
pub fn dark_mode() -> bool {
    let key = w!(r"Software\Microsoft\Windows\CurrentVersion\Themes\Personalize");
    user_dword(key, w!("AppsUseLightTheme")) == Some(0)
}

/// The current user's SID as text.
pub fn user_sid() -> Result<String> {
    // SAFETY: the token handle is closed again. The buffer is u64 aligned and large enough for TOKEN_USER with any SID,
    // and the SID pointer in it is used while the buffer lives. The string is copied and then freed with LocalFree.
    unsafe {
        let mut token = HANDLE::default();
        OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut token)?;
        let mut buffer = [0u64; 32];
        let mut used = 0;
        let got = GetTokenInformation(token, TokenUser, Some(buffer.as_mut_ptr().cast()), size_of_val(&buffer) as u32, &mut used);
        let _ = CloseHandle(token);
        got?;
        let user = &*(buffer.as_ptr() as *const TOKEN_USER);
        let mut text = PWSTR::null();
        ConvertSidToStringSidW(user.User.Sid, &mut text)?;
        let sid = String::from_utf16_lossy(text.as_wide());
        LocalFree(Some(HLOCAL(text.0.cast())));
        Ok(sid)
    }
}

/// A security descriptor made from SDDL text.
pub struct Descriptor(pub PSECURITY_DESCRIPTOR);

// SAFETY: the descriptor is one block of memory that nothing changes after it is made.
unsafe impl Send for Descriptor {}
// SAFETY: as above, it is only ever read.
unsafe impl Sync for Descriptor {}

impl Descriptor {
    pub fn new(sddl: &str) -> Result<Descriptor> {
        let sddl = wide(sddl);
        let mut descriptor = PSECURITY_DESCRIPTOR::default();
        // SAFETY: `sddl` is NUL-terminated and outlives the call.
        unsafe {
            ConvertStringSecurityDescriptorToSecurityDescriptorW(PCWSTR(sddl.as_ptr()), SDDL_REVISION_1, &mut descriptor, None)?;
        }
        Ok(Descriptor(descriptor))
    }
}

impl Drop for Descriptor {
    fn drop(&mut self) {
        // SAFETY: the pointer came from the conversion above, which allocates with LocalAlloc, and is freed once.
        unsafe { LocalFree(Some(HLOCAL(self.0.0))) };
    }
}
