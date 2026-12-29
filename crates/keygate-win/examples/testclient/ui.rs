//! Finds the windows of one keygate program, by the name of its exe; posts to them, reads their controls or captures one.

use std::time::{Duration, Instant};

use windows::Win32::Foundation::{CloseHandle, HWND, LPARAM, POINT, RECT, WPARAM};
use windows::Win32::Graphics::Gdi::{
    BITMAPINFO, BITMAPINFOHEADER, ClientToScreen, CreateCompatibleDC, CreateDIBSection, DIB_RGB_COLORS, DeleteDC, DeleteObject,
    GetDC, ReleaseDC, ScreenToClient, SelectObject,
};
use windows::Win32::Storage::Xps::{PRINT_WINDOW_FLAGS, PrintWindow};
use windows::Win32::System::DataExchange::{CloseClipboard, GetClipboardData, OpenClipboard};
use windows::Win32::System::Diagnostics::ToolHelp::{
    CreateToolhelp32Snapshot, TH32CS_SNAPTHREAD, THREADENTRY32, Thread32First, Thread32Next,
};
use windows::Win32::System::Memory::{GlobalLock, GlobalUnlock};
use windows::Win32::System::ProcessStatus::{GetProcessMemoryInfo, PROCESS_MEMORY_COUNTERS, PROCESS_MEMORY_COUNTERS_EX};
use windows::Win32::System::Threading::{
    OpenProcess, OpenThread, PROCESS_NAME_WIN32, PROCESS_QUERY_LIMITED_INFORMATION, PROCESS_VM_READ, PROCESS_VM_WRITE,
    QueryFullProcessImageNameW, THREAD_GET_CONTEXT, THREAD_SET_CONTEXT, THREAD_SUSPEND_RESUME,
};
use windows::Win32::UI::HiDpi::{DPI_AWARENESS_CONTEXT_PER_MONITOR_AWARE_V2, SetProcessDpiAwarenessContext};
use windows::Win32::UI::Input::KeyboardAndMouse::IsWindowEnabled;
use windows::Win32::UI::WindowsAndMessaging::{
    BM_GETCHECK, CWP_SKIPDISABLED, CWP_SKIPINVISIBLE, ChildWindowFromPointEx, EnumChildWindows, EnumWindows, GWL_EXSTYLE,
    GetClassNameW, GetClientRect, GetDlgCtrlID, GetForegroundWindow, GetWindowLongW, GetWindowRect, GetWindowThreadProcessId,
    IsIconic, IsWindowVisible, PostMessageW, SMTO_ABORTIFHUNG, SendMessageTimeoutW, WM_GETTEXT, WM_KEYDOWN, WM_KEYUP, WM_SETTEXT,
    WS_EX_TOPMOST,
};
use windows::core::{BOOL, PWSTR};

fn image_of(pid: u32) -> String {
    let mut name = [0u16; 1024];
    let mut length = name.len() as u32;
    // SAFETY: the handle is closed again, and the buffer and its length belong together.
    unsafe {
        let Ok(process) = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, false, pid) else { return String::new() };
        let got = QueryFullProcessImageNameW(process, PROCESS_NAME_WIN32, PWSTR(name.as_mut_ptr()), &mut length);
        let _ = CloseHandle(process);
        if got.is_err() {
            return String::new();
        }
    }
    let path = String::from_utf16_lossy(&name[..length as usize]);
    path.rsplit('\\').next().unwrap_or_default().to_ascii_lowercase()
}

struct Search {
    exe: String,
    class: String,
    found: Option<(HWND, u32)>,
}

// SAFETY: called by EnumWindows with the pointer to the Search that was given to it.
unsafe extern "system" fn look(window: HWND, data: LPARAM) -> BOOL {
    // SAFETY: the pointer is to a Search that outlives the enumeration and is used by nothing else meanwhile.
    let search = unsafe { &mut *(data.0 as *mut Search) };
    let mut class = [0u16; 128];
    let mut pid = 0;
    // SAFETY: reads properties of a window into locals.
    let length = unsafe {
        GetWindowThreadProcessId(window, Some(&mut pid));
        GetClassNameW(window, &mut class)
    };
    if String::from_utf16_lossy(&class[..length as usize]) == search.class && image_of(pid) == search.exe {
        search.found = Some((window, pid));
        return false.into();
    }
    true.into()
}

fn find(exe: &str, class: &str) -> Option<(HWND, u32)> {
    let mut search = Search { exe: exe.to_ascii_lowercase(), class: class.into(), found: None };
    // SAFETY: `search` lives through the call.
    let _ = unsafe { EnumWindows(Some(look), LPARAM(&raw mut search as isize)) };
    search.found
}

fn wait(exe: &str, class: &str) -> Result<(HWND, u32), String> {
    let start = Instant::now();
    while start.elapsed() < Duration::from_secs(8) {
        if let Some(found) = find(exe, class) {
            return Ok(found);
        }
        std::thread::sleep(Duration::from_millis(30));
    }
    Err(format!("no {class} window of {exe}"))
}

/// Saves what this one window draws as a 32-bit BMP. Nothing else on the screen is read.
fn capture(window: HWND, path: &str) -> Result<(), String> {
    // SAFETY: a bitmap section of the window's size is made, drawn into, read through its own pointer and freed.
    unsafe {
        let mut area = RECT::default();
        GetWindowRect(window, &mut area).map_err(|e| e.to_string())?;
        let (width, height) = (area.right - area.left, area.bottom - area.top);
        let screen = GetDC(None);
        let dc = CreateCompatibleDC(Some(screen));
        let info = BITMAPINFO {
            bmiHeader: BITMAPINFOHEADER {
                biSize: size_of::<BITMAPINFOHEADER>() as u32,
                biWidth: width,
                biHeight: height,
                biPlanes: 1,
                biBitCount: 32,
                ..Default::default()
            },
            ..Default::default()
        };
        let mut bits = std::ptr::null_mut();
        let bitmap = CreateDIBSection(Some(dc), &info, DIB_RGB_COLORS, &mut bits, None, 0).map_err(|e| e.to_string())?;
        let original = SelectObject(dc, bitmap.into());
        let size = (width * height * 4) as usize;
        // A picture can be taken between a control's clearing and its drawing, and then has a hole. So pictures are
        // taken until two in a row are the same.
        let mut before = Vec::new();
        let mut ok = false;
        for _ in 0..6 {
            // PW_RENDERFULLCONTENT
            ok = PrintWindow(window, dc, PRINT_WINDOW_FLAGS(2)).as_bool();
            let picture = std::slice::from_raw_parts(bits as *const u8, size);
            if !ok || picture == before {
                break;
            }
            before = picture.to_vec();
            std::thread::sleep(Duration::from_millis(150));
        }
        let mut file = b"BM".to_vec();
        file.extend((54 + size as u32).to_le_bytes());
        file.extend([0; 4]);
        file.extend(54u32.to_le_bytes());
        file.extend(40u32.to_le_bytes());
        file.extend(width.to_le_bytes());
        file.extend(height.to_le_bytes());
        file.extend(1u16.to_le_bytes());
        file.extend(32u16.to_le_bytes());
        file.extend([0; 24]);
        file.extend_from_slice(std::slice::from_raw_parts(bits as *const u8, size));
        SelectObject(dc, original);
        let _ = DeleteObject(bitmap.into());
        let _ = DeleteDC(dc);
        ReleaseDC(None, screen);
        if !ok {
            return Err("PrintWindow failed".into());
        }
        std::fs::write(path, file).map_err(|e| e.to_string())
    }
}

fn post(window: HWND, message: u32, wparam: usize) -> Result<(), String> {
    // SAFETY: posting to a window of the program under test; no pointers are sent.
    unsafe { PostMessageW(Some(window), message, WPARAM(wparam), LPARAM(0)) }.map_err(|e| e.to_string())
}

// SAFETY: called by EnumChildWindows with the pointer to the list that was given to it.
unsafe extern "system" fn child(window: HWND, data: LPARAM) -> BOOL {
    // SAFETY: the pointer is to a Vec that outlives the enumeration and is used by nothing else meanwhile.
    let found = unsafe { &mut *(data.0 as *mut Vec<(i32, HWND)>) };
    // SAFETY: reads a property of a window.
    found.push((unsafe { GetDlgCtrlID(window) }, window));
    true.into()
}

/// Every control of the window, at any depth, with its command id.
fn controls(window: HWND) -> Vec<(i32, HWND)> {
    let mut found: Vec<(i32, HWND)> = vec![];
    // SAFETY: `found` lives through the call.
    let _ = unsafe { EnumChildWindows(Some(window), Some(child), LPARAM(&raw mut found as isize)) };
    found
}

fn control(window: HWND, id: i32) -> Result<HWND, String> {
    controls(window).into_iter().find(|c| c.0 == id).map(|c| c.1).ok_or(format!("no control {id}"))
}

fn text(window: HWND) -> Result<String, String> {
    let mut units = vec![0u16; 1 << 16];
    let mut length = 0;
    // SAFETY: WM_GETTEXT is copied between processes by the system; the buffer and its length belong together.
    let sent = unsafe {
        SendMessageTimeoutW(
            window,
            WM_GETTEXT,
            WPARAM(units.len()),
            LPARAM(units.as_mut_ptr() as isize),
            SMTO_ABORTIFHUNG,
            2000,
            Some(&mut length),
        )
    };
    if sent.0 == 0 {
        return Err("no answer to WM_GETTEXT".into());
    }
    Ok(String::from_utf16_lossy(&units[..length]))
}

fn send(window: HWND, message: u32, wparam: usize, lparam: isize) -> Result<usize, String> {
    let mut answer = 0;
    // SAFETY: only messages without pointers, or WM_SETTEXT, whose string the system copies between processes and which
    // lives through the call.
    let sent = unsafe {
        SendMessageTimeoutW(window, message, WPARAM(wparam), LPARAM(lparam), SMTO_ABORTIFHUNG, 2000, Some(&mut answer))
    };
    if sent.0 == 0 { Err("no answer".into()) } else { Ok(answer) }
}

/// Whether the clipboard holds exactly this text. What else it holds is never shown.
fn clipboard_is(wanted: &str) -> bool {
    let wanted: Vec<u16> = wanted.encode_utf16().chain([0]).collect();
    // SAFETY: the clipboard's block is only read while the clipboard is open and the block locked, and no further than
    // the first unit that differs, which the NUL at the end of `wanted` guarantees to come.
    unsafe {
        if OpenClipboard(None).is_err() {
            return false;
        }
        let mut same = false;
        // CF_UNICODETEXT
        if let Ok(data) = GetClipboardData(13) {
            let block = windows::Win32::Foundation::HGLOBAL(data.0);
            let units = GlobalLock(block).cast::<u16>();
            if !units.is_null() {
                same = wanted.iter().enumerate().all(|(n, &u)| *units.add(n) == u);
                let _ = GlobalUnlock(block);
            }
        }
        let _ = CloseClipboard();
        same
    }
}

fn until(what: &str, mut done: impl FnMut() -> bool) -> Result<(), String> {
    let start = Instant::now();
    while !done() {
        if start.elapsed() > Duration::from_secs(8) {
            return Err(format!("not {what}"));
        }
        std::thread::sleep(Duration::from_millis(30));
    }
    Ok(())
}

/// Waits for the window to appear, or with `id` for that control to be on it, and sends it a message at once, so that no other process's start lies in between.
/// Says "watching" once it has seen that the window is not there yet, then how many milliseconds after the last such look
/// the message had been handled: the window was visible for no longer than that.
fn early(exe: &str, class: &str, message: u32, wparam: usize, id: Option<i32>) -> Result<(), String> {
    // SAFETY: only asks about the window.
    let shown = || {
        find(exe, class)
            .filter(|&(window, _)| unsafe { IsWindowVisible(window) }.as_bool())
            .filter(|&(window, _)| id.is_none_or(|id| control(window, id).is_ok()))
    };
    let (start, mut hidden) = (Instant::now(), Instant::now());
    if shown().is_some() {
        println!("ms=unknown");
        return Ok(());
    }
    println!("watching");
    loop {
        let look = Instant::now();
        if let Some((window, _)) = shown() {
            send(window, message, wparam, 0)?;
            println!("ms={}", hidden.elapsed().as_millis());
            return Ok(());
        }
        hidden = look;
        if start.elapsed() > Duration::from_secs(20) {
            return Err(format!("no {class} window of {exe}"));
        }
        std::thread::sleep(Duration::from_millis(5));
    }
}

fn threads_of(pid: u32) -> Result<Vec<u32>, String> {
    // SAFETY: snapshot handle is closed before returning; `entry.dwSize` is initialized before iteration.
    unsafe {
        let snapshot = CreateToolhelp32Snapshot(TH32CS_SNAPTHREAD, 0).map_err(|e| e.to_string())?;
        let mut entry = THREADENTRY32 { dwSize: size_of::<THREADENTRY32>() as u32, ..Default::default() };
        let mut ids = vec![];
        if Thread32First(snapshot, &mut entry).is_ok() {
            loop {
                if entry.th32OwnerProcessID == pid {
                    ids.push(entry.th32ThreadID);
                }
                if Thread32Next(snapshot, &mut entry).is_err() {
                    break;
                }
            }
        }
        let _ = CloseHandle(snapshot);
        if ids.is_empty() { Err("no threads found".into()) } else { Ok(ids) }
    }
}

/// `EXE CLASS early MESSAGE WPARAM [ID]`, `EXE CLASS wait|gone|shown|hidden|top|title|front|rows N|text ID|enabled ID|checked ID|set ID TEXT|space ID|shot FILE|post
/// MESSAGE WPARAM`, `EXE memory`, `EXE access` or `EXE clipboard TEXT`
pub fn run(args: &[&str]) -> Result<(), String> {
    // SAFETY: takes a constant.
    let _ = unsafe { SetProcessDpiAwarenessContext(DPI_AWARENESS_CONTEXT_PER_MONITOR_AWARE_V2) };
    let number = |s: &str| s.parse::<usize>().map_err(|_| "number".to_owned());
    match args {
        [exe, class, "wait"] => {
            let (window, _) = wait(exe, class)?;
            // SAFETY: only asks about the window.
            println!("{class}: found, visible={}", unsafe { IsWindowVisible(window) }.as_bool());
        }
        [exe, class, state @ ("shown" | "hidden")] => {
            let (window, _) = wait(exe, class)?;
            // SAFETY: only asks about the window.
            until(state, || unsafe { IsWindowVisible(window) }.as_bool() == (*state == "shown"))?;
            println!("{class}: {state}");
        }
        [exe, class, "gone"] => {
            until("gone", || find(exe, class).is_none())?;
            println!("{class}: gone");
        }
        [exe, class, "title"] => println!("{}", text(wait(exe, class)?.0)?),
        [exe, class, "checked", id] => {
            let control = control(wait(exe, class)?.0, number(id)? as i32)?;
            println!("checked={}", send(control, BM_GETCHECK, 0, 0)? == 1);
        }
        [exe, class, "set", id, content] => {
            let control = control(wait(exe, class)?.0, number(id)? as i32)?;
            let units: Vec<u16> = content.encode_utf16().chain([0]).collect();
            send(control, WM_SETTEXT, 0, units.as_ptr() as isize)?;
        }
        // As the user does with the keyboard: it ticks a box or presses a button.
        [exe, class, "space", id] => {
            let control = control(wait(exe, class)?.0, number(id)? as i32)?;
            post(control, WM_KEYDOWN, 0x20)?;
            post(control, WM_KEYUP, 0x20)?;
            std::thread::sleep(Duration::from_millis(150));
        }
        [_, "clipboard", wanted] => println!("same={}", clipboard_is(wanted)),
        // Whether it is the window that has the keyboard.
        [exe, class, "front"] => {
            let (window, _) = wait(exe, class)?;
            // SAFETY: only asks which window is in front.
            println!("front={}", unsafe { GetForegroundWindow() } == window);
        }
        [exe, class, "top"] => {
            let (window, _) = wait(exe, class)?;
            // SAFETY: only asks about the window.
            let style = unsafe { GetWindowLongW(window, GWL_EXSTYLE) } as u32;
            println!("topmost={}", style & WS_EX_TOPMOST.0 != 0);
        }
        // Waits until that many rows wait: each has a tick box, at the ids 1000, 1010 and so on.
        [exe, class, "rows", count] => {
            let (window, _) = wait(exe, class)?;
            let count = number(count)?;
            let rows = || controls(window).iter().filter(|c| (1000..3000).contains(&c.0) && c.0 % 10 == 0).count();
            until(&format!("{count} rows"), || rows() == count)?;
            println!("{count} rows");
        }
        [exe, class, "text", id] => println!("{}", text(control(wait(exe, class)?.0, number(id)? as i32)?)?),
        [exe, class, "enabled", id] => {
            let control = control(wait(exe, class)?.0, number(id)? as i32)?;
            // SAFETY: only asks about the window.
            println!("enabled={}", unsafe { IsWindowEnabled(control) }.as_bool());
        }
        // Whether a control is where the user can reach it, and not cut off by the window's edge.
        [exe, class, "inside", id] => {
            let window = wait(exe, class)?.0;
            let control = control(window, number(id)? as i32)?;
            let (mut area, mut client, mut origin) = (RECT::default(), RECT::default(), POINT::default());
            // SAFETY: asks about windows, into locals.
            let inside = unsafe {
                GetWindowRect(control, &mut area).map_err(|e| e.to_string())?;
                GetClientRect(window, &mut client).map_err(|e| e.to_string())?;
                let _ = ClientToScreen(window, &mut origin);
                !IsIconic(window).as_bool() && area.top >= origin.y && area.bottom <= origin.y + client.bottom
            };
            println!("inside={inside}");
        }
        // Whether a control's center point hit-tests to itself (not occluded by a higher Z-order sibling).
        [exe, class, "clickable", id] => {
            let window = wait(exe, class)?.0;
            let control = control(window, number(id)? as i32)?;
            let mut area = RECT::default();
            // SAFETY: asks about our own windows, into locals.
            let (ok, hit_id) = unsafe {
                GetWindowRect(control, &mut area).map_err(|e| e.to_string())?;
                let mut pt = POINT { x: (area.left + area.right) / 2, y: (area.top + area.bottom) / 2 };
                let _ = ScreenToClient(window, &mut pt);
                let hit = ChildWindowFromPointEx(window, pt, CWP_SKIPINVISIBLE | CWP_SKIPDISABLED);
                let hit_id = if hit.is_invalid() { 0 } else { GetDlgCtrlID(hit) };
                (hit == control && IsWindowVisible(control).as_bool() && IsWindowEnabled(control).as_bool(), hit_id)
            };
            if ok {
                println!("clickable=true");
            } else {
                println!("clickable=false (hit {hit_id})");
            }
        }
        [exe, class, "shot", path] => capture(wait(exe, class)?.0, path)?,
        [exe, class, "early", message, wparam, id @ ..] => {
            let id = id.first().map(|id| number(id)).transpose()?.map(|id| id as i32);
            early(exe, class, number(message)? as u32, number(wparam)?, id)?
        }
        [exe, class, "post", message, wparam] => post(wait(exe, class)?.0, number(message)? as u32, number(wparam)?)?,
        [exe, "memory"] => {
            let (_, pid) = wait(exe, "keygate")?;
            let mut counters = PROCESS_MEMORY_COUNTERS_EX::default();
            let size = size_of::<PROCESS_MEMORY_COUNTERS_EX>() as u32;
            // SAFETY: the structure and its size belong together, and the handle is closed.
            unsafe {
                let process = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, false, pid).map_err(|e| e.to_string())?;
                let pointer = (&raw mut counters).cast::<PROCESS_MEMORY_COUNTERS>();
                GetProcessMemoryInfo(process, pointer, size).map_err(|e| e.to_string())?;
                let _ = CloseHandle(process);
            }
            let mb = |b: usize| b as f64 / 1048576.0;
            println!("private {:.1} MB, working set {:.1} MB", mb(counters.PrivateUsage), mb(counters.WorkingSetSize));
        }
        [exe, "access"] => {
            let (_, pid) = wait(exe, "keygate")?;
            for (name, right) in [
                ("query limited", PROCESS_QUERY_LIMITED_INFORMATION),
                ("read memory", PROCESS_VM_READ),
                ("write memory", PROCESS_VM_WRITE),
            ] {
                // SAFETY: a handle that is granted is closed at once and never used.
                let outcome = unsafe { OpenProcess(right, false, pid).map(|h| CloseHandle(h).is_ok()) };
                println!("{name}: {}", if outcome.is_ok() { "granted" } else { "denied" });
            }
            let tids = threads_of(pid)?;
            for (name, right) in [
                ("thread get context", THREAD_GET_CONTEXT),
                ("thread set context", THREAD_SET_CONTEXT),
                ("thread suspend", THREAD_SUSPEND_RESUME),
            ] {
                let any_granted = tids.iter().any(|&tid| {
                    // SAFETY: a handle that is granted is closed at once and never used.
                    unsafe { OpenThread(right, false, tid).map(|h| CloseHandle(h).is_ok()) }.is_ok()
                });
                println!("{name}: {}", if any_granted { "granted" } else { "denied" });
            }
        }
        _ => return Err("ui usage".into()),
    }
    Ok(())
}
