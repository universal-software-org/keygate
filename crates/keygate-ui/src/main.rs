//! On-demand Slint desktop UI process for Keygate speaking `keygate_wire::ui` over inherited stdin/stdout pipes.

mod view;

use std::cell::RefCell;
use std::collections::HashMap;
use std::io::{self, Write};
use std::rc::Rc;
use std::sync::mpsc;
use std::thread;
use std::time::{Duration, Instant};

use keygate_wire::ui::{ClickChoice, FromUi, MainUiEvent, PromptRow, ToUi, read_to_ui, write_from_ui};
use slint::winit_030::winit::event::WindowEvent;
use slint::winit_030::{EventResult, WinitWindowAccessor};
use slint::{CloseRequestResponse, ComponentHandle, Model, ModelRc, Timer, TimerMode, VecModel};

slint::include_modules!();

/// Hardens the UI process against core dumps, memory inspection, and untrusted DLL loads.
#[cfg(unix)]
fn harden() {
    // SAFETY: `setrlimit` borrows `limit` for the duration of the syscall; `prctl`/`ptrace` take scalar flags.
    unsafe {
        let limit = libc::rlimit { rlim_cur: 0, rlim_max: 0 };
        let _ = libc::setrlimit(libc::RLIMIT_CORE, &limit);
        #[cfg(target_os = "linux")]
        let _ = libc::prctl(libc::PR_SET_DUMPABLE, 0, 0, 0, 0);
        #[cfg(target_os = "macos")]
        let _ = libc::ptrace(libc::PT_DENY_ATTACH, 0, std::ptr::null_mut(), 0);
    }
}

#[cfg(target_os = "windows")]
fn restrict_process_dacl() {
    use windows_sys::Win32::Foundation::{CloseHandle, HANDLE, LocalFree};
    use windows_sys::Win32::Security::Authorization::{
        ConvertSidToStringSidW, ConvertStringSecurityDescriptorToSecurityDescriptorW, SDDL_REVISION_1,
    };
    use windows_sys::Win32::Security::{
        DACL_SECURITY_INFORMATION, GetTokenInformation, PSECURITY_DESCRIPTOR, SetKernelObjectSecurity, TOKEN_QUERY, TOKEN_USER,
        TokenUser,
    };
    use windows_sys::Win32::System::Threading::{GetCurrentProcess, OpenProcessToken};
    // Terminate, query limited info, and wait only: blocks same-user memory writes and handle duplication.
    const PROCESS_OTHERS: &str = "0x101001";
    // SAFETY: Win32 handles and heap allocations are checked and freed before returning.
    unsafe {
        let mut token: HANDLE = core::ptr::null_mut();
        if OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut token) == 0 {
            return;
        }
        let mut need = 0u32;
        let _ = GetTokenInformation(token, TokenUser, core::ptr::null_mut(), 0, &mut need);
        let mut buf = vec![0u8; need as usize];
        let ok = need > 0 && GetTokenInformation(token, TokenUser, buf.as_mut_ptr().cast(), need, &mut need) != 0;
        let _ = CloseHandle(token);
        if !ok {
            return;
        }
        let user = &*(buf.as_ptr().cast::<TOKEN_USER>());
        let mut sid_ptr = core::ptr::null_mut();
        if ConvertSidToStringSidW(user.User.Sid, &mut sid_ptr) == 0 || sid_ptr.is_null() {
            return;
        }
        let mut len = 0usize;
        while *sid_ptr.add(len) != 0 {
            len += 1;
        }
        let sid = String::from_utf16_lossy(core::slice::from_raw_parts(sid_ptr, len));
        let _ = LocalFree(sid_ptr.cast());
        let sddl: Vec<u16> =
            format!("D:P(A;;{PROCESS_OTHERS};;;{sid})(A;;{PROCESS_OTHERS};;;OW)(A;;GA;;;SY)").encode_utf16().chain([0]).collect();
        let mut sd: PSECURITY_DESCRIPTOR = core::ptr::null_mut();
        if ConvertStringSecurityDescriptorToSecurityDescriptorW(sddl.as_ptr(), SDDL_REVISION_1, &mut sd, core::ptr::null_mut())
            != 0
            && !sd.is_null()
        {
            let _ = SetKernelObjectSecurity(GetCurrentProcess(), DACL_SECURITY_INFORMATION, sd);
            let _ = LocalFree(sd.cast());
        }
    }
}

#[cfg(target_os = "windows")]
fn harden() {
    use windows_sys::Win32::System::Diagnostics::Debug::{SEM_FAILCRITICALERRORS, SEM_NOGPFAULTERRORBOX, SetErrorMode};
    use windows_sys::Win32::System::ErrorReporting::{WER_FAULT_REPORTING_FLAG_NOHEAP, WerSetFlags};
    use windows_sys::Win32::System::LibraryLoader::{LOAD_LIBRARY_SEARCH_SYSTEM32, SetDefaultDllDirectories};
    use windows_sys::Win32::System::Memory::{HeapEnableTerminationOnCorruption, HeapSetInformation};
    // SAFETY: non-fatal process hardening flags; valid arguments with no borrowed pointers.
    unsafe {
        SetErrorMode(SEM_FAILCRITICALERRORS | SEM_NOGPFAULTERRORBOX);
        let _ = HeapSetInformation(core::ptr::null_mut(), HeapEnableTerminationOnCorruption, core::ptr::null(), 0);
        let _ = WerSetFlags(WER_FAULT_REPORTING_FLAG_NOHEAP);
        let _ = SetDefaultDllDirectories(LOAD_LIBRARY_SEARCH_SYSTEM32);
    }
    restrict_process_dacl();
}

#[cfg(not(any(unix, target_os = "windows")))]
fn harden() {}

fn parse_parent_pid(args: impl IntoIterator<Item = String>) -> Option<u32> {
    let mut iter = args.into_iter();
    while let Some(arg) = iter.next() {
        if arg == "--parent-pid" {
            return iter.next().and_then(|v| v.parse::<u32>().ok());
        }
        if let Some(val) = arg.strip_prefix("--parent-pid=") {
            return val.parse::<u32>().ok();
        }
    }
    None
}

fn needs_foreground_handoff(msg: &FromUi) -> bool {
    matches!(
        msg,
        FromUi::Click { choice: ClickChoice::Once | ClickChoice::Window(_) | ClickChoice::ApproveTicked(_), .. }
            | FromUi::MainEvent { event: MainUiEvent::Unlock, .. }
    )
}

#[cfg(target_os = "windows")]
fn allow_parent_foreground(parent_pid: Option<u32>) {
    use windows_sys::Win32::UI::WindowsAndMessaging::{ASFW_ANY, AllowSetForegroundWindow};
    let pid = parent_pid.unwrap_or(ASFW_ANY);
    // SAFETY: AllowSetForegroundWindow takes a scalar PID or ASFW_ANY and no borrowed pointers.
    unsafe {
        let _ = AllowSetForegroundWindow(pid);
    }
}

#[cfg(not(target_os = "windows"))]
fn allow_parent_foreground(_parent_pid: Option<u32>) {}

fn emit(msg: &FromUi) {
    let stdout = io::stdout();
    let mut handle = stdout.lock();
    if write_from_ui(&mut handle, msg).is_ok() {
        let _ = handle.flush();
    }
}

fn emit_with_handoff(msg: &FromUi, parent_pid: Option<u32>) {
    if needs_foreground_handoff(msg) {
        allow_parent_foreground(parent_pid);
    }
    emit(msg);
}

struct RowEntry {
    row: PromptRow,
    deadline: Instant,
    ticked: bool,
}

struct PromptState {
    session_id: u64,
    layout_gen: u64,
    parent_pid: Option<u32>,
    /// Pending `(session_id, layout_gen, deaf_ms)` waiting for a completed redraw.
    pending_visible: Option<(u64, u64, u32)>,
    redraw_scheduled: Option<(u64, u64)>,
    winit_hooked: bool,
    deaf_until: Instant,
    locked: bool,
    shown: bool,
    rows: Vec<RowEntry>,
    rows_model: Rc<VecModel<PromptRowItem>>,
}

impl PromptState {
    fn is_deaf(&self, now: Instant) -> bool {
        self.pending_visible.is_some() || now < self.deaf_until
    }
}

fn to_item(entry: &RowEntry, now: Instant) -> PromptRowItem {
    let r = &entry.row;
    PromptRowItem {
        request_id: r.request_id.to_string().into(),
        session: view::display_session(&r.session).into(),
        server: r.server.as_str().into(),
        key: r.key.as_str().into(),
        command: r.command.as_str().into(),
        countdown_secs: view::countdown_secs(entry.deadline, now),
        window_label: view::format_window_label(r.window_secs).into(),
        has_window: r.window_secs > 0,
        shared: r.shared,
        known_server: r.known_server,
        ticked: entry.ticked,
    }
}

fn sync_rows_to_ui(ui: &ApprovalPrompt, state: &PromptState, now: Instant) {
    let items: Vec<PromptRowItem> = state.rows.iter().map(|e| to_item(e, now)).collect();
    let ticked_count = state.rows.iter().filter(|e| e.ticked).count() as i32;
    ui.set_row_count(items.len() as i32);
    ui.set_ticked_count(ticked_count);
    ui.set_locked(state.locked);
    if let Some(first) = items.first() {
        ui.set_single(first.clone());
    }

    let model = &state.rows_model;
    let same_ids = model.row_count() == items.len()
        && items
            .iter()
            .enumerate()
            .all(|(i, item)| model.row_data(i).is_some_and(|existing| existing.request_id == item.request_id));
    if same_ids {
        for (i, item) in items.into_iter().enumerate() {
            model.set_row_data(i, item);
        }
    } else {
        model.set_vec(items);
    }
}

#[cfg(target_os = "windows")]
fn win32_colorref(r: u8, g: u8, b: u8) -> u32 {
    u32::from(r) | (u32::from(g) << 8) | (u32::from(b) << 16)
}

#[cfg(target_os = "windows")]
unsafe fn set_win32_window_icon(hwnd: *mut core::ffi::c_void) {
    use windows_sys::Win32::System::LibraryLoader::GetModuleHandleW;
    use windows_sys::Win32::UI::WindowsAndMessaging::{ICON_BIG, ICON_SMALL, LoadIconW, SendMessageW, WM_SETICON};
    // SAFETY: caller guarantees `hwnd` is a valid Win32 window handle owned by this UI thread.
    unsafe {
        let hinst = GetModuleHandleW(core::ptr::null());
        let icon = LoadIconW(hinst, core::ptr::without_provenance::<u16>(1));
        if !icon.is_null() {
            let _ = SendMessageW(hwnd, WM_SETICON, ICON_SMALL as usize, icon as isize);
            let _ = SendMessageW(hwnd, WM_SETICON, ICON_BIG as usize, icon as isize);
        }
    }
}

#[cfg(target_os = "windows")]
fn apply_prompt_win32_style(ui: &ApprovalPrompt) {
    use slint::winit_030::winit::raw_window_handle::{HasWindowHandle, RawWindowHandle};
    use windows_sys::Win32::Graphics::Dwm::{
        DWMWA_BORDER_COLOR, DWMWA_WINDOW_CORNER_PREFERENCE, DWMWCP_ROUND, DwmSetWindowAttribute,
    };
    use windows_sys::Win32::UI::WindowsAndMessaging::{
        GWL_EXSTYLE, GetWindowLongPtrW, SetWindowLongPtrW, WS_EX_NOACTIVATE, WS_EX_TOPMOST,
    };
    let dark = ui.global::<Theme>().get_dark();
    let border = if dark { win32_colorref(0x3f, 0x44, 0x4a) } else { win32_colorref(0xda, 0xdd, 0xe1) };
    ui.window().with_winit_window(|w| {
        if let Ok(handle) = w.window_handle()
            && let RawWindowHandle::Win32(win32) = handle.as_raw()
        {
            let hwnd = win32.hwnd.get() as *mut core::ffi::c_void;
            // SAFETY: hwnd is a valid Win32 window handle owned by this process's UI thread.
            unsafe {
                let style = GetWindowLongPtrW(hwnd, GWL_EXSTYLE);
                SetWindowLongPtrW(hwnd, GWL_EXSTYLE, style | (WS_EX_NOACTIVATE as isize) | (WS_EX_TOPMOST as isize));
                set_win32_window_icon(hwnd);
                let corners = DWMWCP_ROUND;
                let _ = DwmSetWindowAttribute(
                    hwnd,
                    DWMWA_WINDOW_CORNER_PREFERENCE as u32,
                    (&raw const corners).cast(),
                    core::mem::size_of_val(&corners) as u32,
                );
                let _ = DwmSetWindowAttribute(
                    hwnd,
                    DWMWA_BORDER_COLOR as u32,
                    (&raw const border).cast(),
                    core::mem::size_of_val(&border) as u32,
                );
            }
        }
    });
}

#[cfg(target_os = "windows")]
fn position_prompt_bottom_right(ui: &ApprovalPrompt, follow_pointer: bool) {
    use slint::winit_030::winit::raw_window_handle::{HasWindowHandle, RawWindowHandle};
    use windows_sys::Win32::Foundation::{POINT, RECT};
    use windows_sys::Win32::Graphics::Gdi::{
        GetMonitorInfoW, MONITOR_DEFAULTTONEAREST, MONITOR_DEFAULTTOPRIMARY, MONITORINFO, MonitorFromPoint, MonitorFromWindow,
    };
    use windows_sys::Win32::UI::WindowsAndMessaging::{
        GetCursorPos, GetWindowRect, HWND_TOPMOST, SWP_NOACTIVATE, SWP_NOSIZE, SetWindowPos,
    };
    ui.window().with_winit_window(|w| {
        if let Ok(handle) = w.window_handle()
            && let RawWindowHandle::Win32(win32) = handle.as_raw()
        {
            let hwnd = win32.hwnd.get() as *mut core::ffi::c_void;
            // SAFETY: Win32 structs are zero-initialized with valid sizes and `hwnd` is owned by this UI thread.
            unsafe {
                let monitor = if follow_pointer {
                    let mut cursor = POINT { x: 0, y: 0 };
                    let _ = GetCursorPos(&mut cursor);
                    MonitorFromPoint(cursor, MONITOR_DEFAULTTOPRIMARY)
                } else {
                    MonitorFromWindow(hwnd, MONITOR_DEFAULTTONEAREST)
                };
                let mut info = MONITORINFO {
                    cbSize: core::mem::size_of::<MONITORINFO>() as u32,
                    rcMonitor: RECT { left: 0, top: 0, right: 0, bottom: 0 },
                    rcWork: RECT { left: 0, top: 0, right: 0, bottom: 0 },
                    dwFlags: 0,
                };
                if GetMonitorInfoW(monitor, &mut info) == 0 {
                    return;
                }
                let mut rect = RECT { left: 0, top: 0, right: 0, bottom: 0 };
                let (win_w, win_h) = if GetWindowRect(hwnd, &mut rect) != 0 && rect.right > rect.left && rect.bottom > rect.top {
                    (rect.right - rect.left, rect.bottom - rect.top)
                } else {
                    let sz = w.outer_size();
                    (sz.width as i32, sz.height as i32)
                };
                let work = view::WorkArea {
                    left: info.rcWork.left,
                    top: info.rcWork.top,
                    right: info.rcWork.right,
                    bottom: info.rcWork.bottom,
                };
                let margin = view::scaled_prompt_margin(w.scale_factor());
                let (x, y) = view::bottom_right_position(work, win_w, win_h, margin);
                let _ = SetWindowPos(hwnd, HWND_TOPMOST, x, y, 0, 0, SWP_NOSIZE | SWP_NOACTIVATE);
            }
        }
    });
}

#[cfg(not(target_os = "windows"))]
fn position_prompt_bottom_right(ui: &ApprovalPrompt, _follow_pointer: bool) {
    use slint::winit_030::winit::dpi::PhysicalPosition;
    ui.window().with_winit_window(|w| {
        let Some(monitor) = w.current_monitor().or_else(|| w.primary_monitor()) else { return };
        let pos = monitor.position();
        let size = monitor.size();
        let win = w.outer_size();
        let work = view::WorkArea {
            left: pos.x,
            top: pos.y,
            right: pos.x.saturating_add(size.width as i32),
            bottom: pos.y.saturating_add(size.height as i32),
        };
        let margin = view::scaled_prompt_margin(w.scale_factor());
        let (x, y) = view::bottom_right_position(work, win.width as i32, win.height as i32, margin);
        w.set_outer_position(PhysicalPosition::new(x, y));
    });
}

#[cfg(target_os = "windows")]
fn apply_main_win32_style(ui: &MainWindow) {
    use slint::winit_030::winit::raw_window_handle::{HasWindowHandle, RawWindowHandle};
    use windows_sys::Win32::Graphics::Dwm::{DWMWA_CAPTION_COLOR, DWMWA_USE_IMMERSIVE_DARK_MODE, DwmSetWindowAttribute};
    let dark = ui.global::<Theme>().get_dark();
    let dark_val: i32 = i32::from(dark);
    let caption = if dark { win32_colorref(0x20, 0x22, 0x25) } else { win32_colorref(0xf7, 0xf8, 0xf9) };
    ui.window().with_winit_window(|w| {
        if let Ok(handle) = w.window_handle()
            && let RawWindowHandle::Win32(win32) = handle.as_raw()
        {
            let hwnd = win32.hwnd.get() as *mut core::ffi::c_void;
            // SAFETY: hwnd is a valid Win32 window handle owned by this process's UI thread.
            unsafe {
                let _ = DwmSetWindowAttribute(
                    hwnd,
                    DWMWA_USE_IMMERSIVE_DARK_MODE as u32,
                    (&raw const dark_val).cast(),
                    core::mem::size_of_val(&dark_val) as u32,
                );
                let _ = DwmSetWindowAttribute(
                    hwnd,
                    DWMWA_CAPTION_COLOR as u32,
                    (&raw const caption).cast(),
                    core::mem::size_of_val(&caption) as u32,
                );
                set_win32_window_icon(hwnd);
            }
        }
    });
}

fn ensure_winit_redraw_hook(ui: &ApprovalPrompt, state: &Rc<RefCell<PromptState>>) {
    if state.borrow().winit_hooked {
        return;
    }
    state.borrow_mut().winit_hooked = true;
    let st = Rc::clone(state);
    let ui_weak = ui.as_weak();
    ui.window().on_winit_window_event(move |win, event| {
        if matches!(event, WindowEvent::Resized(_)) && win.is_visible() {
            let ui_resize = ui_weak.clone();
            Timer::single_shot(Duration::ZERO, move || {
                if let Some(ui) = ui_resize.upgrade()
                    && ui.window().is_visible()
                {
                    position_prompt_bottom_right(&ui, false);
                }
            });
        }
        if matches!(event, WindowEvent::RedrawRequested) && win.is_visible() {
            let pending = {
                let mut s = st.borrow_mut();
                match s.pending_visible {
                    Some((sid, layout_gen, deaf_ms)) if s.redraw_scheduled != Some((sid, layout_gen)) => {
                        s.redraw_scheduled = Some((sid, layout_gen));
                        Some((sid, layout_gen, deaf_ms))
                    }
                    _ => None,
                }
            };
            if let Some((sid, layout_gen, deaf_ms)) = pending {
                // `on_winit_window_event` runs before Slint paints this `RedrawRequested`.
                // Schedule a zero-delay timer so `Visible` is emitted and `deaf_until` begins
                // only after the frame has finished drawing.
                let st_after = Rc::clone(&st);
                let ui_after = ui_weak.clone();
                Timer::single_shot(Duration::ZERO, move || {
                    let Some(ui) = ui_after.upgrade() else { return };
                    if !ui.window().is_visible() {
                        return;
                    }
                    let matched = {
                        let mut s = st_after.borrow_mut();
                        if s.pending_visible == Some((sid, layout_gen, deaf_ms)) {
                            s.pending_visible = None;
                            s.deaf_until = Instant::now() + Duration::from_millis(u64::from(deaf_ms));
                            true
                        } else {
                            false
                        }
                    };
                    if matched {
                        emit(&FromUi::Visible { session_id: sid, layout_gen });
                    }
                });
            }
        }
        EventResult::Propagate
    });
}

fn apply_sync_prompt(
    ui: &ApprovalPrompt,
    state: &Rc<RefCell<PromptState>>,
    session_id: u64,
    layout_gen: u64,
    deaf_ms: u32,
    locked: bool,
    rows: Vec<PromptRow>,
) {
    let now = Instant::now();
    let was_shown = {
        let mut s = state.borrow_mut();
        let prev_ticked: HashMap<u64, bool> = s.rows.iter().map(|e| (e.row.request_id, e.ticked)).collect();
        s.session_id = session_id;
        s.layout_gen = layout_gen;
        s.pending_visible = if rows.is_empty() { None } else { Some((session_id, layout_gen, deaf_ms)) };
        s.redraw_scheduled = None;
        s.locked = locked;
        s.rows = rows
            .into_iter()
            .enumerate()
            .map(|(idx, r)| {
                let deadline = now + Duration::from_millis(u64::from(r.left_ms));
                let ticked = prev_ticked.get(&r.request_id).copied().unwrap_or_else(|| view::default_ticked_at(&r, idx));
                RowEntry { row: r, deadline, ticked }
            })
            .collect();
        sync_rows_to_ui(ui, &s, now);
        s.shown
    };
    ui.set_deaf(true);

    if !was_shown {
        state.borrow_mut().shown = true;
        if let Err(err) = ui.show() {
            eprintln!("keygate-ui: show failed: {err}");
        }
        ensure_winit_redraw_hook(ui, state);
        #[cfg(target_os = "windows")]
        apply_prompt_win32_style(ui);
        position_prompt_bottom_right(ui, true);
    }
    ui.window().request_redraw();
}

fn wire_prompt_callbacks(ui: &ApprovalPrompt, state: &Rc<RefCell<PromptState>>) {
    {
        let st = Rc::clone(state);
        ui.on_allow_once(move || {
            let s = st.borrow();
            if let Some(first) = s.rows.first() {
                emit_with_handoff(
                    &FromUi::Click {
                        session_id: s.session_id,
                        request_id: first.row.request_id,
                        layout_gen: s.layout_gen,
                        choice: ClickChoice::Once,
                    },
                    s.parent_pid,
                );
            }
        });
    }
    {
        let st = Rc::clone(state);
        ui.on_allow_window(move || {
            let s = st.borrow();
            if let Some(first) = s.rows.first()
                && first.row.window_secs > 0
            {
                emit_with_handoff(
                    &FromUi::Click {
                        session_id: s.session_id,
                        request_id: first.row.request_id,
                        layout_gen: s.layout_gen,
                        choice: ClickChoice::Window(first.row.window_secs),
                    },
                    s.parent_pid,
                );
            }
        });
    }
    {
        let st = Rc::clone(state);
        ui.on_deny(move || {
            let s = st.borrow();
            if let Some(first) = s.rows.first() {
                emit(&FromUi::Click {
                    session_id: s.session_id,
                    request_id: first.row.request_id,
                    layout_gen: s.layout_gen,
                    choice: ClickChoice::Deny,
                });
            }
        });
    }
    {
        let st = Rc::clone(state);
        ui.on_deny_all(move || {
            let s = st.borrow();
            if let Some(first) = s.rows.first() {
                emit(&FromUi::Click {
                    session_id: s.session_id,
                    request_id: first.row.request_id,
                    layout_gen: s.layout_gen,
                    choice: ClickChoice::DenyAll,
                });
            }
        });
    }
    {
        let st = Rc::clone(state);
        ui.on_approve_ticked(move || {
            let s = st.borrow();
            let rows: Vec<PromptRow> = s.rows.iter().map(|e| e.row.clone()).collect();
            let ticked: Vec<bool> = s.rows.iter().map(|e| e.ticked).collect();
            let ids = view::selected_request_ids(&rows, &ticked);
            if !ids.is_empty() {
                emit_with_handoff(
                    &FromUi::Click {
                        session_id: s.session_id,
                        request_id: ids[0],
                        layout_gen: s.layout_gen,
                        choice: ClickChoice::ApproveTicked(ids),
                    },
                    s.parent_pid,
                );
            }
        });
    }
    {
        let st = Rc::clone(state);
        ui.on_unlock_clicked(move || {
            let s = st.borrow();
            emit_with_handoff(&FromUi::MainEvent { session_id: s.session_id, event: MainUiEvent::Unlock }, s.parent_pid);
        });
    }
    {
        let st = Rc::clone(state);
        let ui_weak = ui.as_weak();
        ui.on_toggle_row(move |idx| {
            let Some(ui) = ui_weak.upgrade() else { return };
            let mut s = st.borrow_mut();
            if let Some(entry) = s.rows.get_mut(idx as usize) {
                entry.ticked = !entry.ticked;
                sync_rows_to_ui(&ui, &s, Instant::now());
            }
        });
    }
    {
        // Treat window close (X / Alt+F4) like Esc so `state.shown` never stays true on a hidden window.
        let st = Rc::clone(state);
        ui.window().on_close_requested(move || {
            let s = st.borrow();
            if !s.is_deaf(Instant::now())
                && let Some(first) = s.rows.first()
            {
                let choice = if s.rows.len() > 1 { ClickChoice::DenyAll } else { ClickChoice::Deny };
                emit(&FromUi::Click {
                    session_id: s.session_id,
                    request_id: first.row.request_id,
                    layout_gen: s.layout_gen,
                    choice,
                });
            }
            CloseRequestResponse::KeepWindowShown
        });
    }
}

fn wire_main_callbacks(main_ui: &MainWindow, state: &Rc<RefCell<PromptState>>) {
    main_ui.set_app_version(env!("CARGO_PKG_VERSION").into());
    {
        let st = Rc::clone(state);
        main_ui.on_page_selected(move |idx| {
            if let Some(page) = view::index_to_page(idx) {
                emit(&FromUi::MainEvent { session_id: st.borrow().session_id, event: MainUiEvent::SelectPage(page) });
            }
        });
    }
    {
        let st = Rc::clone(state);
        main_ui.on_unlock_clicked(move || {
            let s = st.borrow();
            emit_with_handoff(&FromUi::MainEvent { session_id: s.session_id, event: MainUiEvent::Unlock }, s.parent_pid);
        });
    }
    {
        let st = Rc::clone(state);
        main_ui.on_lock_clicked(move || {
            emit(&FromUi::MainEvent { session_id: st.borrow().session_id, event: MainUiEvent::LockNow });
        });
    }
    {
        let st = Rc::clone(state);
        let main_weak = main_ui.as_weak();
        main_ui.window().on_close_requested(move || {
            emit(&FromUi::MainEvent { session_id: st.borrow().session_id, event: MainUiEvent::Closed });
            if let Some(m) = main_weak.upgrade() {
                let _ = m.hide();
            }
            CloseRequestResponse::KeepWindowShown
        });
    }
}

fn main() {
    harden();
    let parent_pid = parse_parent_pid(std::env::args().skip(1));

    let selector = slint::BackendSelector::new()
        .renderer_name("software".into())
        .with_winit_window_attributes_hook(|attrs| attrs.with_active(false));
    if let Err(err) = selector.select() {
        eprintln!("keygate-ui: backend select warning: {err}");
    }

    let prompt_ui = ApprovalPrompt::new().expect("create ApprovalPrompt");
    let main_ui = MainWindow::new().expect("create MainWindow");

    let rows_model = Rc::new(VecModel::<PromptRowItem>::default());
    prompt_ui.set_rows(ModelRc::from(rows_model.clone()));

    let state = Rc::new(RefCell::new(PromptState {
        session_id: 0,
        layout_gen: 0,
        parent_pid,
        pending_visible: None,
        redraw_scheduled: None,
        winit_hooked: false,
        deaf_until: Instant::now(),
        locked: false,
        shown: false,
        rows: Vec::new(),
        rows_model,
    }));

    wire_prompt_callbacks(&prompt_ui, &state);
    wire_main_callbacks(&main_ui, &state);

    let (tx, rx) = mpsc::channel::<ToUi>();
    thread::spawn(move || {
        let stdin = io::stdin();
        let mut handle = stdin.lock();
        loop {
            match read_to_ui(&mut handle) {
                Ok(Some(msg)) => {
                    let is_quit = matches!(msg, ToUi::Quit { .. });
                    if tx.send(msg).is_err() || is_quit {
                        break;
                    }
                }
                Ok(None) | Err(_) => {
                    let _ = tx.send(ToUi::Quit { session_id: 0 });
                    break;
                }
            }
        }
    });

    let prompt_weak = prompt_ui.as_weak();
    let main_weak = main_ui.as_weak();
    let state_timer = Rc::clone(&state);
    let mut last_countdown_tick = Instant::now();
    let poll_timer = Timer::default();
    poll_timer.start(TimerMode::Repeated, Duration::from_millis(5), move || {
        let Some(prompt_ui) = prompt_weak.upgrade() else { return };
        let Some(main_ui) = main_weak.upgrade() else { return };

        while let Ok(msg) = rx.try_recv() {
            match msg {
                ToUi::SyncPrompt { session_id, layout_gen, deaf_ms, locked, rows } => {
                    apply_sync_prompt(&prompt_ui, &state_timer, session_id, layout_gen, deaf_ms, locked, rows);
                }
                ToUi::HidePrompt { .. } => {
                    let mut s = state_timer.borrow_mut();
                    s.shown = false;
                    s.pending_visible = None;
                    s.redraw_scheduled = None;
                    s.rows.clear();
                    drop(s);
                    let _ = prompt_ui.hide();
                }
                ToUi::ShowMain { session_id, page } => {
                    state_timer.borrow_mut().session_id = session_id;
                    main_ui.set_page(view::page_to_index(page));
                    if let Err(err) = main_ui.show() {
                        eprintln!("keygate-ui: main show failed: {err}");
                    }
                    #[cfg(target_os = "windows")]
                    apply_main_win32_style(&main_ui);
                    main_ui.window().request_redraw();
                }
                ToUi::HideMain { .. } => {
                    let _ = main_ui.hide();
                }
                ToUi::Quit { .. } => {
                    let _ = slint::quit_event_loop();
                    return;
                }
            }
        }

        let now = Instant::now();
        let deaf = state_timer.borrow().is_deaf(now);
        if prompt_ui.get_deaf() != deaf {
            prompt_ui.set_deaf(deaf);
        }

        if now.saturating_duration_since(last_countdown_tick) >= Duration::from_millis(250) {
            last_countdown_tick = now;
            let s = state_timer.borrow();
            if !s.rows.is_empty() {
                sync_rows_to_ui(&prompt_ui, &s, now);
            }
        }
    });

    if let Err(err) = slint::run_event_loop_until_quit() {
        eprintln!("keygate-ui: event loop error: {err}");
    }
}
