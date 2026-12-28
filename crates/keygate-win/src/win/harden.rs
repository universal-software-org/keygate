//! Makes the process harder to read, patch or dump. Each measure that fails is reported, not fatal.

use std::sync::Mutex;

use windows::Win32::Foundation::{CloseHandle, HANDLE};
use windows::Win32::Security::{
    ACL, DACL_SECURITY_INFORMATION, GetSecurityDescriptorDacl, SetKernelObjectSecurity, SetTokenInformation,
    TOKEN_ADJUST_DEFAULT, TOKEN_DEFAULT_DACL, TokenDefaultDacl,
};
use windows::Win32::System::Diagnostics::Debug::{SEM_FAILCRITICALERRORS, SEM_NOGPFAULTERRORBOX, SetErrorMode};
use windows::Win32::System::Diagnostics::ToolHelp::{
    CreateToolhelp32Snapshot, TH32CS_SNAPTHREAD, THREADENTRY32, Thread32First, Thread32Next,
};
use windows::Win32::System::ErrorReporting::{WER_FAULT_REPORTING_FLAG_NOHEAP, WerSetFlags};
use windows::Win32::System::LibraryLoader::{LOAD_LIBRARY_SEARCH_SYSTEM32, SetDefaultDllDirectories};
use windows::Win32::System::Memory::{HeapEnableTerminationOnCorruption, HeapSetInformation};
use windows::Win32::System::Threading::{
    GetCurrentProcess, GetCurrentProcessId, GetCurrentThread, GetCurrentThreadId, OpenProcessToken, OpenThread,
    PROCESS_MITIGATION_POLICY, ProcessDynamicCodePolicy, ProcessExtensionPointDisablePolicy, ProcessImageLoadPolicy,
    SetProcessMitigationPolicy, THREAD_ACCESS_RIGHTS, TerminateProcess,
};

use super::sys::{Descriptor, user_sid};

/// Terminate, query limited information and wait: what others of the same user keep on the process. No memory access,
/// no handle duplication, no new threads.
const PROCESS_OTHERS: &str = "0x101001";
/// Terminate, query limited information and wait on threads: no suspend/resume, no get/set context.
const THREAD_OTHERS: &str = "0x100801";

pub fn apply() -> Vec<String> {
    let mut failed = vec![];
    let mut note = |what: &str, result: windows::core::Result<()>| {
        if let Err(e) = result {
            failed.push(format!("{what}: {e}"));
        }
    };
    // A panic ends the process at once, without the crash report `abort` would start.
    std::panic::set_hook(Box::new(|info| {
        eprintln!("keygate: {info}");
        // SAFETY: ending our own process; no memory is touched afterwards.
        let _ = unsafe { TerminateProcess(GetCurrentProcess(), 101) };
    }));
    // SAFETY: these calls take flags or no data.
    unsafe {
        SetErrorMode(SEM_FAILCRITICALERRORS | SEM_NOGPFAULTERRORBOX);
        note("heap termination", HeapSetInformation(None, HeapEnableTerminationOnCorruption, None, 0));
        note("DLL search path", SetDefaultDllDirectories(LOAD_LIBRARY_SEARCH_SYSTEM32));
        note("error reports", WerSetFlags(WER_FAULT_REPORTING_FLAG_NOHEAP));
    }
    note("no dynamic code", mitigation(ProcessDynamicCodePolicy, 1));
    note("no extension points", mitigation(ProcessExtensionPointDisablePolicy, 1));
    // No remote images, no low-integrity images, System32 first.
    note("image loading", mitigation(ProcessImageLoadPolicy, 0b111));
    note("process access", restrict_access());
    note("thread access", restrict_threads());
    failed
}

static CHILD_DACL_LOCK: Mutex<()> = Mutex::new(());

fn set_default_dacl(sddl: &str) -> windows::core::Result<()> {
    let descriptor = Descriptor::new(sddl)?;
    // SAFETY: `descriptor` holds a valid security descriptor with a DACL; the token handle is closed before returning.
    unsafe {
        let mut present = windows::core::BOOL(0);
        let mut defaulted = windows::core::BOOL(0);
        let mut dacl: *mut ACL = std::ptr::null_mut();
        GetSecurityDescriptorDacl(descriptor.0, &mut present, &mut dacl, &mut defaulted)?;
        let mut token = HANDLE::default();
        OpenProcessToken(GetCurrentProcess(), TOKEN_ADJUST_DEFAULT, &mut token)?;
        let default = TOKEN_DEFAULT_DACL { DefaultDacl: dacl };
        let set = SetTokenInformation(
            token,
            TokenDefaultDacl,
            (&raw const default).cast(),
            size_of::<TOKEN_DEFAULT_DACL>() as u32,
        );
        let _ = CloseHandle(token);
        set
    }
}

/// Temporarily sets a normal user-only `TokenDefaultDacl` while spawning a child process so pipes and
/// Winsock/DNS succeed, restores `THREAD_OTHERS`, and re-sweeps all process threads before releasing the lock
/// so any thread created concurrently during the spawn is also hardened.
pub fn with_child_dacl<T>(f: impl FnOnce() -> T) -> T {
    let _guard = CHILD_DACL_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let sid = user_sid().ok();
    if let Some(ref sid) = sid {
        let _ = set_default_dacl(&format!("D:P(A;;GA;;;{sid})(A;;GA;;;SY)"));
    }
    let out = f();
    if let Some(ref sid) = sid {
        let _ = set_default_dacl(&format!("D:P(A;;{THREAD_OTHERS};;;{sid})(A;;{THREAD_OTHERS};;;OW)(A;;GA;;;SY)"));
        let _ = sweep_threads(sid);
    }
    out
}

fn sweep_threads(sid: &str) -> windows::core::Result<()> {
    /// `WRITE_DAC`
    const WRITE_DAC: THREAD_ACCESS_RIGHTS = THREAD_ACCESS_RIGHTS(0x0004_0000);
    let descriptor = Descriptor::new(&format!("D:P(A;;{THREAD_OTHERS};;;{sid})(A;;{THREAD_OTHERS};;;OW)(A;;GA;;;SY)"))?;
    // SAFETY: `descriptor` holds a valid security descriptor; every opened handle is closed before returning.
    unsafe {
        let pid = GetCurrentProcessId();
        let me = GetCurrentThreadId();
        let snapshot = CreateToolhelp32Snapshot(TH32CS_SNAPTHREAD, 0)?;
        let mut entry = THREADENTRY32 { dwSize: size_of::<THREADENTRY32>() as u32, ..Default::default() };
        if Thread32First(snapshot, &mut entry).is_ok() {
            loop {
                if entry.th32OwnerProcessID == pid
                    && entry.th32ThreadID != me
                    && let Ok(thread) = OpenThread(WRITE_DAC, false, entry.th32ThreadID)
                {
                    let _ = SetKernelObjectSecurity(thread, DACL_SECURITY_INFORMATION, descriptor.0);
                    let _ = CloseHandle(thread);
                }
                if Thread32Next(snapshot, &mut entry).is_err() {
                    break;
                }
            }
        }
        let _ = CloseHandle(snapshot);
    }
    Ok(())
}

fn mitigation(policy: PROCESS_MITIGATION_POLICY, flags: u32) -> windows::core::Result<()> {
    // SAFETY: each of these policies is a structure of one 32-bit flags field, given with its size.
    unsafe { SetProcessMitigationPolicy(policy, (&raw const flags).cast(), size_of::<u32>()) }
}

/// Other programs of this user may not read or change our memory. The owner-rights entry keeps the owner from simply
/// rewriting the list. An administrator still can.
fn restrict_access() -> windows::core::Result<()> {
    let sid = user_sid()?;
    let descriptor = Descriptor::new(&format!("D:P(A;;{PROCESS_OTHERS};;;{sid})(A;;{PROCESS_OTHERS};;;OW)(A;;GA;;;SY)"))?;
    // SAFETY: the pseudo handle of this process has full access, and the descriptor is valid for the call.
    unsafe { SetKernelObjectSecurity(GetCurrentProcess(), DACL_SECURITY_INFORMATION, descriptor.0) }
}

/// Sets the token's default DACL for future threads and restricts the main thread plus any OS threads created before `main`.
fn restrict_threads() -> windows::core::Result<()> {
    /// `WRITE_DAC`
    const WRITE_DAC: THREAD_ACCESS_RIGHTS = THREAD_ACCESS_RIGHTS(0x0004_0000);
    let sid = user_sid()?;
    let descriptor = Descriptor::new(&format!("D:P(A;;{THREAD_OTHERS};;;{sid})(A;;{THREAD_OTHERS};;;OW)(A;;GA;;;SY)"))?;
    // SAFETY: `descriptor` holds a valid security descriptor with a DACL; every opened handle is closed before returning.
    unsafe {
        let mut present = windows::core::BOOL(0);
        let mut defaulted = windows::core::BOOL(0);
        let mut dacl: *mut ACL = std::ptr::null_mut();
        GetSecurityDescriptorDacl(descriptor.0, &mut present, &mut dacl, &mut defaulted)?;
        let mut token = HANDLE::default();
        OpenProcessToken(GetCurrentProcess(), TOKEN_ADJUST_DEFAULT, &mut token)?;
        let default = TOKEN_DEFAULT_DACL { DefaultDacl: dacl };
        let set = SetTokenInformation(
            token,
            TokenDefaultDacl,
            (&raw const default).cast(),
            size_of::<TOKEN_DEFAULT_DACL>() as u32,
        );
        let _ = CloseHandle(token);
        set?;

        SetKernelObjectSecurity(GetCurrentThread(), DACL_SECURITY_INFORMATION, descriptor.0)?;

        let pid = GetCurrentProcessId();
        let me = GetCurrentThreadId();
        let snapshot = CreateToolhelp32Snapshot(TH32CS_SNAPTHREAD, 0)?;
        let mut entry = THREADENTRY32 { dwSize: size_of::<THREADENTRY32>() as u32, ..Default::default() };
        if Thread32First(snapshot, &mut entry).is_ok() {
            loop {
                if entry.th32OwnerProcessID == pid && entry.th32ThreadID != me
                    && let Ok(thread) = OpenThread(WRITE_DAC, false, entry.th32ThreadID)
                {
                    let _ = SetKernelObjectSecurity(thread, DACL_SECURITY_INFORMATION, descriptor.0);
                    let _ = CloseHandle(thread);
                }
                if Thread32Next(snapshot, &mut entry).is_err() {
                    break;
                }
            }
        }
        let _ = CloseHandle(snapshot);
        Ok(())
    }
}
