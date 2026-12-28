//! What needs Windows: DPAPI for the two files, Tailscale's command line, and hardening of this process.

use std::io::Read;
use std::net::Ipv4Addr;
use std::os::windows::process::CommandExt;
use std::process::{Command, Stdio};
use std::sync::Mutex;
use std::time::{Duration, Instant};

use keygate_bridge::{Network, Protect, forwards_to, parse_address};
use windows::Win32::Foundation::{CloseHandle, HANDLE, HLOCAL, LocalFree};
use windows::Win32::Security::Authorization::{
    ConvertSidToStringSidW, ConvertStringSecurityDescriptorToSecurityDescriptorW, SDDL_REVISION_1,
};
use windows::Win32::Security::Cryptography::{
    CRYPT_INTEGER_BLOB, CRYPTPROTECT_UI_FORBIDDEN, CryptProtectData, CryptUnprotectData,
};
use windows::Win32::Security::{
    ACL, DACL_SECURITY_INFORMATION, GetSecurityDescriptorDacl, GetTokenInformation, PSECURITY_DESCRIPTOR,
    SetKernelObjectSecurity, SetTokenInformation, TOKEN_ADJUST_DEFAULT, TOKEN_DEFAULT_DACL, TOKEN_QUERY, TOKEN_USER,
    TokenDefaultDacl, TokenUser,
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
use windows::core::{BOOL, PCWSTR, PWSTR};
use zeroize::{Zeroize, Zeroizing};

/// Terminate, query limited information and wait on the process / threads.
const PROCESS_OTHERS: &str = "0x101001";
const THREAD_OTHERS: &str = "0x100801";

/// As `keygate.exe` does for itself; a failure is not fatal.
pub fn harden() {
    std::panic::set_hook(Box::new(|_| {
        // SAFETY: ending our own process; no memory is touched afterwards.
        let _ = unsafe { TerminateProcess(GetCurrentProcess(), 101) };
    }));
    let mitigation = |policy: PROCESS_MITIGATION_POLICY, flags: u32| {
        // SAFETY: each of these policies is a structure of one 32-bit flags field, given with its size.
        let _ = unsafe { SetProcessMitigationPolicy(policy, (&raw const flags).cast(), size_of::<u32>()) };
    };
    // SAFETY: these calls take flags or no data.
    unsafe {
        SetErrorMode(SEM_FAILCRITICALERRORS | SEM_NOGPFAULTERRORBOX);
        let _ = HeapSetInformation(None, HeapEnableTerminationOnCorruption, None, 0);
        let _ = SetDefaultDllDirectories(LOAD_LIBRARY_SEARCH_SYSTEM32);
        let _ = WerSetFlags(WER_FAULT_REPORTING_FLAG_NOHEAP);
    }
    mitigation(ProcessDynamicCodePolicy, 1);
    mitigation(ProcessExtensionPointDisablePolicy, 1);
    mitigation(ProcessImageLoadPolicy, 0b111);
    let _ = restrict_access();
}

fn user_sid() -> windows::core::Result<String> {
    // SAFETY: the token handle is closed; `buffer` is aligned and large enough for TOKEN_USER with any SID.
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

fn descriptor(sddl: &str) -> windows::core::Result<PSECURITY_DESCRIPTOR> {
    let wide: Vec<u16> = sddl.encode_utf16().chain([0]).collect();
    let mut sd = PSECURITY_DESCRIPTOR::default();
    // SAFETY: `wide` is NUL-terminated and outlives the call.
    unsafe { ConvertStringSecurityDescriptorToSecurityDescriptorW(PCWSTR(wide.as_ptr()), SDDL_REVISION_1, &mut sd, None)? };
    Ok(sd)
}

fn restrict_access() -> windows::core::Result<()> {
    let sid = user_sid()?;
    let proc_sd = descriptor(&format!("D:P(A;;{PROCESS_OTHERS};;;{sid})(A;;{PROCESS_OTHERS};;;OW)(A;;GA;;;SY)"))?;
    // SAFETY: pseudo handle has full access; `proc_sd` is freed immediately after.
    let proc_res = unsafe { SetKernelObjectSecurity(GetCurrentProcess(), DACL_SECURITY_INFORMATION, proc_sd) };
    // SAFETY: `proc_sd` came from ConvertStringSecurityDescriptorToSecurityDescriptorW.
    unsafe { LocalFree(Some(HLOCAL(proc_sd.0))) };
    proc_res?;

    let thread_sd = descriptor(&format!("D:P(A;;{THREAD_OTHERS};;;{sid})(A;;{THREAD_OTHERS};;;OW)(A;;GA;;;SY)"))?;
    /// `WRITE_DAC`
    const WRITE_DAC: THREAD_ACCESS_RIGHTS = THREAD_ACCESS_RIGHTS(0x0004_0000);
    // SAFETY: pseudo handle has full access; `thread_sd` is freed before returning.
    let thread_res = unsafe {
        let mut present = BOOL(0);
        let mut defaulted = BOOL(0);
        let mut dacl: *mut ACL = std::ptr::null_mut();
        let got = GetSecurityDescriptorDacl(thread_sd, &mut present, &mut dacl, &mut defaulted);
        let tok = got.and_then(|()| {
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
        });
        let main = SetKernelObjectSecurity(GetCurrentThread(), DACL_SECURITY_INFORMATION, thread_sd);
        if let Ok(snapshot) = CreateToolhelp32Snapshot(TH32CS_SNAPTHREAD, 0) {
            let (pid, me) = (GetCurrentProcessId(), GetCurrentThreadId());
            let mut entry = THREADENTRY32 { dwSize: size_of::<THREADENTRY32>() as u32, ..Default::default() };
            if Thread32First(snapshot, &mut entry).is_ok() {
                loop {
                    if entry.th32OwnerProcessID == pid && entry.th32ThreadID != me
                        && let Ok(thread) = OpenThread(WRITE_DAC, false, entry.th32ThreadID)
                    {
                        let _ = SetKernelObjectSecurity(thread, DACL_SECURITY_INFORMATION, thread_sd);
                        let _ = CloseHandle(thread);
                    }
                    if Thread32Next(snapshot, &mut entry).is_err() {
                        break;
                    }
                }
            }
            let _ = CloseHandle(snapshot);
        }
        LocalFree(Some(HLOCAL(thread_sd.0)));
        tok.and(main)
    };
    thread_res
}

static CHILD_DACL_LOCK: Mutex<()> = Mutex::new(());

fn set_default_dacl(sddl: &str) -> windows::core::Result<()> {
    let sd = descriptor(sddl)?;
    // SAFETY: `sd` is a valid security descriptor freed before returning; `token` is closed before returning.
    let res = unsafe {
        let mut present = BOOL(0);
        let mut defaulted = BOOL(0);
        let mut dacl: *mut ACL = std::ptr::null_mut();
        GetSecurityDescriptorDacl(sd, &mut present, &mut dacl, &mut defaulted).and_then(|()| {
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
        })
    };
    // SAFETY: `sd` came from ConvertStringSecurityDescriptorToSecurityDescriptorW.
    unsafe { LocalFree(Some(HLOCAL(sd.0))) };
    res
}

fn sweep_threads(sid: &str) {
    /// `WRITE_DAC`
    const WRITE_DAC: THREAD_ACCESS_RIGHTS = THREAD_ACCESS_RIGHTS(0x0004_0000);
    let Ok(thread_sd) = descriptor(&format!("D:P(A;;{THREAD_OTHERS};;;{sid})(A;;{THREAD_OTHERS};;;OW)(A;;GA;;;SY)")) else {
        return;
    };
    // SAFETY: `thread_sd` is freed before returning; all handles are closed before returning.
    unsafe {
        if let Ok(snapshot) = CreateToolhelp32Snapshot(TH32CS_SNAPTHREAD, 0) {
            let (pid, me) = (GetCurrentProcessId(), GetCurrentThreadId());
            let mut entry = THREADENTRY32 { dwSize: size_of::<THREADENTRY32>() as u32, ..Default::default() };
            if Thread32First(snapshot, &mut entry).is_ok() {
                loop {
                    if entry.th32OwnerProcessID == pid
                        && entry.th32ThreadID != me
                        && let Ok(thread) = OpenThread(WRITE_DAC, false, entry.th32ThreadID)
                    {
                        let _ = SetKernelObjectSecurity(thread, DACL_SECURITY_INFORMATION, thread_sd);
                        let _ = CloseHandle(thread);
                    }
                    if Thread32Next(snapshot, &mut entry).is_err() {
                        break;
                    }
                }
            }
            let _ = CloseHandle(snapshot);
        }
        LocalFree(Some(HLOCAL(thread_sd.0)));
    }
}

/// Temporarily widens `TokenDefaultDacl` to user-only `GA` while spawning `tailscale.exe` with `Stdio::piped()`,
/// then restores `THREAD_OTHERS` and sweeps threads before releasing the lock.
fn with_child_dacl<T>(f: impl FnOnce() -> T) -> T {
    let _guard = CHILD_DACL_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let sid = user_sid().ok();
    if let Some(ref sid) = sid {
        let _ = set_default_dacl(&format!("D:P(A;;GA;;;{sid})(A;;GA;;;SY)"));
    }
    let out = f();
    if let Some(ref sid) = sid {
        let _ = set_default_dacl(&format!("D:P(A;;{THREAD_OTHERS};;;{sid})(A;;{THREAD_OTHERS};;;OW)(A;;GA;;;SY)"));
        sweep_threads(sid);
    }
    out
}

/// DPAPI, for the user who runs this.
pub struct Dpapi;

fn blob(bytes: &[u8]) -> CRYPT_INTEGER_BLOB {
    CRYPT_INTEGER_BLOB { cbData: bytes.len() as u32, pbData: bytes.as_ptr().cast_mut() }
}

/// Copies what the system allocated, wipes it and frees it.
fn take(output: CRYPT_INTEGER_BLOB) -> Zeroizing<Vec<u8>> {
    // SAFETY: on success the system gives `cbData` bytes at `pbData`, allocated with LocalAlloc, which are ours.
    unsafe {
        let copy = if output.pbData.is_null() || output.cbData == 0 {
            Zeroizing::new(Vec::new())
        } else {
            let bytes = std::slice::from_raw_parts_mut(output.pbData, output.cbData as usize);
            let copy = Zeroizing::new(bytes.to_vec());
            bytes.zeroize();
            copy
        };
        if !output.pbData.is_null() {
            LocalFree(Some(HLOCAL(output.pbData.cast())));
        }
        copy
    }
}

impl Protect for Dpapi {
    fn seal(&self, plain: &[u8]) -> Option<Vec<u8>> {
        let mut out = CRYPT_INTEGER_BLOB::default();
        // SAFETY: the input is only read, and the output is a local that the call fills.
        unsafe { CryptProtectData(&blob(plain), None, None, None, None, CRYPTPROTECT_UI_FORBIDDEN, &mut out) }.ok()?;
        Some(take(out).to_vec())
    }
    fn open(&self, sealed: &[u8]) -> Option<Zeroizing<Vec<u8>>> {
        let mut out = CRYPT_INTEGER_BLOB::default();
        // SAFETY: as above.
        unsafe { CryptUnprotectData(&blob(sealed), None, None, None, None, CRYPTPROTECT_UI_FORBIDDEN, &mut out) }.ok()?;
        Some(take(out))
    }
}

const CREATE_NO_WINDOW: u32 = 0x0800_0000;
const ASK_TIME: Duration = Duration::from_secs(5);

/// The installed Tailscale's command line, run by its full path.
pub struct Tailscale;

fn tailscale(args: &[&str]) -> Option<String> {
    let program = std::path::PathBuf::from(std::env::var_os("ProgramFiles")?).join(r"Tailscale\tailscale.exe");
    let mut child = with_child_dacl(|| {
        Command::new(program)
            .args(args)
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .creation_flags(CREATE_NO_WINDOW)
            .spawn()
    })
    .ok()?;
    let out = child.stdout.take()?;
    // Read meanwhile, so that a long answer does not stop the program.
    let reader = std::thread::spawn(move || {
        let mut text = String::new();
        out.take(1 << 20).read_to_string(&mut text).map(|_| text)
    });
    let start = Instant::now();
    loop {
        match child.try_wait() {
            Ok(Some(status)) if status.success() => return reader.join().ok()?.ok(),
            Ok(None) if start.elapsed() < ASK_TIME => std::thread::sleep(Duration::from_millis(50)),
            _ => {
                let _ = child.kill();
                return None;
            }
        }
    }
}

impl Network for Tailscale {
    fn address(&mut self) -> Option<Ipv4Addr> {
        parse_address(&tailscale(&["ip", "-4"])?)
    }
    fn forwards(&mut self, tailnet_port: u16, local_port: u16) -> bool {
        tailscale(&["serve", "status", "--json"]).is_some_and(|s| forwards_to(&s, tailnet_port, local_port))
    }
}
