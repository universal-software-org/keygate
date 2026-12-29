//! What needs Windows: DPAPI for the two files, Tailscale's command line, and hardening of this process.

use std::collections::HashMap;
use std::io::Read;
use std::net::Ipv4Addr;
use std::os::windows::process::CommandExt;
use std::process::{Command, Stdio};
use std::sync::{Arc, Condvar, Mutex};
use std::time::{Duration, Instant};

use keygate_bridge::{
    AdapterInfo, AdapterKind, NetSnapshot, Network, NetworkCategory, Protect, ServeStatus, forwards_to, parse_address,
    serve_status_from_json,
};
use windows::Win32::Foundation::{
    CloseHandle, DNS_REQUEST_PENDING, ERROR_BUFFER_OVERFLOW, HANDLE, HLOCAL, LocalFree, NO_ERROR,
};
use windows::Win32::NetworkManagement::Dns::{
    DNS_QUERY_REQUEST_VERSION1, DNS_SERVICE_CANCEL, DNS_SERVICE_INSTANCE, DNS_SERVICE_REGISTER_REQUEST,
    DnsServiceConstructInstance, DnsServiceDeRegister, DnsServiceFreeInstance, DnsServiceRegister,
};
use windows::Win32::NetworkManagement::IpHelper::{
    GAA_FLAG_INCLUDE_GATEWAYS, GAA_FLAG_INCLUDE_PREFIX, GetAdaptersAddresses, GetIfEntry2, IF_TYPE_ETHERNET_CSMACD,
    IF_TYPE_IEEE80211, IF_TYPE_PROP_VIRTUAL, IF_TYPE_SOFTWARE_LOOPBACK, IF_TYPE_TUNNEL, IP_ADAPTER_ADDRESSES_LH,
    MIB_IF_ROW2,
};
use windows::Win32::NetworkManagement::Ndis::{IfOperStatusUp, NdisPhysicalMediumBluetooth, TUNNEL_TYPE_NONE};
use windows::Win32::Networking::NetworkListManager::{
    INetworkListManager, NLM_NETWORK_CATEGORY_DOMAIN_AUTHENTICATED, NLM_NETWORK_CATEGORY_PRIVATE,
    NLM_NETWORK_CATEGORY_PUBLIC, NetworkListManager,
};
use windows::Win32::Networking::WinSock::{AF_INET, AF_UNSPEC, IpDadStatePreferred, SOCKADDR_IN};
use windows::Win32::System::Com::{CLSCTX_ALL, COINIT_MULTITHREADED, CoCreateInstance, CoInitializeEx, CoUninitialize};
use windows::Win32::System::SystemInformation::{ComputerNamePhysicalDnsHostname, GetComputerNameExW};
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
#[derive(Default)]
pub struct Tailscale {
    last_serve: Option<ServeStatus>,
}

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
    fn serve_status(&mut self, tailnet_port: u16, local_port: u16) -> ServeStatus {
        match tailscale(&["serve", "status", "--json"]) {
            Some(s) => {
                let st = serve_status_from_json(&s, tailnet_port, local_port);
                self.last_serve = Some(st);
                st
            }
            None => self.last_serve.unwrap_or(ServeStatus::None),
        }
    }
    fn snapshot(&mut self, tailnet_port: u16, local_port: u16) -> NetSnapshot {
        let adapters = enumerate_adapters();
        let has_tailscale = adapters.iter().any(|a| {
            a.is_up
                && (a.friendly_name.to_ascii_lowercase().contains("tailscale")
                    || a.description.to_ascii_lowercase().contains("tailscale"))
        });
        let tailscale_serve = if has_tailscale {
            self.serve_status(tailnet_port, local_port)
        } else {
            self.last_serve = None;
            ServeStatus::None
        };
        NetSnapshot {
            adapters,
            mdns_hostname: dns_hostname(),
            tailscale_serve,
            legacy_tailscale_ip: None,
        }
    }
    fn register_mdns(&mut self, port: u16) -> Option<Box<dyn Send>> {
        MdnsGuard::register(port).map(|g| Box::new(g) as Box<dyn Send>)
    }
}

fn dns_hostname() -> Option<String> {
    let mut buf = [0u16; 256];
    let mut len = buf.len() as u32;
    // SAFETY: `buf` is a stack buffer of `len` u16s; `GetComputerNameExW` writes at most `len` chars + NUL.
    unsafe { GetComputerNameExW(ComputerNamePhysicalDnsHostname, Some(PWSTR(buf.as_mut_ptr())), &mut len).ok()? };
    let host = String::from_utf16_lossy(&buf[..len as usize]);
    (!host.is_empty()).then_some(host)
}

fn format_guid(g: &windows::core::GUID) -> String {
    format!(
        "{{{:08X}-{:04X}-{:04X}-{:02X}{:02X}-{:02X}{:02X}{:02X}{:02X}{:02X}{:02X}}}",
        g.data1, g.data2, g.data3, g.data4[0], g.data4[1], g.data4[2], g.data4[3], g.data4[4], g.data4[5], g.data4[6], g.data4[7]
    )
}

/// Queries `INetworkListManager` for adapter GUID -> `NetworkCategory`.
/// Returns an empty map if COM fails, which causes the policy to fail closed (`NetworkCategory::Unknown`).
fn adapter_categories() -> HashMap<String, NetworkCategory> {
    let mut map = HashMap::new();
    // SAFETY: COM is initialized and uninitialized on this thread; all returned interfaces are managed by `windows` smart pointers.
    unsafe {
        let com = CoInitializeEx(None, COINIT_MULTITHREADED);
        let init_ok = com.is_ok();
        if let Ok(nlm) = CoCreateInstance::<_, INetworkListManager>(&NetworkListManager, None, CLSCTX_ALL)
            && let Ok(conns) = nlm.GetNetworkConnections()
        {
            let mut arr = [None; 1];
            let mut fetched = 0u32;
            while conns.Next(&mut arr, Some(&mut fetched)).is_ok() && fetched == 1 {
                if let Some(conn) = arr[0].take()
                    && let Ok(guid) = conn.GetAdapterId()
                    && let Ok(net) = conn.GetNetwork()
                    && let Ok(cat) = net.GetCategory()
                {
                    let mapped = match cat {
                        c if c == NLM_NETWORK_CATEGORY_PRIVATE => NetworkCategory::Private,
                        c if c == NLM_NETWORK_CATEGORY_PUBLIC => NetworkCategory::Public,
                        c if c == NLM_NETWORK_CATEGORY_DOMAIN_AUTHENTICATED => NetworkCategory::Domain,
                        _ => NetworkCategory::Unknown,
                    };
                    map.insert(format_guid(&guid), mapped);
                }
            }
        }
        if init_ok {
            CoUninitialize();
        }
    }
    map
}

fn wide_to_string(ptr: PWSTR) -> String {
    if ptr.is_null() {
        return String::new();
    }
    // SAFETY: Windows guarantees NUL-terminated UTF-16 strings for adapter FriendlyName / Description.
    unsafe { ptr.to_string().unwrap_or_default() }
}

fn cstr_to_string(ptr: windows::core::PSTR) -> String {
    if ptr.is_null() {
        return String::new();
    }
    // SAFETY: Windows guarantees NUL-terminated ASCII GUID string for AdapterName.
    unsafe { ptr.to_string().unwrap_or_default() }
}

fn enumerate_adapters() -> Vec<AdapterInfo> {
    let categories = adapter_categories();
    let flags = GAA_FLAG_INCLUDE_PREFIX | GAA_FLAG_INCLUDE_GATEWAYS;
    let mut size = 64 * 1024u32;
    let mut buf = vec![0u8; size as usize];
    // SAFETY: `buf` is sized to `size`; reallocated if `ERROR_BUFFER_OVERFLOW` requests more.
    let mut ret = unsafe {
        GetAdaptersAddresses(AF_UNSPEC.0 as u32, flags, None, Some(buf.as_mut_ptr().cast()), &mut size)
    };
    if ret == ERROR_BUFFER_OVERFLOW.0 {
        buf.resize(size as usize, 0);
        ret = unsafe {
            GetAdaptersAddresses(AF_UNSPEC.0 as u32, flags, None, Some(buf.as_mut_ptr().cast()), &mut size)
        };
    }
    if ret != NO_ERROR.0 {
        return Vec::new();
    }

    let mut out = Vec::new();
    let mut cur = buf.as_ptr() as *const IP_ADAPTER_ADDRESSES_LH;
    // SAFETY: linked list nodes lie within `buf` populated by `GetAdaptersAddresses`.
    unsafe {
        while !cur.is_null() {
            let a = &*cur;
            let guid = cstr_to_string(a.AdapterName).to_ascii_uppercase();
            let category = categories.get(&guid).copied().unwrap_or(NetworkCategory::Unknown);
            let kind = match a.IfType {
                IF_TYPE_ETHERNET_CSMACD => AdapterKind::Ethernet,
                IF_TYPE_IEEE80211 => AdapterKind::Wifi,
                IF_TYPE_PROP_VIRTUAL => AdapterKind::PropVirtual,
                IF_TYPE_TUNNEL => AdapterKind::Tunnel,
                IF_TYPE_SOFTWARE_LOOPBACK => AdapterKind::Loopback,
                _ => AdapterKind::Other,
            };

            let mut row = MIB_IF_ROW2 { InterfaceLuid: a.Luid, ..Default::default() };
            let (hardware, connector_present, is_bluetooth) = if GetIfEntry2(&mut row) == NO_ERROR {
                let flags_byte = row.InterfaceAndOperStatusFlags._bitfield;
                let hw = (flags_byte & 0x01) != 0;
                let conn = (flags_byte & 0x04) != 0;
                (hw, conn, row.PhysicalMediumType == NdisPhysicalMediumBluetooth)
            } else {
                (false, false, false)
            };

            let mut ipv4s = Vec::new();
            let mut ua = a.FirstUnicastAddress;
            while !ua.is_null() {
                let u = &*ua;
                if u.DadState == IpDadStatePreferred && !u.Address.lpSockaddr.is_null() {
                    let sa = &*u.Address.lpSockaddr;
                    if sa.sa_family == AF_INET {
                        let sin = &*(u.Address.lpSockaddr as *const SOCKADDR_IN);
                        let ip = Ipv4Addr::from(u32::from_be(sin.sin_addr.S_un.S_addr));
                        if !ipv4s.contains(&ip) {
                            ipv4s.push(ip);
                        }
                    }
                }
                ua = u.Next;
            }

            let mac_len = (a.PhysicalAddressLength as usize).min(a.PhysicalAddress.len());
            out.push(AdapterInfo {
                if_index: a.Anonymous1.Anonymous.IfIndex,
                friendly_name: wide_to_string(a.FriendlyName),
                description: wide_to_string(a.Description),
                kind,
                is_up: a.OperStatus == IfOperStatusUp,
                hardware,
                connector_present,
                is_bluetooth,
                is_transition_tunnel: a.TunnelType != TUNNEL_TYPE_NONE,
                has_gateway: !a.FirstGatewayAddress.is_null(),
                metric: a.Ipv4Metric,
                mac: a.PhysicalAddress[..mac_len].to_vec(),
                category,
                ipv4s,
            });
            cur = a.Next;
        }
    }
    out
}

struct MdnsWaiter {
    status: Mutex<Option<u32>>,
    done: Condvar,
}

struct MdnsGuard {
    instance: *mut DNS_SERVICE_INSTANCE,
}

// SAFETY: `DNS_SERVICE_INSTANCE` is owned exclusively by `MdnsGuard` and only deregistered/freed on Drop.
unsafe impl Send for MdnsGuard {}

unsafe extern "system" fn mdns_callback(status: u32, ctx: *const std::ffi::c_void, inst: *const DNS_SERVICE_INSTANCE) {
    // SAFETY: `inst` is owned by the callback if non-null; `ctx` is an `Arc<MdnsWaiter>` leaked via `Arc::into_raw`.
    unsafe {
        if !inst.is_null() {
            DnsServiceFreeInstance(inst);
        }
        if !ctx.is_null() {
            let waiter = Arc::from_raw(ctx as *const MdnsWaiter);
            *waiter.status.lock().unwrap_or_else(|e| e.into_inner()) = Some(status);
            waiter.done.notify_all();
        }
    }
}

impl MdnsGuard {
    fn register(port: u16) -> Option<Self> {
        let host = dns_hostname()?;
        let fqdn: Vec<u16> = format!("{host}.local\0").encode_utf16().collect();
        let inst_name: Vec<u16> = format!("{host}._keygate._tcp.local\0").encode_utf16().collect();
        // SAFETY: `inst_name` and `fqdn` are NUL-terminated UTF-16 strings; `DnsServiceConstructInstance` copies them.
        unsafe {
            let instance = DnsServiceConstructInstance(
                PCWSTR(inst_name.as_ptr()),
                PCWSTR(fqdn.as_ptr()),
                None,
                None,
                port,
                0,
                0,
                0,
                std::ptr::null(),
                std::ptr::null(),
            );
            if instance.is_null() {
                return None;
            }
            let waiter = Arc::new(MdnsWaiter { status: Mutex::new(None), done: Condvar::new() });
            let ctx = Arc::into_raw(waiter.clone());
            let req = DNS_SERVICE_REGISTER_REQUEST {
                Version: DNS_QUERY_REQUEST_VERSION1.0,
                InterfaceIndex: 0,
                pServiceInstance: instance,
                pRegisterCompletionCallback: Some(mdns_callback),
                pQueryContext: ctx.cast_mut().cast(),
                hCredentials: HANDLE::default(),
                unicastEnabled: false.into(),
            };
            let mut cancel = DNS_SERVICE_CANCEL::default();
            let status = DnsServiceRegister(&req, Some(&mut cancel));
            if status == DNS_REQUEST_PENDING as u32 {
                let guard = waiter.status.lock().unwrap_or_else(|e| e.into_inner());
                let (guard, _) = waiter
                    .done
                    .wait_timeout_while(guard, Duration::from_secs(2), |s| s.is_none())
                    .unwrap_or_else(|e| e.into_inner());
                if matches!(*guard, Some(0) | None) {
                    Some(MdnsGuard { instance })
                } else {
                    DnsServiceFreeInstance(instance);
                    None
                }
            } else {
                // Callback will not run; reclaim the leaked Arc reference.
                drop(Arc::from_raw(ctx));
                DnsServiceFreeInstance(instance);
                None
            }
        }
    }
}

impl Drop for MdnsGuard {
    fn drop(&mut self) {
        // SAFETY: `self.instance` was created by `DnsServiceConstructInstance` and registered above.
        unsafe {
            let waiter = Arc::new(MdnsWaiter { status: Mutex::new(None), done: Condvar::new() });
            let ctx = Arc::into_raw(waiter.clone());
            let req = DNS_SERVICE_REGISTER_REQUEST {
                Version: DNS_QUERY_REQUEST_VERSION1.0,
                InterfaceIndex: 0,
                pServiceInstance: self.instance,
                pRegisterCompletionCallback: Some(mdns_callback),
                pQueryContext: ctx.cast_mut().cast(),
                hCredentials: HANDLE::default(),
                unicastEnabled: false.into(),
            };
            if DnsServiceDeRegister(&req, None) == DNS_REQUEST_PENDING as u32 {
                let guard = waiter.status.lock().unwrap_or_else(|e| e.into_inner());
                let _ = waiter.done.wait_timeout_while(guard, Duration::from_secs(1), |s| s.is_none());
            } else {
                drop(Arc::from_raw(ctx));
            }
            DnsServiceFreeInstance(self.instance);
        }
    }
}
