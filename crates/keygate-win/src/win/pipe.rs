//! The named pipe. Every instance is made at start and kept, so no other program can add one of its own, and their
//! number is the connection limit.

use std::io::{self, Read, Write};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::mpsc::Sender;
use std::sync::{Arc, Mutex};

use keygate_win::broker::Msg;
use keygate_win::client::{Client, Peer, serve};
use keygate_win::cmdline;
use windows::Wdk::System::Threading::{NtQueryInformationProcess, ProcessCommandLineInformation};
use windows::Win32::Foundation::{CloseHandle, ERROR_PIPE_CONNECTED, HANDLE, UNICODE_STRING};
use windows::Win32::Security::SECURITY_ATTRIBUTES;
use windows::Win32::Storage::FileSystem::{FILE_FLAG_FIRST_PIPE_INSTANCE, PIPE_ACCESS_DUPLEX, ReadFile, WriteFile};
use windows::Win32::System::Pipes::{
    ConnectNamedPipe, CreateNamedPipeW, DisconnectNamedPipe, GetNamedPipeClientProcessId, PIPE_READMODE_BYTE,
    PIPE_REJECT_REMOTE_CLIENTS, PIPE_TYPE_BYTE, PIPE_WAIT, PeekNamedPipe,
};
use windows::Win32::System::Threading::{OpenProcess, PROCESS_QUERY_LIMITED_INFORMATION};
use windows::core::{Error, PCWSTR};

use super::sys::{Descriptor, user_sid, wide};

/// Clients served at once; more wait or are told the pipe is busy.
const INSTANCES: u32 = 16;
const BUFFER: u32 = 64 * 1024;

/// A handle that is closed when dropped.
struct Handle(HANDLE);

// SAFETY: a kernel handle may be used from any thread; ownership moves with the value.
unsafe impl Send for Handle {}

impl Drop for Handle {
    fn drop(&mut self) {
        // SAFETY: the handle is ours and is closed once.
        let _ = unsafe { CloseHandle(self.0) };
    }
}

/// Creates the pipe and starts serving it. Fails if anything else already has the name.
pub fn start(name: &str, identities: Arc<Mutex<Vec<u8>>>, broker: Sender<Msg>) -> Result<(), String> {
    let path = wide(&format!(r"\\.\pipe\{name}"));
    let descriptor = user_sid()
        .and_then(|sid| Descriptor::new(&format!("D:P(A;;GA;;;{sid})")))
        .map_err(|e| format!("could not make the pipe's access list: {e}"))?;
    let attributes = SECURITY_ATTRIBUTES {
        nLength: size_of::<SECURITY_ATTRIBUTES>() as u32,
        lpSecurityDescriptor: descriptor.0.0,
        bInheritHandle: false.into(),
    };
    let mut instances = vec![];
    for n in 0..INSTANCES {
        let first = if n == 0 { FILE_FLAG_FIRST_PIPE_INSTANCE } else { Default::default() };
        // SAFETY: `path` is NUL-terminated, and `attributes` and the descriptor it points to live through the call.
        let handle = unsafe {
            CreateNamedPipeW(
                PCWSTR(path.as_ptr()),
                PIPE_ACCESS_DUPLEX | first,
                PIPE_TYPE_BYTE | PIPE_READMODE_BYTE | PIPE_WAIT | PIPE_REJECT_REMOTE_CLIENTS,
                INSTANCES,
                BUFFER,
                BUFFER,
                0,
                Some(&attributes),
            )
        };
        if handle.is_invalid() {
            return Err(format!("cannot serve pipe {name} (is another agent running?): {}", Error::from_thread()));
        }
        instances.push(Handle(handle));
    }
    let connections = Arc::new(AtomicU64::new(0));
    for instance in instances {
        let (identities, connections, broker) = (identities.clone(), connections.clone(), broker.clone());
        std::thread::spawn(move || run_instance(&instance, &identities, &connections, &broker));
    }
    Ok(())
}

fn run_instance(pipe: &Handle, identities: &Mutex<Vec<u8>>, connections: &AtomicU64, broker: &Sender<Msg>) {
    loop {
        // SAFETY: the handle is a pipe instance we own, used by this thread only, without overlapped I/O.
        let connected = match unsafe { ConnectNamedPipe(pipe.0, None) } {
            Ok(()) => true,
            // The client came between creation and this call.
            Err(e) => e.code() == ERROR_PIPE_CONNECTED.to_hresult(),
        };
        if connected {
            // The process handle is held to the end, so its ID cannot go to another process meanwhile.
            let process = client_process(pipe);
            let line = process.as_ref().and_then(command_line).unwrap_or_default();
            let client = Client {
                conn: connections.fetch_add(1, Ordering::Relaxed),
                tag: cmdline::tag(&line),
                command: if line.is_empty() { "(could not be read)".into() } else { cmdline::display(&line) },
            };
            serve(&mut Connected(pipe), &client, identities, broker);
        }
        // SAFETY: as above.
        let _ = unsafe { DisconnectNamedPipe(pipe.0) };
    }
}

fn client_process(pipe: &Handle) -> Option<Handle> {
    let mut pid = 0;
    // SAFETY: a connected pipe handle and a local to write to.
    unsafe { GetNamedPipeClientProcessId(pipe.0, &mut pid).ok()? };
    // SAFETY: only asks for the right to query limited information.
    unsafe { OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, false, pid).ok().map(Handle) }
}

/// The command line the process was started with, as it reports it itself. Needs no right to read its memory.
fn command_line(process: &Handle) -> Option<String> {
    // Room for the header and the longest command line Windows allows (32767 characters).
    let mut buffer = vec![0u64; 9000];
    let bytes = (buffer.len() * 8) as u32;
    let mut used = 0;
    // SAFETY: the buffer is aligned and `bytes` long. On success it starts with a UNICODE_STRING whose buffer points
    // into it; the pointer and length are checked against the buffer before they are read.
    unsafe {
        NtQueryInformationProcess(process.0, ProcessCommandLineInformation, buffer.as_mut_ptr().cast(), bytes, &mut used)
            .ok()
            .ok()?;
        let text = &*(buffer.as_ptr() as *const UNICODE_STRING);
        let start = text.Buffer.0 as usize;
        let length = usize::from(text.Length);
        let base = buffer.as_ptr() as usize;
        if start < base || start.checked_add(length).is_none_or(|end| end > base + bytes as usize) || !start.is_multiple_of(2) {
            return None;
        }
        Some(String::from_utf16_lossy(std::slice::from_raw_parts(text.Buffer.0, length / 2)))
    }
}

/// The instance while a client is on it.
struct Connected<'a>(&'a Handle);

impl Read for Connected<'_> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        let mut read = 0;
        // SAFETY: the slice gives the pointer and length; no overlapped structure, so the call completes before return.
        unsafe { ReadFile(self.0.0, Some(buf), Some(&mut read), None) }.map_err(io::Error::other)?;
        Ok(read as usize)
    }
}

impl Write for Connected<'_> {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        let mut written = 0;
        // SAFETY: as for reading.
        unsafe { WriteFile(self.0.0, Some(buf), Some(&mut written), None) }.map_err(io::Error::other)?;
        Ok(written as usize)
    }
    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

impl Peer for Connected<'_> {
    fn alive(&mut self) -> bool {
        // SAFETY: nothing is read; the call fails once the client has closed its end.
        unsafe { PeekNamedPipe(self.0.0, None, 0, None, None, None) }.is_ok()
    }
}
