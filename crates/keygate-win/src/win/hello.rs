//! Windows Hello: a TPM-held RSA key whose signatures need a fingerprint or PIN. The signature is deterministic
//! (PKCS#1 v1.5), so the signature of a file's challenge is the secret that opens it.

use std::sync::{Arc, Condvar, Mutex};
use std::time::{Duration, Instant};

use keygate_win::broker::{Hello, HelloDone, HelloError, HelloRequest, HelloResult};
use windows::Security::Credentials::{KeyCredentialCreationOption, KeyCredentialManager, KeyCredentialStatus};
use windows::Storage::Streams::{DataWriter, IBuffer};
use windows::Win32::Foundation::{HWND, LPARAM, WPARAM};
use windows::Win32::System::WinRT::IBufferByteAccess;
use windows::Win32::UI::WindowsAndMessaging::{
    EnumWindows, GetClassNameW, IsWindowVisible, PostMessageW, SC_CLOSE, WM_SYSCOMMAND,
};
use windows::core::{BOOL, HSTRING, Interface};
use windows_future::IAsyncInfo;
use zeroize::{Zeroize, Zeroizing};

use super::sys::session_locked;

/// The one credential that protects the keys.
pub const CREDENTIAL: &str = "keygate";
/// How long cancelling waits for the request to end, and how often it tries to close the prompt meanwhile.
const CANCEL_WAIT: Duration = Duration::from_secs(3);
const CLOSE_EVERY: Duration = Duration::from_millis(150);

// SAFETY: called by EnumWindows with the pointer that `prompts` passes, which is only used during that call.
unsafe extern "system" fn collect(window: HWND, found: LPARAM) -> BOOL {
    let mut class = [0u16; 64];
    // SAFETY: a local buffer, and the vector that `prompts` lends for this call.
    unsafe {
        let length = GetClassNameW(window, &mut class) as usize;
        if String::from_utf16_lossy(&class[..length]) == "Credential Dialog Xaml Host" && IsWindowVisible(window).as_bool() {
            (*(found.0 as *mut Vec<isize>)).push(window.0 as isize);
        }
    }
    true.into()
}

/// The Hello prompts on screen, whoever asked for them.
pub fn prompts() -> Vec<isize> {
    let mut found: Vec<isize> = vec![];
    // SAFETY: the callback runs only during this call, while `found` lives.
    let _ = unsafe { EnumWindows(Some(collect), LPARAM(&raw mut found as isize)) };
    found
}

/// Closes a Hello prompt as its X button would. `IAsyncInfo::Cancel` leaves it open and WM_CLOSE is refused (both tried
/// on Windows 11 build 26300, 2026-12-24).
fn close_prompt(window: isize) {
    // SAFETY: posting a message is safe also to a window that has gone.
    let _ = unsafe { PostMessageW(Some(HWND(window as *mut _)), WM_SYSCOMMAND, WPARAM(SC_CLOSE as usize), LPARAM(0)) };
}

/// The async operation, kept so that another thread can cancel it.
struct Operation(IAsyncInfo);

// SAFETY: WinRT async operations are agile: `Cancel` may be called from any thread, which is all that is done with it.
unsafe impl Send for Operation {}

#[derive(Default)]
struct State {
    cancelled: bool,
    over: bool,
    /// The operation whose prompt is up.
    operation: Option<Operation>,
    /// Prompts that were there before ours, which are not ours to close.
    others: Vec<isize>,
}

#[derive(Clone, Default)]
struct Request(Arc<(Mutex<State>, Condvar)>);

impl Request {
    fn state(&self) -> std::sync::MutexGuard<'_, State> {
        self.0.0.lock().unwrap_or_else(|e| e.into_inner())
    }

    /// Records the operation that shows the prompt, unless the request was cancelled before it started.
    fn begin<T: Interface>(&self, start: impl FnOnce() -> windows::core::Result<T>) -> Result<T, HelloError> {
        let mut state = self.state();
        if state.cancelled {
            return Err(HelloError::Cancelled);
        }
        state.others = prompts();
        let operation = start().map_err(|_| HelloError::Failed)?;
        state.operation = operation.cast().ok().map(Operation);
        Ok(operation)
    }

    fn end(&self) {
        self.state().over = true;
        self.0.1.notify_all();
    }
}

impl HelloRequest for Request {
    fn cancel(&self) {
        let mut state = self.state();
        state.cancelled = true;
        if let Some(operation) = &state.operation {
            let _ = operation.0.Cancel();
        }
        let started = Instant::now();
        // The prompt may not be up yet, so look again until the request is over.
        while !state.over && started.elapsed() < CANCEL_WAIT {
            if state.operation.is_some() {
                prompts().into_iter().filter(|p| !state.others.contains(p)).for_each(close_prompt);
            }
            state = self.0.1.wait_timeout(state, CLOSE_EVERY).unwrap_or_else(|e| e.into_inner()).0;
        }
    }
}

/// The latest request, so that leaving can close its prompt.
static ACTIVE: Mutex<Option<Request>> = Mutex::new(None);

/// Closes the prompt of a command's outstanding request. The agent's own requests are cancelled by the broker.
pub fn cancel_active() {
    let active = ACTIVE.lock().unwrap_or_else(|e| e.into_inner()).clone();
    if let Some(request) = active.filter(|r| !r.state().over) {
        request.clone().cancel();
    }
}

/// Runs `work` on its own thread as a request that can be cancelled.
fn request<T: Send + 'static>(
    work: impl FnOnce(&Request) -> Result<T, HelloError> + Send + 'static,
    done: impl FnOnce(Result<T, HelloError>) + Send + 'static,
) -> Request {
    let request = Request::default();
    let mine = request.clone();
    *ACTIVE.lock().unwrap_or_else(|e| e.into_inner()) = Some(request.clone());
    std::thread::spawn(move || {
        let result = work(&mine);
        let cancelled = mine.state().cancelled;
        mine.end();
        done(if cancelled { Err(HelloError::Cancelled) } else { result });
    });
    request
}

fn open(name: &HSTRING) -> Result<(KeyCredentialStatus, Option<windows::Security::Credentials::KeyCredential>), HelloError> {
    let result = KeyCredentialManager::OpenAsync(name).and_then(|o| o.join()).map_err(|_| HelloError::Failed)?;
    let status = result.Status().map_err(|_| HelloError::Failed)?;
    Ok((status, result.Credential().ok()))
}

/// Copies the signature out and wipes the system's copy.
fn take(buffer: &IBuffer) -> windows::core::Result<Zeroizing<Vec<u8>>> {
    let length = buffer.Length()? as usize;
    if length == 0 {
        return Ok(Zeroizing::new(Vec::new()));
    }
    let access: IBufferByteAccess = buffer.cast()?;
    // SAFETY: the buffer holds `length` bytes at this address for as long as `buffer` lives, and nothing else reads it
    // while we do.
    unsafe {
        let ptr = access.Buffer()?;
        if ptr.is_null() {
            return Ok(Zeroizing::new(Vec::new()));
        }
        let bytes = std::slice::from_raw_parts_mut(ptr, length);
        let copy = Zeroizing::new(bytes.to_vec());
        bytes.zeroize();
        Ok(copy)
    }
}

fn signature(name: &HSTRING, message: &[u8], request: &Request) -> HelloResult {
    let (status, credential) = open(name)?;
    let Some(credential) = credential.filter(|_| status == KeyCredentialStatus::Success) else {
        return Err(HelloError::Failed);
    };
    let challenge = DataWriter::new()
        .and_then(|writer| {
            writer.WriteBytes(message)?;
            writer.DetachBuffer()
        })
        .map_err(|_| HelloError::Failed)?;
    let operation = request.begin(|| credential.RequestSignAsync(&challenge))?;
    let result = operation.join().map_err(|_| HelloError::Cancelled)?;
    if result.Status().map_err(|_| HelloError::Failed)? != KeyCredentialStatus::Success {
        return Err(HelloError::Cancelled);
    }
    result.Result().and_then(|buffer| take(&buffer)).map_err(|_| HelloError::Failed)
}

/// Makes the credential. Fails if there is one.
fn make(name: &HSTRING, request: &Request) -> Result<(), HelloError> {
    let operation =
        request.begin(|| KeyCredentialManager::RequestCreateAsync(name, KeyCredentialCreationOption::FailIfExists))?;
    match operation.join().map_err(|_| HelloError::Cancelled)?.Status() {
        Ok(KeyCredentialStatus::Success) => Ok(()),
        _ => Err(HelloError::Cancelled),
    }
}

pub struct WindowsHello {
    name: HSTRING,
}

impl WindowsHello {
    pub fn new(name: &str) -> WindowsHello {
        WindowsHello { name: name.into() }
    }

    /// Makes the credential if there is none, and never replaces one.
    pub fn create(&self, wait: Duration) -> Result<(), String> {
        match open(&self.name) {
            Ok((KeyCredentialStatus::Success, _)) => return Ok(()),
            Ok((KeyCredentialStatus::NotFound, _)) => {}
            _ => return Err("Windows Hello is not available".into()),
        }
        let (sender, receiver) = std::sync::mpsc::channel();
        let name = self.name.clone();
        let request = request(
            move |request| make(&name, request),
            move |result| {
                let _ = sender.send(result);
            },
        );
        let started = Instant::now();
        loop {
            match receiver.recv_timeout(Duration::from_millis(200)) {
                Ok(Ok(())) => return Ok(()),
                Ok(Err(_)) => return Err("the Windows Hello credential was not made".into()),
                // Hello's prompt hangs on a locked screen.
                Err(_) if session_locked() || started.elapsed() >= wait => {
                    request.cancel();
                    return Err("Windows Hello was not answered in time, or the screen locked".into());
                }
                Err(_) => {}
            }
        }
    }

    pub fn delete(&self) -> windows::core::Result<()> {
        KeyCredentialManager::DeleteAsync(&self.name)?.join()
    }
}

impl Hello for WindowsHello {
    fn sign(&self, message: Vec<u8>, done: HelloDone) -> Box<dyn HelloRequest> {
        let name = self.name.clone();
        Box::new(request(move |r| signature(&name, &message, r), done))
    }

    fn sign_new(&self, message: Vec<u8>, done: HelloDone) -> Box<dyn HelloRequest> {
        let name = self.name.clone();
        let work = move |r: &Request| {
            if open(&name)?.0 == KeyCredentialStatus::NotFound {
                make(&name, r)?;
            }
            signature(&name, &message, r)
        };
        Box::new(request(work, done))
    }
}
