//! Starts keygate-bridge.exe from this program's own folder. It gets its two ends of two anonymous pipes and nothing
//! else of keygate's, so no other program can stand between them, and a job object ends it when keygate ends, however.

use std::fs::File;
use std::io;
use std::os::windows::io::{AsRawHandle, FromRawHandle, OwnedHandle};
use std::path::PathBuf;
use std::time::Duration;

use keygate_host::ui_runner::{UiChild, UiSpawn};
use keygate_win::bridge::{Child, Spawn};
use windows::Win32::Foundation::{HANDLE, HANDLE_FLAG_INHERIT, SetHandleInformation};
use windows::Win32::System::JobObjects::{
    CreateJobObjectW, JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE, JOBOBJECT_EXTENDED_LIMIT_INFORMATION,
    JobObjectExtendedLimitInformation, SetInformationJobObject,
};
use windows::Win32::System::Threading::{
    CREATE_NO_WINDOW, CreateProcessW, DeleteProcThreadAttributeList, EXTENDED_STARTUPINFO_PRESENT,
    InitializeProcThreadAttributeList, LPPROC_THREAD_ATTRIBUTE_LIST, PROC_THREAD_ATTRIBUTE_HANDLE_LIST,
    PROC_THREAD_ATTRIBUTE_JOB_LIST, PROCESS_INFORMATION, STARTF_USESTDHANDLES, STARTUPINFOEXW, UpdateProcThreadAttribute,
    WaitForSingleObject,
};
use windows::core::{PCWSTR, PWSTR};

use super::sys::wide;

pub struct Bridge(pub PathBuf);

impl Bridge {
    pub fn beside_this_program() -> io::Result<Bridge> {
        Ok(Bridge(std::env::current_exe()?.with_file_name("keygate-bridge.exe")))
    }
}

impl Spawn for Bridge {
    fn spawn(&mut self) -> io::Result<Child> {
        let (input, output, job, _process) = spawn_in_job(&self.0, None)?;
        // The job is all there is to keep: closing it ends the process.
        Ok(Child { input: Box::new(input), output: Box::new(output), kill: Box::new(move || drop(job)) })
    }
}

/// Spawns `keygate-ui.exe` located beside this program with hardened inherited pipes and a kill-on-close job object.
pub struct UiBinary(pub PathBuf);

impl UiBinary {
    pub fn beside_this_program() -> io::Result<UiBinary> {
        let path = std::env::current_exe()?.with_file_name("keygate-ui.exe");
        if path.is_file() {
            Ok(UiBinary(path))
        } else {
            Err(io::Error::new(io::ErrorKind::NotFound, format!("keygate-ui.exe not found at {}", path.display())))
        }
    }
}

impl UiSpawn for UiBinary {
    fn spawn(&mut self) -> io::Result<UiChild> {
        let args = format!("--parent-pid {}", std::process::id());
        let (input, output, job, process) = spawn_in_job(&self.0, Some(&args))?;
        let reap = Box::new(move |grace: Duration| {
            let grace_ms = grace.as_millis().min(u32::MAX as u128) as u32;
            if grace_ms > 0 {
                // SAFETY: `process` is a valid owned process handle.
                unsafe { WaitForSingleObject(handle(&process), grace_ms) };
            }
            drop(job);
            drop(process);
        });
        Ok(UiChild { input: Box::new(input), output: Box::new(output), reap })
    }
}

fn spawn_in_job(
    program: &std::path::Path,
    args: Option<&str>,
) -> io::Result<(io::PipeWriter, io::PipeReader, OwnedHandle, OwnedHandle)> {
    super::harden::with_child_dacl(|| {
        let (stdin, input) = io::pipe()?;
        let (output, stdout) = io::pipe()?;
        let nothing = File::options().write(true).open("NUL")?;
        let theirs = [handle(&stdin), handle(&stdout), handle(&nothing)];
        for end in theirs {
            // SAFETY: a handle that is open for as long as `theirs` is used.
            unsafe { SetHandleInformation(end, HANDLE_FLAG_INHERIT.0, HANDLE_FLAG_INHERIT) }?;
        }
        let job = job()?;
        let process = start(program, args, theirs, handle(&job))?;
        Ok((input, output, job, process))
    })
}

fn handle(of: &impl AsRawHandle) -> HANDLE {
    HANDLE(of.as_raw_handle())
}

fn job() -> io::Result<OwnedHandle> {
    // SAFETY: no name and no security descriptor; the handle is owned from here on.
    let job = unsafe { OwnedHandle::from_raw_handle(CreateJobObjectW(None, None)?.0) };
    let mut limits = JOBOBJECT_EXTENDED_LIMIT_INFORMATION::default();
    limits.BasicLimitInformation.LimitFlags = JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE;
    // SAFETY: the structure of this class, with its size.
    unsafe {
        SetInformationJobObject(
            handle(&job),
            JobObjectExtendedLimitInformation,
            (&raw const limits).cast(),
            size_of_val(&limits) as u32,
        )
    }?;
    Ok(job)
}

/// The process inherits exactly `std` (its stdin, stdout and stderr), and is in `job` from its first instruction.
fn start(program: &std::path::Path, args: Option<&str>, std: [HANDLE; 3], job: HANDLE) -> io::Result<OwnedHandle> {
    let mut size = 0;
    // SAFETY: asks for the size only, which it reports with an error.
    let _ = unsafe { InitializeProcThreadAttributeList(None, 2, None, &mut size) };
    // Of u64, so that it is aligned.
    let mut memory = vec![0u64; size.div_ceil(8)];
    let attributes = LPPROC_THREAD_ATTRIBUTE_LIST(memory.as_mut_ptr().cast());
    // SAFETY: the memory is as large as was asked for.
    unsafe { InitializeProcThreadAttributeList(Some(attributes), 2, None, &mut size) }?;
    let jobs = [job];
    let set = |attribute: u32, value: &[HANDLE]| {
        // SAFETY: the values live until the list is deleted, and their size is given.
        unsafe {
            UpdateProcThreadAttribute(
                attributes,
                0,
                attribute as usize,
                Some(value.as_ptr().cast()),
                size_of_val(value),
                None,
                None,
            )
        }
    };
    let started =
        set(PROC_THREAD_ATTRIBUTE_HANDLE_LIST, &std).and_then(|()| set(PROC_THREAD_ATTRIBUTE_JOB_LIST, &jobs)).and_then(|()| {
            let mut info = STARTUPINFOEXW { lpAttributeList: attributes, ..Default::default() };
            info.StartupInfo.cb = size_of::<STARTUPINFOEXW>() as u32;
            info.StartupInfo.dwFlags = STARTF_USESTDHANDLES;
            [info.StartupInfo.hStdInput, info.StartupInfo.hStdOutput, info.StartupInfo.hStdError] = std;
            let path = wide(&program.to_string_lossy());
            let cmd = match args {
                Some(extra) => format!("\"{}\" {extra}", program.to_string_lossy()),
                None => format!("\"{}\"", program.to_string_lossy()),
            };
            let mut line = wide(&cmd);
            let folder = program.parent().map(|p| wide(&p.to_string_lossy()));
            let mut process = PROCESS_INFORMATION::default();
            // SAFETY: the strings are NUL-terminated and, like the structures, live through the call; `info` says by
            // its size that it is the extended one.
            unsafe {
                CreateProcessW(
                    PCWSTR(path.as_ptr()),
                    Some(PWSTR(line.as_mut_ptr())),
                    None,
                    None,
                    true,
                    EXTENDED_STARTUPINFO_PRESENT | CREATE_NO_WINDOW,
                    None,
                    folder.as_ref().map_or(PCWSTR::null(), |f| PCWSTR(f.as_ptr())),
                    &info.StartupInfo,
                    &mut process,
                )
            }?;
            // SAFETY: two new handles that nothing else owns.
            let (proc_handle, thread_handle) =
                unsafe { (OwnedHandle::from_raw_handle(process.hProcess.0), OwnedHandle::from_raw_handle(process.hThread.0)) };
            drop(thread_handle);
            Ok(proc_handle)
        });
    // SAFETY: the list was initialized above and is not used after this.
    unsafe { DeleteProcThreadAttributeList(attributes) };
    Ok(started?)
}
