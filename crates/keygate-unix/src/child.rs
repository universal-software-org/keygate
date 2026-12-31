//! Spawns `keygate-bridge` beside this executable over anonymous stdin/stdout pipes.

use std::io;
use std::path::{Path, PathBuf};
use std::process::{ChildStdin, ChildStdout, Command, Stdio};

use keygate_host::bridge::{Child, Spawn};

pub struct Bridge(pub PathBuf);

impl Bridge {
    pub fn beside_this_program() -> io::Result<Bridge> {
        Ok(Bridge(std::env::current_exe()?.with_file_name("keygate-bridge")))
    }
}

pub(crate) type PipedChild = (ChildStdin, ChildStdout, Box<dyn FnOnce() + Send>);

/// Spawns `program` with piped stdin/stdout and `PR_SET_PDEATHSIG(SIGTERM)` on Linux.
pub(crate) fn spawn_piped_child(program: &Path, stderr: Stdio) -> io::Result<(ChildStdin, ChildStdout, std::process::Child)> {
    let mut cmd = Command::new(program);
    cmd.stdin(Stdio::piped()).stdout(Stdio::piped()).stderr(stderr);
    #[cfg(target_os = "linux")]
    {
        use std::os::unix::process::CommandExt;
        let parent_pid = std::process::id();
        // SAFETY: `set_pdeathsig_term` and `getppid` are async-signal-safe syscalls.
        unsafe {
            cmd.pre_exec(move || {
                crate::sys::set_pdeathsig_term()?;
                if libc::getppid() as u32 != parent_pid {
                    return Err(io::Error::new(io::ErrorKind::BrokenPipe, "parent exited"));
                }
                Ok(())
            });
        }
    }
    let mut child = cmd.spawn()?;
    let input = child.stdin.take().ok_or_else(|| io::Error::other("missing child stdin"))?;
    let output = child.stdout.take().ok_or_else(|| io::Error::other("missing child stdout"))?;
    Ok((input, output, child))
}

/// Spawns `program` with piped stdin/stdout and returns a closure that kills and reaps it.
pub(crate) fn spawn_piped(program: &Path, stderr: Stdio) -> io::Result<PipedChild> {
    let (input, output, mut child) = spawn_piped_child(program, stderr)?;
    let kill = Box::new(move || {
        let _ = child.kill();
        let _ = child.wait();
    });
    Ok((input, output, kill))
}

impl Spawn for Bridge {
    fn spawn(&mut self) -> io::Result<Child> {
        let (input, output, kill) = spawn_piped(&self.0, Stdio::null())?;
        Ok(Child { input: Box::new(input), output: Box::new(output), kill })
    }
}
