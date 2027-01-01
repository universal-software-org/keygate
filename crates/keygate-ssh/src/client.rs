//! Asks the session's helper for a proof, and starts the helper if there is none.

use std::io::{ErrorKind, Read};
use std::os::unix::net::UnixStream;
use std::os::unix::process::CommandExt;
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

use keygate_core::proof::MAX_TAG_LEN;

use crate::{place, session};

/// How long a helper is given to appear before another is started.
const PATIENCE: Duration = Duration::from_millis(200);

/// Blocks for as long as it takes: the caller sets the time limit.
pub fn proof() -> Result<String, String> {
    let me = std::process::id() as i32;
    let leader = session::leader(me).ok_or("no agent and no terminal session")?;
    let thread = session::thread_of(me).or_else(|| session::thread_of(leader.pid));
    let folder = place::folder()?;
    let socket = folder.join(format!("{}.sock", place::stem(&leader, thread.as_deref())));
    let mut started: Option<Instant> = None;
    loop {
        match UnixStream::connect(&socket) {
            Ok(helper) => return read(helper),
            Err(e) if matches!(e.kind(), ErrorKind::NotFound | ErrorKind::ConnectionRefused) => {}
            Err(e) => return Err(format!("cannot reach the helper: {e}")),
        }
        if started.is_none_or(|at| at.elapsed() > PATIENCE) {
            started = Some(Instant::now());
            // The first process of the helper ends at once; the helper itself is not our child.
            Command::new("/proc/self/exe")
                .arg0("keygate-ssh")
                .arg("helper")
                .arg(&folder)
                .args([leader.pid.to_string(), leader.start.to_string()])
                .args(&thread)
                .env_clear()
                .current_dir("/")
                .stdin(Stdio::null())
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .status()
                .map_err(|e| format!("cannot start the helper: {e}"))?;
        }
        std::thread::sleep(Duration::from_millis(1));
    }
}

/// The reply is the proof, or `!` and why not. Nothing that does not look like a proof goes onto a command line.
fn read(helper: UnixStream) -> Result<String, String> {
    let mut reply = String::new();
    helper.take(MAX_TAG_LEN as u64 + 1).read_to_string(&mut reply).map_err(|e| format!("no reply from the helper: {e}"))?;
    if let Some(why) = reply.strip_prefix('!') {
        return Err(format!("the helper refused: {why}"));
    }
    let shaped = reply.starts_with("kg2.")
        && reply.len() <= MAX_TAG_LEN
        && reply.chars().all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.'));
    if shaped { Ok(reply) } else { Err("the helper's reply is not a proof".into()) }
}
