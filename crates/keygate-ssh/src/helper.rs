//! One session's helper: holds the session's key in memory and signs one proof for each process of the session that
//! connects. It reads nothing from them, so they cannot choose what is signed.

use std::ffi::OsString;
use std::fs::{self, File};
use std::io::Write;
use std::os::fd::{AsFd, BorrowedFd};
use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::time::{SystemTime, UNIX_EPOCH};

use p384::ecdsa::SigningKey;
use keygate_core::proof;
use zeroize::Zeroizing;

use crate::session::{self, Leader};
use crate::{place, sys};

/// The one session this process serves.
struct Own {
    leader: Leader,
    thread: Option<String>,
}

impl Own {
    /// Whether the process that connected may have a proof.
    fn admit(&self, pid: i32, uid: u32, pidfd: Option<BorrowedFd>) -> Result<(), &'static str> {
        if uid != sys::uid() {
            return Err("another user");
        }
        // This finds only the process itself or an ancestor, so it also shows that the caller descends from the leader.
        let found = session::leader(pid).map(|l| (l.pid, l.start));
        if found != Some((self.leader.pid, self.leader.start)) {
            return Err("not of this session");
        }
        if session::thread_of(pid).or_else(|| session::thread_of(self.leader.pid)) != self.thread {
            return Err("not of this thread");
        }
        // What was read above was about the caller only if it still runs: an ended process's pid can be used again.
        match pidfd.map(|fd| sys::readable([fd], 0)) {
            Some(Ok([false])) | None => Ok(()),
            _ => Err("the caller has ended"),
        }
    }
}

fn now() -> u64 {
    SystemTime::now().duration_since(UNIX_EPOCH).map_or(0, |d| d.as_secs())
}

fn serve(mut stream: UnixStream, own: &Own, key: &SigningKey) {
    let admitted = sys::peer(stream.as_fd()).and_then(|(pid, uid)| {
        let pidfd = sys::peer_pidfd(stream.as_fd())?;
        Ok(own.admit(pid, uid, pidfd.as_ref().map(AsFd::as_fd)))
    });
    let reply = match admitted {
        Ok(Ok(())) => {
            let mut nonce = [0; 16];
            let name = session::name(&own.leader, own.thread.as_deref());
            match getrandom::fill(&mut nonce).ok().and_then(|()| proof::encode(key, &name, nonce, now()).ok()) {
                Some(proof) => proof,
                None => "!could not sign".into(),
            }
        }
        Ok(Err(why)) => format!("!{why}"),
        Err(_) => "!cannot tell who is asking".into(),
    };
    // A few hundred bytes into an empty socket: this cannot block.
    let _ = stream.write_all(reply.as_bytes());
}

/// Takes the lock that says "there is a helper for this session". `None`: there is one.
fn lock(path: &Path) -> Option<File> {
    loop {
        let file = File::options()
            .write(true)
            .create(true)
            .truncate(false)
            .mode(0o600)
            .custom_flags(libc::O_NOFOLLOW)
            .open(path)
            .ok()?;
        file.try_lock().ok()?;
        // A helper that was leaving may have removed the file between our opening and locking it.
        if fs::metadata(path).is_ok_and(|now| file.metadata().is_ok_and(|mine| mine.ino() == now.ino())) {
            return Some(file);
        }
    }
}

/// Removes what helpers that were killed left behind: a lock nobody holds.
fn sweep(folder: &Path) {
    for entry in fs::read_dir(folder).into_iter().flatten().flatten() {
        let path = entry.path();
        if path.extension().is_some_and(|e| e == "lock")
            && let Some(_held) = lock(&path)
        {
            let _ = fs::remove_file(path.with_extension("sock"));
            let _ = fs::remove_file(path);
        }
    }
}

fn new_key() -> Option<Box<SigningKey>> {
    let mut seed = Zeroizing::new([0u8; 48]);
    let key = loop {
        getrandom::fill(seed.as_mut()).ok()?;
        if let Ok(sk) = SigningKey::from_slice(&*seed) {
            break Box::new(sk);
        }
    };
    sys::lock_memory(&*key);
    Some(key)
}

/// `args`: the runtime folder, the leader's pid and start time, and the thread if there is one.
pub fn run(args: &[OsString]) -> ExitCode {
    match start(args) {
        Some(()) => ExitCode::SUCCESS,
        None => ExitCode::FAILURE,
    }
}

fn start(args: &[OsString]) -> Option<()> {
    sys::close_inherited().ok()?;
    sys::detach().ok()?;
    sys::reset_signals();
    sys::harden().ok()?;
    sys::set_name(c"keygate-helper");

    let folder = PathBuf::from(args.first()?);
    place::private(&folder).ok()?;
    let number = |i: usize| args.get(i)?.to_str()?.parse::<u64>().ok();
    let pid = i32::try_from(number(1)?).ok()?;
    let start = number(2)?;
    let thread = args.get(3).map(|t| t.to_string_lossy().into_owned());
    let ended = sys::pidfd(pid).ok()?;
    // Read after the descriptor was made, so that both are about the same process.
    let stat = session::stat(pid).filter(|s| s.start == start)?;
    // The kind only decides the name; whether callers belong to it is found afresh for each.
    let leader = session::leader(stat.pid).filter(|l| l.pid == pid)?;
    let own = Own { leader, thread };

    let stem = place::stem(&own.leader, own.thread.as_deref());
    let lock_path = folder.join(format!("{stem}.lock"));
    let socket = folder.join(format!("{stem}.sock"));
    let _lock = lock(&lock_path)?;
    sweep(&folder);
    let key = new_key()?;
    let _ = fs::remove_file(&socket);
    let listener = UnixListener::bind(&socket).ok()?;
    loop {
        let [over, asked] = sys::readable([ended.as_fd(), listener.as_fd()], -1).ok()?;
        if over {
            break;
        }
        if asked && let Ok((stream, _)) = listener.accept() {
            serve(stream, &own, &key);
        }
    }
    // Still holding the lock, so these are ours to remove. Dropping the key wipes it.
    let _ = fs::remove_file(&socket);
    let _ = fs::remove_file(&lock_path);
    Some(())
}

#[cfg(test)]
mod tests {
    use std::path::PathBuf;
    use std::process::Command;

    use super::*;
    use crate::fake::{Kind, Session};

    /// The checks that real processes on one machine cannot be made to fail: another user, and a pid used again.
    #[test]
    fn who_is_admitted() {
        let dir = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join(format!("../../.work/t/h{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        let mut s = Session::start(&dir, Kind::Agent("claude"), &[]);
        let agent = s.run("echo $$").stdout.trim().parse().unwrap();
        let own = Own { leader: session::leader(agent).unwrap(), thread: None };
        let running = sys::pidfd(agent).unwrap();
        assert_eq!(own.admit(agent, sys::uid(), Some(running.as_fd())), Ok(()));
        assert_eq!(own.admit(agent, sys::uid(), None), Ok(()));
        assert_eq!(own.admit(agent, sys::uid() + 1, Some(running.as_fd())), Err("another user"));
        assert_eq!(own.admit(agent, 0, Some(running.as_fd())), Err("another user"));

        // As if the caller had ended and its pid now belonged to a process of the session.
        let mut gone = Command::new("true").spawn().unwrap();
        let ended = sys::pidfd(gone.id() as i32).unwrap();
        gone.wait().unwrap();
        assert_eq!(own.admit(agent, sys::uid(), Some(ended.as_fd())), Err("the caller has ended"));

        // The leader's pid with another start time is another process.
        let reused = Own { leader: Leader { start: own.leader.start + 1, ..own.leader }, thread: None };
        assert_eq!(reused.admit(agent, sys::uid(), None), Err("not of this session"));
        let _ = fs::remove_dir_all(&dir);
    }
}
