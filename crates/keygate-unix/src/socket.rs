//! Unix domain socket SSH agent server: private `0o700` folder, `0o600` socket, peer UID enforcement,
//! connection limit, and native session identification.

use std::fs;
use std::io::{self, ErrorKind, Read, Write};
use std::os::fd::AsFd;
use std::os::unix::fs::{DirBuilderExt, MetadataExt, PermissionsExt};
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::mpsc::Sender;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use keygate_host::broker::Msg;
use keygate_host::client::{Client, Peer, serve};

use crate::session::SessionStore;
use crate::sys;

/// Maximum concurrent client connections (matches Windows named pipe limit).
pub const MAX_CONNECTIONS: usize = 16;

/// Verifies `dir` is a real directory (not a symlink) owned by this user with `0o700` permissions.
pub fn ensure_private_dir(dir: &Path) -> io::Result<()> {
    match fs::DirBuilder::new().recursive(true).mode(0o700).create(dir) {
        Ok(()) => {}
        Err(e) if e.kind() == ErrorKind::AlreadyExists => {}
        Err(e) => return Err(e),
    }
    let meta = fs::symlink_metadata(dir)?;
    if !meta.is_dir() || meta.uid() != sys::uid() || (meta.mode() & 0o077) != 0 {
        return Err(io::Error::new(ErrorKind::PermissionDenied, format!("{} is not a private 0700 folder", dir.display())));
    }
    Ok(())
}

struct UnixPeer(UnixStream);

impl Read for UnixPeer {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        self.0.read(buf)
    }
}

impl Write for UnixPeer {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        self.0.write(buf)
    }
    fn flush(&mut self) -> io::Result<()> {
        self.0.flush()
    }
}

impl Peer for UnixPeer {
    fn alive(&mut self) -> bool {
        sys::socket_alive(self.0.as_fd())
    }
}

struct Slot(Arc<AtomicUsize>);

impl Drop for Slot {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Ordering::AcqRel);
    }
}

/// Running Unix socket agent server. Dropping it stops accepting and removes the socket file.
pub struct Server {
    path: PathBuf,
    stop: Arc<AtomicBool>,
}

impl Server {
    pub fn start(
        dir: &Path,
        socket_name: &str,
        identities: Arc<Mutex<Vec<u8>>>,
        broker: Sender<Msg>,
        sessions: Arc<SessionStore>,
    ) -> io::Result<Server> {
        ensure_private_dir(dir)?;
        let path = dir.join(socket_name);
        if path.symlink_metadata().is_ok() {
            fs::remove_file(&path)?;
        }
        let listener = UnixListener::bind(&path)?;
        fs::set_permissions(&path, fs::Permissions::from_mode(0o600))?;
        listener.set_nonblocking(true)?;

        let stop = Arc::new(AtomicBool::new(false));
        let stop_loop = stop.clone();
        let active = Arc::new(AtomicUsize::new(0));
        let connections = Arc::new(AtomicU64::new(0));

        std::thread::spawn(move || {
            while !stop_loop.load(Ordering::Acquire) {
                match listener.accept() {
                    Ok((stream, _)) => {
                        if active.fetch_add(1, Ordering::AcqRel) >= MAX_CONNECTIONS {
                            active.fetch_sub(1, Ordering::AcqRel);
                            continue;
                        }
                        let slot = Slot(active.clone());
                        let (identities, broker, sessions, conn) =
                            (identities.clone(), broker.clone(), sessions.clone(), connections.fetch_add(1, Ordering::Relaxed));
                        std::thread::spawn(move || {
                            let _slot = slot;
                            handle(stream, conn, &identities, &broker, &sessions);
                        });
                    }
                    Err(e) if e.kind() == ErrorKind::WouldBlock => {
                        std::thread::sleep(Duration::from_millis(10));
                    }
                    Err(_) => break,
                }
            }
        });

        Ok(Server { path, stop })
    }

    pub fn path(&self) -> &Path {
        &self.path
    }
}

impl Drop for Server {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Release);
        let _ = fs::remove_file(&self.path);
    }
}

fn handle(stream: UnixStream, conn: u64, identities: &Mutex<Vec<u8>>, broker: &Sender<Msg>, sessions: &SessionStore) {
    let _ = stream.set_nonblocking(false);
    let Ok((pid, uid)) = sys::peer(stream.as_fd()) else { return };
    if uid != sys::uid() {
        return;
    }
    let pidfd = sys::peer_pidfd(stream.as_fd()).ok().flatten();
    let (tag, command) = sessions.identify(pid, uid, pidfd.as_ref().map(AsFd::as_fd));
    drop(pidfd);
    let client = Client { conn, tag, command };
    serve(&mut UnixPeer(stream), &client, identities, broker);
}
