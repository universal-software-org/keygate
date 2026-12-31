//! The only unsafe code: thin wrappers around system calls.

use std::ffi::{CString, OsStr, OsString};
use std::io;
use std::os::fd::{AsRawFd, BorrowedFd, FromRawFd, OwnedFd};
use std::os::unix::ffi::OsStrExt;
use std::sync::atomic::{AtomicBool, Ordering};

/// `linux/socket.h`; kernel 6.5 and later.
const SO_PEERPIDFD: libc::c_int = 77;

static SIGPIPE_WAS_IGNORED: AtomicBool = AtomicBool::new(false);

/// Rust's runtime ignores SIGPIPE before `main`, so the caller's setting has to be read before that.
extern "C" fn remember_sigpipe() {
    // SAFETY: a zeroed sigaction is a valid place for the old action, and a null new action changes nothing.
    let ignored = unsafe {
        let mut old: libc::sigaction = std::mem::zeroed();
        libc::sigaction(libc::SIGPIPE, std::ptr::null(), &mut old) == 0 && old.sa_sigaction == libc::SIG_IGN
    };
    SIGPIPE_WAS_IGNORED.store(ignored, Ordering::Relaxed);
}

#[used]
// SAFETY: the entry is a function that uses nothing that needs Rust's runtime to be set up.
#[unsafe(link_section = ".init_array")]
static REMEMBER_SIGPIPE: extern "C" fn() = remember_sigpipe;

fn check(result: libc::c_long) -> io::Result<libc::c_long> {
    if result < 0 { Err(io::Error::last_os_error()) } else { Ok(result) }
}

/// Redirects stdin to `/dev/null` when stdin is a terminal, preventing WSL2 ConPTY hangs on headless PTYs.
pub fn detach_tty_stdin() {
    // SAFETY: `isatty`, `open`, `dup2`, and `close` take scalar fds and a static NUL-terminated path.
    unsafe {
        if libc::isatty(libc::STDIN_FILENO) != 1 {
            return;
        }
        let fd = libc::open(c"/dev/null".as_ptr(), libc::O_RDONLY);
        if fd >= 0 {
            let _ = libc::dup2(fd, libc::STDIN_FILENO);
            if fd != libc::STDIN_FILENO {
                libc::close(fd);
            }
        }
    }
}

/// Replaces this process with `program`, leaving the environment, descriptors, folder and signal settings as they came.
/// Returns only on failure.
pub fn exec(program: &OsStr, args: &[OsString]) -> io::Error {
    let text = |s: &OsStr| CString::new(s.as_bytes()).map_err(|_| io::Error::other("a zero byte in an argument"));
    let (program, args) = match (text(program), args.iter().map(|a| text(a)).collect::<io::Result<Vec<_>>>()) {
        (Ok(program), Ok(args)) => (program, args),
        (Err(e), _) | (_, Err(e)) => return e,
    };
    let mut pointers: Vec<*const libc::c_char> = args.iter().map(|a| a.as_ptr()).collect();
    pointers.push(std::ptr::null());
    let pipe = if SIGPIPE_WAS_IGNORED.load(Ordering::Relaxed) { libc::SIG_IGN } else { libc::SIG_DFL };
    // SAFETY: both strings and the null-terminated array live until `execv` returns, which it does only on failure.
    unsafe {
        libc::signal(libc::SIGPIPE, pipe);
        libc::execv(program.as_ptr(), pointers.as_ptr());
    }
    io::Error::last_os_error()
}

/// Closes every descriptor but stdin, stdout and stderr, so that nothing of the caller's stays open here.
pub fn close_inherited() -> io::Result<()> {
    // SAFETY: called before this process has opened anything, so no descriptor closed here has an owner.
    check(unsafe { libc::syscall(libc::SYS_close_range, 3, u32::MAX, 0) }).map(drop)
}

/// Carries on in a child with a session of its own, while this process ends, so that the caller has nothing to wait for
/// or to reap. Only for a program with one thread.
pub fn detach() -> io::Result<()> {
    // SAFETY: there is one thread, so the child's memory is whole; the parent leaves without running anything.
    unsafe {
        match check(libc::fork().into())? {
            0 => check(libc::setsid().into()).map(drop),
            _ => libc::_exit(0),
        }
    }
}

/// Undoes whatever the caller did to signals.
pub fn reset_signals() {
    // SAFETY: the set is initialised by `sigemptyset`, and the handlers set are the built-in ones.
    unsafe {
        let mut none: libc::sigset_t = std::mem::zeroed();
        libc::sigemptyset(&mut none);
        libc::sigprocmask(libc::SIG_SETMASK, &none, std::ptr::null_mut());
        for signal in [libc::SIGTERM, libc::SIGINT, libc::SIGHUP, libc::SIGQUIT] {
            libc::signal(signal, libc::SIG_DFL);
        }
    }
}

/// No core dumps, and no reading of this process's memory by the user's other programs.
pub fn harden() -> io::Result<()> {
    let none = libc::rlimit { rlim_cur: 0, rlim_max: 0 };
    // SAFETY: the calls read their arguments only, and the limit outlives the call.
    unsafe {
        check(libc::prctl(libc::PR_SET_DUMPABLE, 0, 0, 0, 0).into())?;
        check(libc::setrlimit(libc::RLIMIT_CORE, &none).into())?;
        libc::umask(0o077);
    }
    Ok(())
}

/// The name shown by `ps`.
pub fn set_name(name: &std::ffi::CStr) {
    // SAFETY: the name is a terminated string, of which the kernel copies at most 16 bytes.
    unsafe { libc::prctl(libc::PR_SET_NAME, name.as_ptr(), 0, 0, 0) };
}

/// Keeps a value out of swap, as far as the limit for that allows.
pub fn lock_memory<T>(value: &T) {
    // SAFETY: the range is that of a live value; `mlock` changes no content.
    unsafe { libc::mlock((value as *const T).cast(), size_of::<T>()) };
}

pub fn uid() -> u32 {
    // SAFETY: cannot fail and takes nothing.
    unsafe { libc::geteuid() }
}

fn owned(fd: libc::c_long) -> OwnedFd {
    // SAFETY: only called with a descriptor the kernel has just made for us.
    unsafe { OwnedFd::from_raw_fd(fd as i32) }
}

/// A descriptor that becomes readable when the process ends.
pub fn pidfd(pid: i32) -> io::Result<OwnedFd> {
    // SAFETY: takes numbers only.
    check(unsafe { libc::syscall(libc::SYS_pidfd_open, pid, 0) }).map(owned)
}

fn socket_option<T>(socket: BorrowedFd, option: libc::c_int, value: &mut T) -> io::Result<()> {
    let mut length = size_of::<T>() as libc::socklen_t;
    // SAFETY: `value` is writable for `length` bytes, and both outlive the call. The kernel writes only plain numbers.
    check(unsafe { libc::getsockopt(socket.as_raw_fd(), libc::SOL_SOCKET, option, (value as *mut T).cast(), &mut length).into() })
        .map(drop)
}

/// The pid and user of the process that connected.
pub fn peer(socket: BorrowedFd) -> io::Result<(i32, u32)> {
    let mut cred = libc::ucred { pid: 0, uid: u32::MAX, gid: u32::MAX };
    socket_option(socket, libc::SO_PEERCRED, &mut cred)?;
    Ok((cred.pid, cred.uid))
}

/// A descriptor for the process that connected, which stays it even if its pid is used again. `None`: an old kernel.
pub fn peer_pidfd(socket: BorrowedFd) -> io::Result<Option<OwnedFd>> {
    let mut fd: libc::c_int = -1;
    match socket_option(socket, SO_PEERPIDFD, &mut fd) {
        Ok(()) => Ok(Some(owned(fd.into()))),
        Err(e) if e.raw_os_error() == Some(libc::ENOPROTOOPT) => Ok(None),
        Err(e) => Err(e),
    }
}

/// Waits until one of the descriptors can be read, or `timeout` milliseconds pass (-1: for ever). Says which can.
pub fn readable<const N: usize>(fds: [BorrowedFd; N], timeout: i32) -> io::Result<[bool; N]> {
    let mut polled = fds.map(|fd| libc::pollfd { fd: fd.as_raw_fd(), events: libc::POLLIN, revents: 0 });
    // SAFETY: the array has `N` entries and outlives the call.
    while let Err(e) = check(unsafe { libc::poll(polled.as_mut_ptr(), N as libc::nfds_t, timeout).into() }) {
        // An interruption is no reason for a helper to give up its session's key.
        if e.kind() != io::ErrorKind::Interrupted {
            return Err(e);
        }
    }
    Ok(polled.map(|p| p.revents != 0))
}
