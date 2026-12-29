//! Thin, audited wrappers around Unix system calls (Linux & macOS).

use std::io;
#[cfg(target_os = "linux")]
use std::os::fd::FromRawFd;
use std::os::fd::{AsRawFd, BorrowedFd, OwnedFd};
use std::time::Duration;

#[cfg(target_os = "linux")]
const SO_PEERPIDFD: libc::c_int = 77;

fn check(result: libc::c_long) -> io::Result<libc::c_long> {
    if result < 0 { Err(io::Error::last_os_error()) } else { Ok(result) }
}

pub fn uid() -> u32 {
    // SAFETY: cannot fail and takes no pointers.
    unsafe { libc::geteuid() }
}

/// Monotonic clock that includes system sleep (`CLOCK_BOOTTIME` on Linux, `CLOCK_MONOTONIC` on macOS).
pub fn monotonic_now() -> Duration {
    #[cfg(target_os = "linux")]
    const CLOCK: libc::clockid_t = libc::CLOCK_BOOTTIME;
    #[cfg(not(target_os = "linux"))]
    const CLOCK: libc::clockid_t = libc::CLOCK_MONOTONIC;

    let mut ts = libc::timespec { tv_sec: 0, tv_nsec: 0 };
    // SAFETY: `ts` is a valid writable timespec.
    let rc = unsafe { libc::clock_gettime(CLOCK, &mut ts) };
    if rc != 0 || ts.tv_sec < 0 || ts.tv_nsec < 0 {
        return Duration::ZERO;
    }
    Duration::new(ts.tv_sec as u64, ts.tv_nsec as u32)
}

/// Hardens the process against core dumps and same-user memory inspection where supported.
pub fn harden() -> io::Result<()> {
    let none = libc::rlimit { rlim_cur: 0, rlim_max: 0 };
    // SAFETY: `none` lives through the call; `umask` takes only a mode mask.
    unsafe {
        check(libc::setrlimit(libc::RLIMIT_CORE, &none).into())?;
        libc::umask(0o077);
    }
    #[cfg(target_os = "linux")]
    // SAFETY: `prctl` with these constants takes only integer arguments.
    unsafe {
        check(libc::prctl(libc::PR_SET_DUMPABLE, 0, 0, 0, 0).into())?;
        let _ = libc::prctl(libc::PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0);
    }
    #[cfg(target_os = "macos")]
    // SAFETY: `PT_DENY_ATTACH` takes no valid pointers.
    unsafe {
        let _ = libc::ptrace(libc::PT_DENY_ATTACH, 0, std::ptr::null_mut(), 0);
    }
    Ok(())
}

/// Best-effort memory lock (and `MADV_DONTDUMP` on Linux) for secret key material.
pub fn lock_memory<T>(value: &T) {
    let ptr = (value as *const T).cast::<libc::c_void>();
    let len = size_of::<T>();
    // SAFETY: `value` is live for `len` bytes; neither call mutates its contents.
    unsafe {
        let _ = libc::mlock(ptr, len);
        #[cfg(target_os = "linux")]
        let _ = libc::madvise(ptr.cast_mut(), len, libc::MADV_DONTDUMP);
    }
}

/// The peer's `(pid, uid)` on a connected Unix domain socket.
pub fn peer(socket: BorrowedFd) -> io::Result<(i32, u32)> {
    #[cfg(target_os = "linux")]
    {
        let mut cred = libc::ucred { pid: 0, uid: u32::MAX, gid: u32::MAX };
        let mut len = size_of::<libc::ucred>() as libc::socklen_t;
        // SAFETY: `cred` is writable for `len` bytes and outlives the call.
        check(unsafe {
            libc::getsockopt(socket.as_raw_fd(), libc::SOL_SOCKET, libc::SO_PEERCRED, (&raw mut cred).cast(), &mut len).into()
        })?;
        Ok((cred.pid, cred.uid))
    }
    #[cfg(target_os = "macos")]
    {
        let mut euid: libc::uid_t = u32::MAX;
        let mut egid: libc::gid_t = u32::MAX;
        // SAFETY: locals are writable and outlive the call.
        check(unsafe { libc::getpeereid(socket.as_raw_fd(), &mut euid, &mut egid).into() })?;
        let mut pid: libc::pid_t = 0;
        let mut len = size_of::<libc::pid_t>() as libc::socklen_t;
        // SAFETY: `pid` is writable for `len` bytes.
        check(unsafe {
            libc::getsockopt(socket.as_raw_fd(), libc::SOL_LOCAL, libc::LOCAL_PEERPID, (&raw mut pid).cast(), &mut len).into()
        })?;
        Ok((pid, euid))
    }
    #[cfg(not(any(target_os = "linux", target_os = "macos")))]
    {
        let _ = socket;
        Err(io::Error::from(io::ErrorKind::Unsupported))
    }
}

/// A pidfd for the connected peer (Linux 6.5+). `Ok(None)` on older kernels or macOS.
pub fn peer_pidfd(socket: BorrowedFd) -> io::Result<Option<OwnedFd>> {
    #[cfg(target_os = "linux")]
    {
        let mut fd: libc::c_int = -1;
        let mut len = size_of::<libc::c_int>() as libc::socklen_t;
        // SAFETY: `fd` is writable for `len` bytes.
        match check(unsafe {
            libc::getsockopt(socket.as_raw_fd(), libc::SOL_SOCKET, SO_PEERPIDFD, (&raw mut fd).cast(), &mut len).into()
        }) {
            Ok(_) => {
                // SAFETY: `fd` was just returned by the kernel for us.
                Ok(Some(unsafe { OwnedFd::from_raw_fd(fd) }))
            }
            Err(e) if e.raw_os_error() == Some(libc::ENOPROTOOPT) => Ok(None),
            Err(e) => Err(e),
        }
    }
    #[cfg(not(target_os = "linux"))]
    {
        let _ = socket;
        Ok(None)
    }
}

/// True while the process represented by `pidfd` has not exited.
pub fn pidfd_alive(pidfd: BorrowedFd) -> bool {
    let mut pfd = libc::pollfd { fd: pidfd.as_raw_fd(), events: libc::POLLIN, revents: 0 };
    // SAFETY: `pfd` is a valid 1-element array.
    let rc = unsafe { libc::poll(&mut pfd, 1, 0) };
    rc == 0 || (rc > 0 && pfd.revents == 0)
}

/// True while the remote end of a connected Unix stream socket is still open.
pub fn socket_alive(socket: BorrowedFd) -> bool {
    let mut pfd = libc::pollfd { fd: socket.as_raw_fd(), events: libc::POLLIN, revents: 0 };
    // SAFETY: `pfd` is a valid 1-element array.
    let rc = unsafe { libc::poll(&mut pfd, 1, 0) };
    if rc < 0 {
        return true;
    }
    if pfd.revents & (libc::POLLHUP | libc::POLLERR | libc::POLLNVAL) != 0 {
        return false;
    }
    if pfd.revents & libc::POLLIN != 0 {
        let mut byte = [0u8; 1];
        // SAFETY: 1-byte stack buffer, non-blocking peek.
        let n = unsafe { libc::recv(socket.as_raw_fd(), byte.as_mut_ptr().cast(), 1, libc::MSG_PEEK | libc::MSG_DONTWAIT) };
        if n == 0 {
            return false;
        }
    }
    true
}

/// Asks the kernel to deliver `SIGTERM` to the child if the spawning parent thread exits (Linux).
#[cfg(target_os = "linux")]
pub fn set_pdeathsig_term() -> io::Result<()> {
    // SAFETY: integer-only `prctl` call.
    check(unsafe { libc::prctl(libc::PR_SET_PDEATHSIG, libc::SIGTERM, 0, 0, 0).into() }).map(drop)
}
