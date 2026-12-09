//! The few system calls std does not wrap: the monotonic clock, poll, O_NONBLOCK, FIONREAD, MSG_PEEK, SO_SNDBUF,
//! signals.
//! Only the standalone host uses them (it runs on a normal OS, outside hassmic's sandbox).

use std::io;
use std::os::fd::RawFd;
use std::sync::atomic::{AtomicBool, Ordering};

pub use libc::{POLLIN, POLLNVAL, POLLOUT};

/// CLOCK_MONOTONIC in microseconds
pub fn now_us() -> u64 {
    let mut ts = libc::timespec { tv_sec: 0, tv_nsec: 0 };
    // SAFETY: ts is a valid timespec to write into
    let r = unsafe { libc::clock_gettime(libc::CLOCK_MONOTONIC, &mut ts) };
    if r != 0 {
        return 0;
    }
    let s = u64::try_from(ts.tv_sec).unwrap_or(0);
    let ns = u64::try_from(ts.tv_nsec).unwrap_or(0);
    s.saturating_mul(1_000_000).saturating_add(ns / 1000)
}

#[derive(Debug, Clone, Copy)]
pub struct PollFd {
    pub fd: RawFd,
    pub events: i16,
    pub revents: i16,
}

/// poll(2); EINTR comes back as Ok(0) (the caller looks at the signal flag)
pub fn poll(fds: &mut [PollFd], timeout_ms: i32) -> io::Result<usize> {
    let mut raw: Vec<libc::pollfd> =
        fds.iter().map(|p| libc::pollfd { fd: p.fd, events: p.events, revents: 0 }).collect();
    // SAFETY: raw is a valid array of raw.len() pollfds
    let r = unsafe { libc::poll(raw.as_mut_ptr(), raw.len() as libc::nfds_t, timeout_ms) };
    if r < 0 {
        let e = io::Error::last_os_error();
        if e.kind() == io::ErrorKind::Interrupted {
            return Ok(0);
        }
        return Err(e);
    }
    for (p, r) in fds.iter_mut().zip(raw.iter()) {
        p.revents = r.revents;
    }
    Ok(usize::try_from(r).unwrap_or(0))
}

pub fn set_nonblocking(fd: RawFd) -> io::Result<()> {
    // SAFETY: fcntl on a descriptor we hold; no pointers
    let fl = unsafe { libc::fcntl(fd, libc::F_GETFL) };
    if fl < 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: as above
    if unsafe { libc::fcntl(fd, libc::F_SETFL, fl | libc::O_NONBLOCK) } < 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

/// bytes waiting to be read on FD (sockets, pipes); 0 when it cannot say
pub fn fionread(fd: RawFd) -> usize {
    let mut n: libc::c_int = 0;
    // SAFETY: FIONREAD writes one c_int
    let r = unsafe { libc::ioctl(fd, libc::FIONREAD as _, &mut n as *mut libc::c_int) };
    if r < 0 {
        return 0;
    }
    usize::try_from(n).unwrap_or(0)
}

/// Bytes waiting to be read on socket FD, counted by peeking at them (recv with MSG_PEEK, which takes no byte off
/// the queue) into BUF; Some(BUF's length) when there are at least that many, None when the socket cannot say.
/// Exact whatever the kernel's FIONREAD counts (see `music::Music::unrelayed_bytes`).
pub fn peek_len(fd: RawFd, buf: &mut [u8]) -> Option<usize> {
    if buf.is_empty() {
        return None;
    }
    // SAFETY: recv writes at most buf.len() bytes into buf, a valid writable buffer of that length
    let r = unsafe { libc::recv(fd, buf.as_mut_ptr().cast::<libc::c_void>(), buf.len(), libc::MSG_PEEK | libc::MSG_DONTWAIT) };
    if r < 0 {
        let e = io::Error::last_os_error();
        return (e.kind() == io::ErrorKind::WouldBlock).then_some(0);
    }
    usize::try_from(r).ok()
}

pub fn set_sock_buf(fd: RawFd, opt: libc::c_int, bytes: i32) {
    let v: libc::c_int = bytes;
    // SAFETY: a c_int option value of its own size
    unsafe {
        libc::setsockopt(
            fd,
            libc::SOL_SOCKET,
            opt,
            &v as *const libc::c_int as *const libc::c_void,
            std::mem::size_of::<libc::c_int>() as libc::socklen_t,
        );
    }
}

pub use libc::{SO_RCVBUF, SO_SNDBUF};

static SIGNALLED: AtomicBool = AtomicBool::new(false);

extern "C" fn on_signal(_sig: libc::c_int) {
    SIGNALLED.store(true, Ordering::SeqCst);
}

/// SIGINT and SIGTERM set a flag (and interrupt poll) instead of killing the process
pub fn catch_signals() {
    for sig in [libc::SIGINT, libc::SIGTERM] {
        // SAFETY: a zeroed sigaction with a handler that only touches an atomic is async-signal-safe
        unsafe {
            let mut sa: libc::sigaction = std::mem::zeroed();
            sa.sa_sigaction = on_signal as extern "C" fn(libc::c_int) as libc::sighandler_t;
            libc::sigemptyset(&mut sa.sa_mask);
            sa.sa_flags = 0;
            libc::sigaction(sig, &sa, std::ptr::null_mut());
        }
    }
}

/// whether a signal came since the last call
pub fn take_signal() -> bool {
    SIGNALLED.swap(false, Ordering::SeqCst)
}
