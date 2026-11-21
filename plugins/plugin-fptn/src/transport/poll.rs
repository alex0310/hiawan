use std::io;
use std::os::fd::RawFd;
use std::time::Duration;

use super::tls::TlsStream;

pub const POLLIN: i16 = libc::POLLIN;
pub const POLLOUT: i16 = libc::POLLOUT;

fn timeout_ms(timeout: Option<Duration>) -> i32 {
    match timeout {
        Some(d) => {
            let m = d.as_millis();
            if m > i32::MAX as u128 {
                i32::MAX
            } else {
                m as i32
            }
        }
        None => -1,
    }
}

/// Blocking `poll(2)` for a single file descriptor. `Ok(0)` means the timeout
/// elapsed, otherwise the returned value is `pollfd.revents`.
pub fn poll_one(fd: RawFd, events: i16, timeout: Option<Duration>) -> io::Result<i16> {
    let mut pfd = libc::pollfd {
        fd,
        events,
        revents: 0,
    };
    // `poll(2)` is the only syscall in the relay loop that a signal handler can
    // interrupt: the handlers are installed with `libc::signal`, i.e. BSD
    // semantics with `SA_RESTART`, so `read`/`write` are auto-restarted but
    // `poll` is not. A concurrent shutdown signal must therefore not surface as
    // a relay error (`Interrupted system call`); retry instead, so the caller
    // re-checks its stop flag on the next iteration.
    loop {
        let r = unsafe { libc::poll(&mut pfd, 1, timeout_ms(timeout)) };
        if r < 0 {
            let err = io::Error::last_os_error();
            if err.kind() == io::ErrorKind::Interrupted {
                continue;
            }
            return Err(err);
        }
        return Ok(pfd.revents);
    }
}

/// Blocking `poll(2)` over several descriptors at once, retrying on `EINTR`
/// exactly like [`poll_one`]. The descriptors' `revents` are filled in by the
/// kernel; the return value is the number of ready descriptors (0 on timeout).
pub fn poll_fds(fds: &mut [libc::pollfd], timeout: Option<Duration>) -> io::Result<usize> {
    let ms = timeout_ms(timeout);
    loop {
        let r = unsafe { libc::poll(fds.as_mut_ptr(), fds.len() as libc::nfds_t, ms) };
        if r < 0 {
            let err = io::Error::last_os_error();
            if err.kind() == io::ErrorKind::Interrupted {
                continue;
            }
            return Err(err);
        }
        return Ok(r as usize);
    }
}

/// Flush any pending TLS output, waiting for writability as needed.
pub fn flush_blocking(stream: &mut TlsStream, timeout: Duration) -> io::Result<()> {
    loop {
        stream.flush_tls()?;
        if !stream.wants_write() {
            return Ok(());
        }
        if poll_one(stream.raw_fd(), POLLOUT, Some(timeout))? == 0 {
            return Err(io::Error::new(io::ErrorKind::TimedOut, "write timeout"));
        }
    }
}
