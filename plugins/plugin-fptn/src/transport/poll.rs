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

/// The small surface of a TLS-like stream the poll helpers need. `TlsStream`
/// implements it; unit tests can supply an in-memory stream instead of a
/// socket, without changing any of the production call paths.
pub trait PollStream {
    fn raw_fd(&self) -> RawFd;
    fn flush_tls(&mut self) -> io::Result<()>;
    fn wants_write(&self) -> bool;
    fn poll_ready(&self, events: i16, timeout: Duration) -> io::Result<i16> {
        poll_one(self.raw_fd(), events, Some(timeout))
    }
}

impl PollStream for TlsStream {
    fn raw_fd(&self) -> RawFd {
        TlsStream::raw_fd(self)
    }

    fn flush_tls(&mut self) -> io::Result<()> {
        TlsStream::flush_tls(self)
    }

    fn wants_write(&self) -> bool {
        TlsStream::wants_write(self)
    }
}

/// Flush any pending TLS output, waiting for writability as needed.
pub fn flush_blocking<S: PollStream>(stream: &mut S, timeout: Duration) -> io::Result<()> {
    loop {
        stream.flush_tls()?;
        if !stream.wants_write() {
            return Ok(());
        }
        if stream.poll_ready(POLLOUT, timeout)? == 0 {
            return Err(io::Error::new(io::ErrorKind::TimedOut, "write timeout"));
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::Instant;

    #[test]
    fn timeout_conversion() {
        assert_eq!(timeout_ms(None), -1);
        assert_eq!(timeout_ms(Some(Duration::ZERO)), 0);
        assert_eq!(timeout_ms(Some(Duration::from_millis(1234))), 1234);
        assert_eq!(
            timeout_ms(Some(Duration::from_millis(i32::MAX as u64 + 1))),
            i32::MAX
        );
    }

    #[test]
    fn polls_one_fd_and_multiple_fds() {
        let mut fds = [0i32; 2];
        assert_eq!(unsafe { libc::pipe(fds.as_mut_ptr()) }, 0);
        let write_fd = fds[1];
        let mut read_pfd = libc::pollfd {
            fd: fds[0],
            events: POLLIN,
            revents: 0,
        };
        assert_eq!(poll_one(fds[0], POLLIN, Some(Duration::ZERO)).unwrap(), 0);
        assert_eq!(
            poll_fds(std::slice::from_mut(&mut read_pfd), Some(Duration::ZERO)).unwrap(),
            0
        );
        assert_eq!(unsafe { libc::write(write_fd, b"x".as_ptr().cast(), 1) }, 1);
        let rev = poll_one(fds[0], POLLIN, Some(Duration::from_millis(10))).unwrap();
        assert_ne!(rev & POLLIN, 0);
        assert_eq!(
            poll_fds(std::slice::from_mut(&mut read_pfd), Some(Duration::ZERO)).unwrap(),
            1
        );
        assert_ne!(read_pfd.revents & POLLIN, 0);
        unsafe {
            libc::close(fds[0]);
            libc::close(write_fd);
        }
    }

    #[test]
    fn negative_fd_is_ignored_by_poll() {
        assert_eq!(poll_one(-1, POLLIN, Some(Duration::ZERO)).unwrap(), 0);
        let mut pfd = libc::pollfd {
            fd: -1,
            events: POLLIN,
            revents: 0,
        };
        assert_eq!(
            poll_fds(std::slice::from_mut(&mut pfd), Some(Duration::ZERO)).unwrap(),
            0
        );
    }

    use std::cell::Cell;

    struct FakeFlush {
        flushes: usize,
        pending: Cell<usize>,
    }

    impl PollStream for FakeFlush {
        fn raw_fd(&self) -> RawFd {
            -1
        }
        fn flush_tls(&mut self) -> io::Result<()> {
            self.flushes += 1;
            Ok(())
        }
        fn wants_write(&self) -> bool {
            self.pending.get() > 0
        }
        fn poll_ready(&self, events: i16, _timeout: Duration) -> io::Result<i16> {
            assert_eq!(events, POLLOUT);
            self.pending.set(self.pending.get() - 1);
            Ok(1)
        }
    }

    struct DefaultPoll;

    impl PollStream for DefaultPoll {
        fn raw_fd(&self) -> RawFd {
            -1
        }
        fn flush_tls(&mut self) -> io::Result<()> {
            Ok(())
        }
        fn wants_write(&self) -> bool {
            true
        }
    }

    #[test]
    fn flush_blocking_waits_for_writability() {
        let mut s = FakeFlush {
            flushes: 0,
            pending: Cell::new(2),
        };
        assert_eq!(PollStream::raw_fd(&s), -1);
        flush_blocking(&mut s, Duration::from_millis(1)).unwrap();
        assert_eq!(s.flushes, 3);
        assert_eq!(s.pending.get(), 0);
    }

    #[test]
    fn flush_blocking_times_out() {
        let started = Instant::now();
        assert_eq!(
            flush_blocking(&mut DefaultPoll, Duration::ZERO)
                .unwrap_err()
                .kind(),
            io::ErrorKind::TimedOut
        );
        assert!(started.elapsed() < Duration::from_secs(1));
    }

    // WebSocket coverage lives here to keep every source file below the
    // project's 500-line limit while still exercising the real code paths.
    mod ws_tests {
        use super::*;
        use crate::transport::ws::{self, Frame, WsClient, WsIo};
        use std::cell::RefCell;
        use std::collections::VecDeque;
        use std::rc::Rc;

        #[derive(Default)]
        struct FakeWs {
            sent: Rc<RefCell<Vec<u8>>>,
            incoming: VecDeque<Vec<u8>>,
            revents: i16,
        }

        impl PollStream for FakeWs {
            fn raw_fd(&self) -> RawFd {
                -1
            }
            fn flush_tls(&mut self) -> io::Result<()> {
                Ok(())
            }
            fn wants_write(&self) -> bool {
                false
            }
            fn poll_ready(&self, _events: i16, _timeout: Duration) -> io::Result<i16> {
                Ok(self.revents)
            }
        }

        impl WsIo for FakeWs {
            fn send_plaintext(&mut self, data: &[u8]) -> io::Result<()> {
                self.sent.borrow_mut().extend_from_slice(data);
                Ok(())
            }
            fn pull_plaintext(&mut self, out: &mut Vec<u8>) -> io::Result<()> {
                if let Some(chunk) = self.incoming.pop_front() {
                    out.extend_from_slice(&chunk);
                }
                Ok(())
            }
            fn read_tls_from_socket(&mut self, out: &mut Vec<u8>) -> io::Result<usize> {
                match self.incoming.pop_front() {
                    Some(chunk) => {
                        let n = chunk.len();
                        out.extend_from_slice(&chunk);
                        Ok(n)
                    }
                    None => Ok(0),
                }
            }
        }

        fn upgrade_response(status: u16, leftover: &[u8]) -> Vec<u8> {
            let mut out = format!("HTTP/1.1 {status} Switching Protocols\r\n\r\n").into_bytes();
            out.extend_from_slice(leftover);
            out
        }

        #[test]
        fn helpers_and_upgrade_request() {
            assert_eq!(ws::find_subslice(b"abc", b"bc"), Some(1));
            assert_eq!(ws::find_subslice(b"a", b""), None);
            let mut key = [0u8; 16];
            ws::random_bytes(&mut key).unwrap();
            assert!(key.iter().any(|b| *b != 0));

            let mut stream = FakeWs::default();
            ws::send_upgrade_request(
                &mut stream,
                "example.com",
                "/ws",
                "token",
                "agent",
                Some("session-1"),
                Duration::ZERO,
            )
            .unwrap();
            let req = String::from_utf8(stream.sent.borrow().clone()).unwrap();
            assert!(req.starts_with("GET /ws HTTP/1.1\r\nHost: example.com\r\n"));
            assert!(req.contains("Authorization: Bearer token\r\n"));
            assert!(req.contains("Client-Agent: agent\r\n"));
            assert!(req.contains("SessionID: session-1\r\n"));

            let mut stream = FakeWs::default();
            ws::send_upgrade_request(&mut stream, "h", "/", "t", "a", Some(""), Duration::ZERO)
                .unwrap();
            assert!(!String::from_utf8(stream.sent.borrow().clone())
                .unwrap()
                .contains("SessionID"));
        }

        #[test]
        fn finish_upgrade_parses_frames_and_transport_proxies() {
            let frame = [0x82, 0x01, b'Z'];
            let stream = FakeWs {
                incoming: VecDeque::from([upgrade_response(101, &frame)]),
                revents: 1,
                ..FakeWs::default()
            };
            let mut client: WsClient<FakeWs> =
                ws::finish_upgrade(stream, Vec::new(), Duration::ZERO).unwrap();
            assert!(client.raw_fd() < 0);
            assert!(!client.wants_write());
            client.flush_tls().unwrap();
            client.pull_plaintext().unwrap();
            assert!(matches!(client.next_frame().unwrap(), Some(Frame::Binary(b)) if b == b"Z"));
            assert_eq!(client.read_tls_from_socket().unwrap(), 0);
        }

        #[test]
        fn finish_upgrade_error_paths() {
            let stream = FakeWs {
                revents: 0,
                ..FakeWs::default()
            };
            assert_eq!(
                ws::finish_upgrade(stream, Vec::new(), Duration::ZERO)
                    .err()
                    .unwrap()
                    .kind(),
                io::ErrorKind::TimedOut
            );
            let stream = FakeWs {
                revents: 1,
                ..FakeWs::default()
            };
            assert_eq!(
                ws::finish_upgrade(stream, Vec::new(), Duration::ZERO)
                    .err()
                    .unwrap()
                    .kind(),
                io::ErrorKind::UnexpectedEof
            );
            let stream = FakeWs {
                incoming: VecDeque::from([upgrade_response(500, &[])]),
                ..FakeWs::default()
            };
            assert!(ws::finish_upgrade(stream, Vec::new(), Duration::ZERO).is_err());
        }

        #[test]
        fn frame_helpers_and_blocking_read() {
            let stream = FakeWs {
                incoming: VecDeque::from([upgrade_response(101, b"")]),
                revents: 1,
                ..FakeWs::default()
            };
            let sent = stream.sent.clone();
            let mut client: WsClient<FakeWs> =
                ws::finish_upgrade(stream, Vec::new(), Duration::ZERO).unwrap();
            client.send_binary(b"abc").unwrap();
            client.send_pong(b"p").unwrap();
            client.send_ping(b"i").unwrap();
            client.send_close().unwrap();
            let big = vec![7u8; 70000];
            client.send_binary(&big).unwrap();

            let mut reader: WsClient<FakeWs> =
                WsClient::from_stream(FakeWs::default(), sent.borrow().clone());
            assert!(matches!(reader.next_frame().unwrap(), Some(Frame::Binary(b)) if b == b"abc"));
            assert!(matches!(reader.next_frame().unwrap(), Some(Frame::Pong(b)) if b == b"p"));
            assert!(matches!(reader.next_frame().unwrap(), Some(Frame::Ping(b)) if b == b"i"));
            assert!(matches!(reader.next_frame().unwrap(), Some(Frame::Close)));
            assert!(matches!(reader.next_frame().unwrap(), Some(Frame::Binary(b)) if b == big));
            assert!(reader.next_frame().unwrap().is_none());

            let mut reader: WsClient<FakeWs> =
                WsClient::from_stream(FakeWs::default(), vec![0x82, 0x01, b'x']);
            assert!(matches!(
                reader.read_frame_blocking(Duration::ZERO).unwrap(),
                Frame::Binary(b) if b == b"x"
            ));
            let mut reader: WsClient<FakeWs> = WsClient::from_stream(
                FakeWs {
                    revents: 1,
                    ..FakeWs::default()
                },
                Vec::new(),
            );
            assert_eq!(
                reader
                    .read_frame_blocking(Duration::ZERO)
                    .err()
                    .unwrap()
                    .kind(),
                io::ErrorKind::UnexpectedEof
            );
        }

        #[test]
        fn connect_reports_unreachable_endpoint() {
            assert!(WsClient::connect(
                "127.0.0.1",
                1,
                "localhost",
                "h",
                "/",
                "t",
                "a",
                None,
                false,
                Duration::from_millis(20)
            )
            .is_err());
        }
    }
}
