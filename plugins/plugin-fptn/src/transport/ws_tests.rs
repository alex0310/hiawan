//! Тесты WebSocket-фрагментов и in-memory транспорта.

use super::*;

fn take(frame: io::Result<Option<Frame>>) -> Option<Frame> {
    frame.expect("parse ok")
}

fn err_of<T>(result: io::Result<T>) -> io::Error {
    match result {
        Ok(_) => panic!("expected an error"),
        Err(e) => e,
    }
}

#[test]
fn base64_vectors() {
    assert_eq!(base64(b""), "");
    assert_eq!(base64(b"f"), "Zg==");
    assert_eq!(base64(b"fo"), "Zm8=");
    assert_eq!(base64(b"foo"), "Zm9v");
    assert_eq!(base64(b"hello"), "aGVsbG8=");
}

#[test]
fn parses_unmasked_binary() {
    let mut rbuf = vec![0x82, 0x03, b'a', b'b', b'c'];
    let mut frag = Vec::new();
    let mut op = OP_BINARY;
    let f = take(parse_frame(&mut rbuf, &mut frag, &mut op));
    assert!(matches!(f, Some(Frame::Binary(ref p)) if p == b"abc"));
    assert!(rbuf.is_empty());
}

#[test]
fn parses_masked_text() {
    let mask = [0x11u8, 0x22, 0x33, 0x44];
    let payload = b"hi";
    let mut rbuf = vec![0x81, 0x80 | payload.len() as u8];
    rbuf.extend_from_slice(&mask);
    for (i, b) in payload.iter().enumerate() {
        rbuf.push(b ^ mask[i % 4]);
    }
    let mut frag = Vec::new();
    let mut op = OP_BINARY;
    let f = take(parse_frame(&mut rbuf, &mut frag, &mut op));
    assert!(matches!(f, Some(Frame::Text(ref p)) if p == b"hi"));
}

#[test]
fn parses_fragmented_binary() {
    let mut rbuf = vec![0x02, 0x02, b'a', b'b', 0x80, 0x02, b'c', b'd'];
    let mut frag = Vec::new();
    let mut op = OP_BINARY;
    let f = take(parse_frame(&mut rbuf, &mut frag, &mut op));
    assert!(matches!(f, Some(Frame::Binary(ref p)) if p == b"abcd"));
}

#[test]
fn parses_ping() {
    let mut rbuf = vec![0x89, 0x01, b'x'];
    let mut frag = Vec::new();
    let mut op = OP_BINARY;
    let f = take(parse_frame(&mut rbuf, &mut frag, &mut op));
    assert!(matches!(f, Some(Frame::Ping(ref p)) if p == b"x"));
}

#[test]
fn parse_frame_covers_extended_lengths_and_errors() {
    let mut rbuf = vec![0x82, 126, 0x00, 0x01];
    let mut frag = Vec::new();
    let mut op = OP_BINARY;
    assert!(take(parse_frame(&mut rbuf, &mut frag, &mut op)).is_none());

    let mut rbuf = vec![0x82, 126, 0x00, 0x01, b'z'];
    let f = take(parse_frame(&mut rbuf, &mut frag, &mut op));
    assert!(matches!(f, Some(Frame::Binary(ref p)) if p == b"z"));

    let mut rbuf = vec![0x82, 127, 0, 0, 0, 0, 0, 0, 0];
    assert!(take(parse_frame(&mut rbuf, &mut frag, &mut op)).is_none());

    let mut rbuf = vec![0x82, 127, 0, 0, 0, 0, 0, 0, 0, 1, b'q'];
    let f = take(parse_frame(&mut rbuf, &mut frag, &mut op));
    assert!(matches!(f, Some(Frame::Binary(ref p)) if p == b"q"));

    let mut rbuf = vec![0x81, 0x80 | 2, 0x01, 0x02];
    assert!(take(parse_frame(&mut rbuf, &mut frag, &mut op)).is_none());

    let mut rbuf = vec![0x80, 0x01, b'a'];
    op = OP_TEXT;
    let f = take(parse_frame(&mut rbuf, &mut frag, &mut op));
    assert!(matches!(f, Some(Frame::Text(ref p)) if p == b"a"));

    let mut rbuf = vec![0x83, 0x01, b'x'];
    assert!(parse_frame(&mut rbuf, &mut frag, &mut op).is_err());
}

#[derive(Default)]
struct FakeWs {
    sent: Vec<u8>,
    incoming: std::collections::VecDeque<Vec<u8>>,
    revents: i16,
    read_err: Option<io::ErrorKind>,
}

impl PollStream for FakeWs {
    fn raw_fd(&self) -> i32 {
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
        self.sent.extend_from_slice(data);
        Ok(())
    }
    fn pull_plaintext(&mut self, out: &mut Vec<u8>) -> io::Result<()> {
        if let Some(chunk) = self.incoming.pop_front() {
            out.extend_from_slice(&chunk);
        }
        Ok(())
    }
    fn read_tls_from_socket(&mut self, out: &mut Vec<u8>) -> io::Result<usize> {
        if let Some(kind) = self.read_err.take() {
            return Err(io::Error::new(kind, "mock read error"));
        }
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

#[test]
fn ws_client_covers_long_frames_and_blocking_read_errors() {
    let stream = FakeWs::default();
    let mut client = WsClient::from_stream(stream, Vec::new());
    client.send_binary(&[0u8; 200]).unwrap();
    assert_eq!(client.raw_fd(), -1);
    assert!(!client.wants_write());
    client.flush_tls().unwrap();
    client.pull_plaintext().unwrap();

    let timed_out = FakeWs::default();
    let mut client = WsClient::from_stream(timed_out, Vec::new());
    let err = err_of(client.read_frame_blocking(Duration::from_millis(1)));
    assert_eq!(err.kind(), io::ErrorKind::TimedOut);

    let eof = FakeWs {
        revents: 1,
        ..FakeWs::default()
    };
    let mut client = WsClient::from_stream(eof, Vec::new());
    let err = err_of(client.read_frame_blocking(Duration::from_millis(1)));
    assert_eq!(err.kind(), io::ErrorKind::UnexpectedEof);

    let broken = FakeWs {
        revents: 1,
        read_err: Some(io::ErrorKind::ConnectionReset),
        ..FakeWs::default()
    };
    let mut client = WsClient::from_stream(broken, Vec::new());
    let err = err_of(client.read_frame_blocking(Duration::from_millis(1)));
    assert_eq!(err.kind(), io::ErrorKind::ConnectionReset);
}

#[test]
fn finish_upgrade_covers_timeout_eof_and_read_error() {
    let timeout = FakeWs::default();
    let err = err_of(finish_upgrade(
        timeout,
        Vec::new(),
        Duration::from_millis(1),
    ));
    assert_eq!(err.kind(), io::ErrorKind::TimedOut);

    let eof = FakeWs {
        revents: 1,
        ..FakeWs::default()
    };
    let err = err_of(finish_upgrade(eof, Vec::new(), Duration::from_millis(1)));
    assert_eq!(err.kind(), io::ErrorKind::UnexpectedEof);

    let broken = FakeWs {
        revents: 1,
        read_err: Some(io::ErrorKind::ConnectionReset),
        ..FakeWs::default()
    };
    let err = err_of(finish_upgrade(broken, Vec::new(), Duration::from_millis(1)));
    assert_eq!(err.kind(), io::ErrorKind::ConnectionReset);
}

#[test]
fn incomplete_frame_yields_none() {
    let mut rbuf = vec![0x82, 0x03, b'a'];
    let mut frag = Vec::new();
    let mut op = OP_BINARY;
    assert!(take(parse_frame(&mut rbuf, &mut frag, &mut op)).is_none());
}
