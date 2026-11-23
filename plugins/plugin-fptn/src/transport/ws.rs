use std::io::{self, Write};
use std::time::Duration;

use super::poll::{flush_blocking, PollStream, POLLIN};
use super::tls::TlsStream;

pub const OP_TEXT: u8 = 0x1;
pub const OP_BINARY: u8 = 0x2;
pub const OP_CLOSE: u8 = 0x8;
pub const OP_PING: u8 = 0x9;
pub const OP_PONG: u8 = 0xa;

pub enum Frame {
    Text(Vec<u8>),
    Binary(Vec<u8>),
    Ping(Vec<u8>),
    Pong(Vec<u8>),
    Close,
}

pub(crate) fn find_subslice(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    if needle.is_empty() || haystack.len() < needle.len() {
        return None;
    }
    haystack.windows(needle.len()).position(|w| w == needle)
}

fn base64(data: &[u8]) -> String {
    const TAB: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::new();
    for chunk in data.chunks(3) {
        let b0 = chunk[0] as u32;
        let b1 = *chunk.get(1).unwrap_or(&0) as u32;
        let b2 = *chunk.get(2).unwrap_or(&0) as u32;
        let n = (b0 << 16) | (b1 << 8) | b2;
        out.push(TAB[((n >> 18) & 0x3f) as usize] as char);
        out.push(TAB[((n >> 12) & 0x3f) as usize] as char);
        if chunk.len() > 1 {
            out.push(TAB[((n >> 6) & 0x3f) as usize] as char);
        } else {
            out.push('=');
        }
        if chunk.len() > 2 {
            out.push(TAB[(n & 0x3f) as usize] as char);
        } else {
            out.push('=');
        }
    }
    out
}

pub(crate) fn random_bytes(buf: &mut [u8]) -> io::Result<()> {
    match getrandom::getrandom(buf) {
        Ok(()) => Ok(()),
        Err(e) => Err(io::Error::other(e.to_string())),
    }
}

/// Operations the WebSocket client needs from its transport. `TlsStream` is
/// the production implementation; tests use an in-memory stream.
pub trait WsIo: PollStream {
    fn send_plaintext(&mut self, data: &[u8]) -> io::Result<()>;
    fn pull_plaintext(&mut self, out: &mut Vec<u8>) -> io::Result<()>;
    fn read_tls_from_socket(&mut self, out: &mut Vec<u8>) -> io::Result<usize>;
}

impl WsIo for TlsStream {
    fn send_plaintext(&mut self, data: &[u8]) -> io::Result<()> {
        TlsStream::send_plaintext(self, data)
    }

    fn pull_plaintext(&mut self, out: &mut Vec<u8>) -> io::Result<()> {
        TlsStream::pull_plaintext(self, out)
    }

    fn read_tls_from_socket(&mut self, out: &mut Vec<u8>) -> io::Result<usize> {
        TlsStream::read_tls_from_socket(self, out)
    }
}

pub(crate) fn send_upgrade_request<S: WsIo>(
    stream: &mut S,
    host_header: &str,
    path: &str,
    token: &str,
    agent: &str,
    session_id: Option<&str>,
    timeout: Duration,
) -> io::Result<()> {
    let mut key_raw = [0u8; 16];
    random_bytes(&mut key_raw)?;
    let key = base64(&key_raw);

    let mut req = Vec::new();
    write!(req, "GET {} HTTP/1.1\r\n", path)?;
    write!(req, "Host: {}\r\n", host_header)?;
    req.extend_from_slice(b"Upgrade: websocket\r\n");
    req.extend_from_slice(b"Connection: Upgrade\r\n");
    write!(req, "Sec-WebSocket-Key: {}\r\n", key)?;
    req.extend_from_slice(b"Sec-WebSocket-Version: 13\r\n");
    write!(req, "Authorization: Bearer {}\r\n", token)?;
    req.extend_from_slice(b"X-Serializer: yaff\r\n");
    write!(req, "Client-Agent: {}\r\n", agent)?;
    if let Some(sid) = session_id {
        if !sid.is_empty() {
            write!(req, "SessionID: {}\r\n", sid)?;
        }
    }
    req.extend_from_slice(b"\r\n");

    stream.send_plaintext(&req)?;
    flush_blocking(stream, timeout)
}

/// Parse one frame from `rbuf`, accumulating fragments in `frag`.
fn parse_frame(
    rbuf: &mut Vec<u8>,
    frag: &mut Vec<u8>,
    frag_opcode: &mut u8,
) -> io::Result<Option<Frame>> {
    loop {
        let buf = &rbuf[..];
        if buf.len() < 2 {
            return Ok(None);
        }
        let fin = buf[0] & 0x80 != 0;
        let opcode = buf[0] & 0x0f;
        let masked = buf[1] & 0x80 != 0;
        let len7 = (buf[1] & 0x7f) as usize;

        let mut off = 2usize;
        let payload_len;
        if len7 < 126 {
            payload_len = len7;
        } else if len7 == 126 {
            if buf.len() < off + 2 {
                return Ok(None);
            }
            payload_len = u16::from_be_bytes([buf[off], buf[off + 1]]) as usize;
            off += 2;
        } else {
            if buf.len() < off + 8 {
                return Ok(None);
            }
            let mut ext = [0u8; 8];
            ext.copy_from_slice(&buf[off..off + 8]);
            payload_len = u64::from_be_bytes(ext) as usize;
            off += 8;
        }

        let mut mask = [0u8; 4];
        if masked {
            if buf.len() < off + 4 {
                return Ok(None);
            }
            mask.copy_from_slice(&buf[off..off + 4]);
            off += 4;
        }
        if buf.len() < off + payload_len {
            return Ok(None);
        }

        let mut payload = buf[off..off + payload_len].to_vec();
        if masked {
            for (i, b) in payload.iter_mut().enumerate() {
                *b ^= mask[i % 4];
            }
        }
        rbuf.drain(..off + payload_len);

        match opcode {
            0x0 => {
                frag.extend_from_slice(&payload);
                if fin {
                    let data = std::mem::take(frag);
                    return Ok(Some(if *frag_opcode == OP_TEXT {
                        Frame::Text(data)
                    } else {
                        Frame::Binary(data)
                    }));
                }
            }
            OP_TEXT | OP_BINARY => {
                if fin {
                    return Ok(Some(if opcode == OP_TEXT {
                        Frame::Text(payload)
                    } else {
                        Frame::Binary(payload)
                    }));
                }
                *frag = payload;
                *frag_opcode = opcode;
            }
            OP_CLOSE => return Ok(Some(Frame::Close)),
            OP_PING => return Ok(Some(Frame::Ping(payload))),
            OP_PONG => return Ok(Some(Frame::Pong(payload))),
            _ => return Err(io::Error::new(io::ErrorKind::InvalidData, "bad opcode")),
        }
    }
}

pub struct WsClient<S: WsIo = TlsStream> {
    stream: S,
    rbuf: Vec<u8>,
    frag: Vec<u8>,
    frag_opcode: u8,
}

impl WsClient<TlsStream> {
    /// Establish a TLS connection and perform the WebSocket upgrade.
    #[allow(clippy::too_many_arguments)]
    pub fn connect(
        host: &str,
        port: u16,
        sni: &str,
        host_header: &str,
        path: &str,
        token: &str,
        agent: &str,
        session_id: Option<&str>,
        reality: bool,
        timeout: Duration,
    ) -> io::Result<Self> {
        Self::connect_with_mark(
            host,
            port,
            sni,
            host_header,
            path,
            token,
            agent,
            session_id,
            reality,
            timeout,
            0,
        )
    }

    #[allow(clippy::too_many_arguments)]
    pub fn connect_with_mark(
        host: &str,
        port: u16,
        sni: &str,
        host_header: &str,
        path: &str,
        token: &str,
        agent: &str,
        session_id: Option<&str>,
        reality: bool,
        timeout: Duration,
        fwmark: u32,
    ) -> io::Result<Self> {
        let mut stream = TlsStream::connect_with_mark(host, port, sni, reality, timeout, fwmark)?;
        send_upgrade_request(
            &mut stream,
            host_header,
            path,
            token,
            agent,
            session_id,
            timeout,
        )?;

        finish_upgrade(stream, Vec::new(), timeout)
    }
}

/// Read the HTTP upgrade response from an established stream and construct
/// a client from whatever frame bytes follow the header.
pub(crate) fn finish_upgrade<S: WsIo>(
    mut stream: S,
    mut rbuf: Vec<u8>,
    timeout: Duration,
) -> io::Result<WsClient<S>> {
    let head_end = loop {
        stream.pull_plaintext(&mut rbuf)?;
        if let Some(p) = find_subslice(&rbuf, b"\r\n\r\n") {
            break p + 4;
        }
        if stream.poll_ready(POLLIN, timeout)? == 0 {
            return Err(io::Error::new(
                io::ErrorKind::TimedOut,
                "websocket upgrade timeout",
            ));
        }
        match stream.read_tls_from_socket(&mut rbuf) {
            Ok(0) => {
                return Err(io::Error::new(
                    io::ErrorKind::UnexpectedEof,
                    "connection closed during websocket upgrade",
                ))
            }
            Ok(_) => {}
            Err(ref e) if e.kind() == io::ErrorKind::WouldBlock => {}
            Err(e) => return Err(e),
        }
    };

    let status_line_end = find_subslice(&rbuf, b"\r\n").unwrap_or(head_end);
    let status_line = std::str::from_utf8(&rbuf[..status_line_end]).unwrap_or("");
    let status = status_line
        .split_whitespace()
        .nth(1)
        .and_then(|s| s.parse::<u16>().ok())
        .unwrap_or(0);
    if status != 101 {
        return Err(io::Error::other(format!(
            "websocket upgrade failed: {}",
            status_line
        )));
    }

    let leftover = rbuf[head_end..].to_vec();
    Ok(WsClient {
        stream,
        rbuf: leftover,
        frag: Vec::new(),
        frag_opcode: OP_BINARY,
    })
}

impl<S: WsIo> WsClient<S> {
    #[cfg(test)]
    pub(crate) fn from_stream(stream: S, rbuf: Vec<u8>) -> Self {
        Self {
            stream,
            rbuf,
            frag: Vec::new(),
            frag_opcode: OP_BINARY,
        }
    }

    pub fn raw_fd(&self) -> std::os::fd::RawFd {
        self.stream.raw_fd()
    }

    pub fn wants_write(&self) -> bool {
        self.stream.wants_write()
    }

    pub fn flush_tls(&mut self) -> io::Result<()> {
        self.stream.flush_tls()
    }

    /// Drain already-decrypted plaintext from rustls into the frame buffer.
    pub fn pull_plaintext(&mut self) -> io::Result<()> {
        self.stream.pull_plaintext(&mut self.rbuf)
    }

    /// Read available TLS records from the socket (call when poll reports read).
    /// Decrypted plaintext is appended straight to the frame buffer so rustls'
    /// 16 KiB plaintext buffer is drained while the socket is being read.
    pub fn read_tls_from_socket(&mut self) -> io::Result<usize> {
        self.stream.read_tls_from_socket(&mut self.rbuf)
    }

    fn write_frame(&mut self, opcode: u8, payload: &[u8]) -> io::Result<()> {
        let mut frame = Vec::with_capacity(payload.len() + 14);
        frame.push(0x80 | opcode);
        let len = payload.len();
        if len < 126 {
            frame.push(0x80 | len as u8);
        } else if len <= u16::MAX as usize {
            frame.push(0x80 | 126);
            frame.extend_from_slice(&(len as u16).to_be_bytes());
        } else {
            frame.push(0x80 | 127);
            frame.extend_from_slice(&(len as u64).to_be_bytes());
        }
        let mut mask = [0u8; 4];
        random_bytes(&mut mask)?;
        frame.extend_from_slice(&mask);
        let start = frame.len();
        frame.extend_from_slice(payload);
        for (i, b) in frame[start..].iter_mut().enumerate() {
            *b ^= mask[i % 4];
        }
        self.stream.send_plaintext(&frame)?;
        flush_blocking(&mut self.stream, Duration::from_secs(30))
    }

    pub fn send_binary(&mut self, data: &[u8]) -> io::Result<()> {
        self.write_frame(OP_BINARY, data)
    }

    pub fn send_pong(&mut self, data: &[u8]) -> io::Result<()> {
        self.write_frame(OP_PONG, data)
    }

    pub fn send_ping(&mut self, data: &[u8]) -> io::Result<()> {
        self.write_frame(OP_PING, data)
    }

    pub fn send_close(&mut self) -> io::Result<()> {
        self.write_frame(OP_CLOSE, &[])
    }

    /// Parse the next complete frame already buffered in `rbuf`.
    pub fn next_frame(&mut self) -> io::Result<Option<Frame>> {
        parse_frame(&mut self.rbuf, &mut self.frag, &mut self.frag_opcode)
    }

    /// Blocking read of the next frame (used for the initial IP assignment).
    pub fn read_frame_blocking(&mut self, timeout: Duration) -> io::Result<Frame> {
        loop {
            self.pull_plaintext()?;
            if let Some(frame) = self.next_frame()? {
                return Ok(frame);
            }
            let rev = self.stream.poll_ready(POLLIN, timeout)?;
            if rev == 0 {
                return Err(io::Error::new(
                    io::ErrorKind::TimedOut,
                    "frame read timeout",
                ));
            }
            match self.read_tls_from_socket() {
                Ok(0) => {
                    return Err(io::Error::new(
                        io::ErrorKind::UnexpectedEof,
                        "connection closed",
                    ))
                }
                Ok(_) => {}
                Err(ref e) if e.kind() == io::ErrorKind::WouldBlock => {}
                Err(e) => return Err(e),
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn take(frame: io::Result<Option<Frame>>) -> Option<Frame> {
        frame.expect("parse ok")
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
    fn incomplete_frame_yields_none() {
        let mut rbuf = vec![0x82, 0x03, b'a'];
        let mut frag = Vec::new();
        let mut op = OP_BINARY;
        assert!(take(parse_frame(&mut rbuf, &mut frag, &mut op)).is_none());
    }
}
