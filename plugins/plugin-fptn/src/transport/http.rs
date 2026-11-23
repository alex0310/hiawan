use std::io::{self, Write};
use std::time::Duration;

use super::poll::{flush_blocking, PollStream, POLLIN};
use super::tls::TlsStream;

/// Browser-like headers mirroring upstream `RealBrowserHeaders()` (Linux/Chrome)
/// so the request looks like ordinary HTTPS web traffic. `Accept-Encoding` is
/// deliberately omitted: the client does not decompress responses, and
/// advertising gzip/br/zstd would make the server compress the body.
const BROWSER_HEADERS: &[(&str, &str)] = &[
    (
        "User-Agent",
        "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) \
         Chrome/134.0.0.0 Safari/537.36",
    ),
    ("Accept-Language", "en-US,en;q=0.9"),
    (
        "Accept",
        "text/html,application/xhtml+xml,application/xml;q=0.9,image/avif,image/webp,\
         image/apng,*/*;q=0.8,application/signed-exchange;v=b3;q=0.7",
    ),
    ("Referer", "https://www.google.com/"),
    (
        "Sec-Ch-Ua",
        "\"Not:A-Brand\";v=\"24\", \"Chromium\";v=\"134\"",
    ),
    ("Sec-Ch-Ua-Mobile", "?0"),
    ("Sec-Ch-Ua-Platform", "\"Linux\""),
    ("Upgrade-Insecure-Requests", "1"),
    ("Sec-Fetch-Site", "cross-site"),
    ("Sec-Fetch-Mode", "navigate"),
    ("Sec-Fetch-User", "?1"),
    ("Sec-Fetch-Dest", "document"),
    ("Priority", "u=0, i"),
];

pub struct Response {
    status: u16,
    headers: Vec<(String, String)>,
    body: Vec<u8>,
}

impl Response {
    pub fn status(&self) -> u16 {
        self.status
    }

    pub fn header(&self, name: &str) -> Option<&str> {
        self.headers
            .iter()
            .find(|(k, _)| k.eq_ignore_ascii_case(name))
            .map(|(_, v)| v.as_str())
    }

    pub fn body(&self) -> &[u8] {
        &self.body
    }

    pub fn body_str(&self) -> &str {
        std::str::from_utf8(&self.body).unwrap_or("")
    }
}

fn find_subslice(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    if needle.is_empty() || haystack.len() < needle.len() {
        return None;
    }
    haystack.windows(needle.len()).position(|w| w == needle)
}

/// Parse status line and header lines from the bytes preceding the blank line.
fn parse_status_and_headers(head: &[u8]) -> (u16, Vec<(String, String)>) {
    let text = String::from_utf8_lossy(head);
    let mut lines = text.split("\r\n");
    let status = lines
        .next()
        .and_then(|line| line.split(' ').nth(1))
        .and_then(|s| s.parse::<u16>().ok())
        .unwrap_or(0);
    let mut headers = Vec::new();
    for line in lines {
        if let Some((k, v)) = line.split_once(':') {
            headers.push((k.trim().to_string(), v.trim().to_string()));
        }
    }
    (status, headers)
}

fn header_value<'a>(headers: &'a [(String, String)], name: &str) -> Option<&'a str> {
    headers
        .iter()
        .find(|(k, _)| k.eq_ignore_ascii_case(name))
        .map(|(_, v)| v.as_str())
}

fn decode_chunked(data: &[u8]) -> Option<(Vec<u8>, usize)> {
    let mut out = Vec::new();
    let mut pos = 0usize;
    loop {
        let line_end = find_subslice(&data[pos..], b"\r\n")? + pos;
        let size_str = std::str::from_utf8(&data[pos..line_end])
            .ok()?
            .split(';')
            .next()?
            .trim();
        let size = usize::from_str_radix(size_str, 16).ok()?;
        pos = line_end + 2;
        if size == 0 {
            return Some((out, pos));
        }
        if data.len() < pos + size + 2 {
            return None;
        }
        out.extend_from_slice(&data[pos..pos + size]);
        pos += size + 2;
    }
}

/// Stream operations `request` needs. `TlsStream` implements this in
/// production; tests supply an in-memory stream with scripted responses.
pub trait HttpStream: PollStream {
    fn send_plaintext(&mut self, data: &[u8]) -> io::Result<()>;
    fn pull_plaintext(&mut self, out: &mut Vec<u8>) -> io::Result<()>;
    fn read_tls_from_socket(&mut self, out: &mut Vec<u8>) -> io::Result<usize>;
}

impl HttpStream for TlsStream {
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

/// Perform a single HTTP/1.1 request over an established TLS stream.
pub fn request<S: HttpStream>(
    stream: &mut S,
    host_header: &str,
    method: &str,
    path: &str,
    extra: &[(&str, String)],
    body: Option<&[u8]>,
    timeout: Duration,
) -> io::Result<Response> {
    let mut req = Vec::new();
    write!(req, "{} {} HTTP/1.1\r\n", method, path)?;
    write!(req, "Host: {}\r\n", host_header)?;
    for (k, v) in BROWSER_HEADERS {
        write!(req, "{}: {}\r\n", k, v)?;
    }
    req.extend_from_slice(b"Connection: close\r\n");
    for (k, v) in extra {
        write!(req, "{}: {}\r\n", k, v)?;
    }
    if let Some(b) = body {
        write!(req, "Content-Length: {}\r\n", b.len())?;
    }
    req.extend_from_slice(b"\r\n");
    if let Some(b) = body {
        req.extend_from_slice(b);
    }

    stream.send_plaintext(&req)?;
    flush_blocking(stream, timeout)?;

    let mut raw: Vec<u8> = Vec::new();
    let mut head_end: Option<usize> = None;
    let mut status = 0u16;
    let mut headers: Vec<(String, String)> = Vec::new();
    let mut content_length: Option<usize> = None;
    let mut chunked = false;

    loop {
        stream.pull_plaintext(&mut raw)?;

        if head_end.is_none() {
            if let Some(p) = find_subslice(&raw, b"\r\n\r\n") {
                let end = p + 4;
                head_end = Some(end);
                let (s, h) = parse_status_and_headers(&raw[..p]);
                status = s;
                headers = h;
                chunked = header_value(&headers, "transfer-encoding")
                    .map(|v| v.to_ascii_lowercase().contains("chunked"))
                    .unwrap_or(false);
                content_length = header_value(&headers, "content-length")
                    .and_then(|v| v.trim().parse::<usize>().ok());
            }
        }

        if let Some(hl) = head_end {
            let body = &raw[hl..];
            if chunked {
                if decode_chunked(body).is_some() {
                    break;
                }
            } else if let Some(cl) = content_length {
                if body.len() >= cl {
                    break;
                }
            }
        }

        let rev = stream.poll_ready(POLLIN, timeout)?;
        if rev == 0 {
            if head_end.is_some() {
                break;
            }
            return Err(io::Error::new(io::ErrorKind::TimedOut, "read timeout"));
        }
        match stream.read_tls_from_socket(&mut raw) {
            Ok(0) => break,
            Ok(_) => {}
            Err(ref e) if e.kind() == io::ErrorKind::WouldBlock => {}
            Err(e) => return Err(e),
        }
    }

    let hl = head_end.ok_or_else(|| {
        io::Error::new(
            io::ErrorKind::UnexpectedEof,
            "connection closed before headers",
        )
    })?;

    let body = if chunked {
        decode_chunked(&raw[hl..])
            .map(|(b, _)| b)
            .unwrap_or_default()
    } else if let Some(cl) = content_length {
        let body = &raw[hl..];
        body[..cl.min(body.len())].to_vec()
    } else {
        raw[hl..].to_vec()
    };

    Ok(Response {
        status,
        headers,
        body,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::cell::Cell;
    use std::collections::VecDeque;
    use std::os::fd::RawFd;

    #[test]
    fn response_accessors() {
        let r = Response {
            status: 200,
            headers: vec![("Content-Type".into(), "text/plain".into())],
            body: b"hello".to_vec(),
        };
        assert_eq!(r.status(), 200);
        assert_eq!(r.header("content-type"), Some("text/plain"));
        assert_eq!(r.header("missing"), None);
        assert_eq!(r.body(), b"hello");
        assert_eq!(r.body_str(), "hello");
        let bad = Response {
            status: 0,
            headers: Vec::new(),
            body: vec![0xff],
        };
        assert_eq!(bad.body_str(), "");
    }

    #[test]
    fn subslice_search() {
        assert_eq!(find_subslice(b"a\r\n\r\nb", b"\r\n\r\n"), Some(1));
        assert_eq!(find_subslice(b"abc", b""), None);
        assert_eq!(find_subslice(b"ab", b"abc"), None);
        assert_eq!(find_subslice(b"abc", b"z"), None);
    }

    #[test]
    fn parses_status_headers_and_header_values() {
        let (status, headers) = parse_status_and_headers(
            b"HTTP/1.1 404 Not Found\r\nX-Test: value\r\nNoColon\r\n Content-Length : 7",
        );
        assert_eq!(status, 404);
        assert_eq!(headers.len(), 2);
        assert_eq!(header_value(&headers, "x-test"), Some("value"));
        assert_eq!(header_value(&headers, "content-length"), Some("7"));
        assert_eq!(header_value(&headers, "missing"), None);
        assert_eq!(parse_status_and_headers(b"nonsense").0, 0);
    }

    #[test]
    fn decodes_chunked_body() {
        let data = b"5; ext=1\r\nhello\r\n3\r\nabc\r\n0\r\n\r\n";
        let (body, used) = decode_chunked(data).unwrap();
        assert_eq!(body, b"helloabc");
        assert_eq!(&data[used..], b"\r\n");
        assert!(decode_chunked(b"zz\r\n").is_none());
        assert!(decode_chunked(b"5\r\nshort").is_none());
        assert!(decode_chunked(b"").is_none());
    }

    struct FakeStream {
        sent: Vec<u8>,
        incoming: VecDeque<Vec<u8>>,
        revents: Cell<i16>,
    }

    impl PollStream for FakeStream {
        fn raw_fd(&self) -> RawFd {
            -1
        }
        fn flush_tls(&mut self) -> io::Result<()> {
            Ok(())
        }
        fn wants_write(&self) -> bool {
            false
        }
        fn poll_ready(&self, events: i16, _timeout: Duration) -> io::Result<i16> {
            assert_eq!(events, POLLIN);
            Ok(self.revents.get())
        }
    }

    impl HttpStream for FakeStream {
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
        fn read_tls_from_socket(&mut self, _out: &mut Vec<u8>) -> io::Result<usize> {
            Ok(0)
        }
    }

    #[test]
    fn request_builds_request_and_parses_response() {
        let response = b"HTTP/1.1 200 OK\r\nContent-Length: 5\r\nTransfer-Encoding: chunked\r\n\r\n5\r\nhello\r\n0\r\n\r\n";
        let mut stream = FakeStream {
            sent: Vec::new(),
            incoming: VecDeque::from([response.to_vec()]),
            revents: Cell::new(1),
        };
        let resp = request(
            &mut stream,
            "example.com",
            "POST",
            "/x",
            &[("X-Extra", "value".into())],
            Some(b"body"),
            Duration::from_millis(1),
        )
        .unwrap();
        assert_eq!(resp.status(), 200);
        assert_eq!(resp.header("Content-Length"), Some("5"));
        assert_eq!(resp.body_str(), "hello");
        let sent = String::from_utf8(stream.sent).unwrap();
        assert!(sent.starts_with("POST /x HTTP/1.1\r\nHost: example.com\r\n"));
        assert!(sent.contains("X-Extra: value\r\n"));
        assert!(sent.contains("Content-Length: 4\r\n"));
        assert!(sent.ends_with("\r\n\r\nbody"));
    }

    #[test]
    fn request_uses_content_length() {
        let response = b"HTTP/1.1 201 Created\r\nContent-Length: 3\r\n\r\nabcdef";
        let mut stream = FakeStream {
            sent: Vec::new(),
            incoming: VecDeque::from([response.to_vec()]),
            revents: Cell::new(1),
        };
        assert_eq!(PollStream::raw_fd(&stream), -1);
        let resp = request(&mut stream, "h", "GET", "/", &[], None, Duration::ZERO).unwrap();
        assert_eq!(resp.status(), 201);
        assert_eq!(resp.body(), b"abc");
    }

    #[test]
    fn request_reports_missing_headers() {
        let mut stream = FakeStream {
            sent: Vec::new(),
            incoming: VecDeque::from([Vec::new()]),
            revents: Cell::new(1),
        };
        let err = request(
            &mut stream,
            "h",
            "GET",
            "/",
            &[],
            None,
            Duration::from_millis(1),
        )
        .err()
        .unwrap();
        assert_eq!(err.kind(), io::ErrorKind::UnexpectedEof);
    }

    #[test]
    fn request_times_out_without_headers() {
        let mut stream = FakeStream {
            sent: Vec::new(),
            incoming: VecDeque::from([Vec::new()]),
            revents: Cell::new(0),
        };
        let err = request(&mut stream, "h", "GET", "/", &[], None, Duration::ZERO)
            .err()
            .unwrap();
        assert_eq!(err.kind(), io::ErrorKind::TimedOut);
    }
}
