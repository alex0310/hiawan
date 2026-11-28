//! Probe tests with in-memory byte streams: no sockets, no TLS handshake, no DNS.

use super::super::parse::{parse_uri, ParseOptions};
use super::*;

struct MockStream {
    input: Vec<u8>,
    pos: usize,
    written: Vec<u8>,
    fail_write: bool,
    chunk: usize,
    read_err: Option<io::ErrorKind>,
}

impl MockStream {
    fn with_input(input: Vec<u8>) -> Self {
        Self {
            input,
            pos: 0,
            written: Vec::new(),
            fail_write: false,
            chunk: 0,
            read_err: None,
        }
    }

    fn failing() -> Self {
        Self {
            input: Vec::new(),
            pos: 0,
            written: Vec::new(),
            fail_write: true,
            chunk: 0,
            read_err: None,
        }
    }

    fn with_chunk(input: Vec<u8>, chunk: usize) -> Self {
        let mut s = Self::with_input(input);
        s.chunk = chunk;
        s
    }

    fn with_read_err(kind: io::ErrorKind) -> Self {
        let mut s = Self::with_input(Vec::new());
        s.read_err = Some(kind);
        s
    }
}

impl Read for MockStream {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        if let Some(kind) = self.read_err.take() {
            return Err(io::Error::new(kind, "mock read failure"));
        }
        let rest = &self.input[self.pos..];
        if rest.is_empty() {
            return Ok(0);
        }
        let limit = if self.chunk == 0 {
            buf.len()
        } else {
            self.chunk
        };
        let n = rest.len().min(buf.len()).min(limit);
        buf[..n].copy_from_slice(&rest[..n]);
        self.pos += n;
        Ok(n)
    }
}

impl Write for MockStream {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        if self.fail_write {
            return Err(io::Error::new(
                io::ErrorKind::BrokenPipe,
                "mock write failure",
            ));
        }
        self.written.extend_from_slice(buf);
        Ok(buf.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

fn dns_response() -> Vec<u8> {
    let mut response = build_query("example.com", 1).unwrap();
    response[2] |= 0x80; // QR bit: this is a response, RCODE stays NOERROR
    response
}

fn framed_dot_response() -> Vec<u8> {
    let body = dns_response();
    let len = (body.len() as u16).to_be_bytes();
    let mut framed = len.to_vec();
    framed.extend_from_slice(&body);
    framed
}

fn http_doh_response() -> Vec<u8> {
    let body = dns_response();
    let header = format!(
        "HTTP/1.1 200 OK\r\nContent-Type: application/dns-message\r\nContent-Length: {}\r\n\r\n",
        body.len()
    );
    let mut response = header.into_bytes();
    response.extend_from_slice(&body);
    response
}

fn connect_dot(_addr: SocketAddr, _sni: &str, _timeout: Duration) -> io::Result<Box<dyn IoStream>> {
    Ok(Box::new(MockStream::with_input(framed_dot_response())))
}

fn connect_doh(_addr: SocketAddr, _sni: &str, _timeout: Duration) -> io::Result<Box<dyn IoStream>> {
    Ok(Box::new(MockStream::with_input(http_doh_response())))
}

fn connect_truncated(
    _addr: SocketAddr,
    _sni: &str,
    _timeout: Duration,
) -> io::Result<Box<dyn IoStream>> {
    // One byte of DNS payload is not enough for parse_rcode.
    Ok(Box::new(MockStream::with_input(vec![0, 1, 0])))
}

fn connect_no_header(
    _addr: SocketAddr,
    _sni: &str,
    _timeout: Duration,
) -> io::Result<Box<dyn IoStream>> {
    Ok(Box::new(MockStream::with_input(b"not http".to_vec())))
}

fn connect_write_error(
    _addr: SocketAddr,
    _sni: &str,
    _timeout: Duration,
) -> io::Result<Box<dyn IoStream>> {
    Ok(Box::new(MockStream::failing()))
}

fn connect_error(
    _addr: SocketAddr,
    _sni: &str,
    _timeout: Duration,
) -> io::Result<Box<dyn IoStream>> {
    Err(io::Error::other("mock connect failure"))
}

fn spec(protocol: &str) -> UpstreamSpec {
    let mut spec = parse_uri(
        "https://127.0.0.1/dns-query#localhost",
        &ParseOptions::default(),
    )
    .unwrap();
    spec.protocol = protocol.to_string();
    spec
}

#[test]
fn injected_transports_cover_dot_and_doh_paths() {
    let ip: IpAddr = "127.0.0.1".parse().unwrap();
    let timeout = Duration::from_millis(10);

    let dot = spec("dot");
    let ok = probe_candidate_with(&dot, ip, timeout, connect_dot).unwrap();
    assert_eq!(ok.ip, ip);

    let err = probe_candidate_with(&dot, ip, timeout, connect_truncated).unwrap_err();
    assert_eq!(err.stage, "dns");
    let err = probe_candidate_with(&dot, ip, timeout, connect_write_error).unwrap_err();
    assert_eq!(err.stage, "dns");
    assert!(err.detail.contains("mock write failure"));
    let err = probe_candidate_with(&dot, ip, timeout, connect_error).unwrap_err();
    assert_eq!(err.stage, "tls");

    let doh = spec("doh");
    let ok = probe_candidate_with(&doh, ip, timeout, connect_doh).unwrap();
    assert_eq!(ok.ip, ip);
    let err = probe_candidate_with(&doh, ip, timeout, connect_no_header).unwrap_err();
    assert_eq!(err.stage, "dns");
    assert!(err.detail.contains("no http header end"), "{}", err.detail);
}

#[test]
fn tls_and_query_helpers_report_local_errors() {
    assert!(server_name("").is_err());
    assert!(server_name("localhost").is_ok());
    assert!(client_conn_error(rustls::Error::General("boom".into()))
        .to_string()
        .contains("boom"));
    assert!(build_probe_query("").is_err());
    assert_eq!(
        build_probe_query("example.com").unwrap(),
        build_query("example.com", 1).unwrap()
    );
}

#[test]
fn read_full_reports_short_input() {
    let mut stream = MockStream::with_input(vec![1, 2]);
    let mut buf = [0u8; 4];
    assert!(read_full(&mut stream, &mut buf).is_err());
    let mut stream = MockStream::with_input(vec![1, 2, 3, 4]);
    assert!(read_full(&mut stream, &mut buf).is_ok());
    assert_eq!(buf, [1, 2, 3, 4]);
}

fn dns_response_with_rcode(rcode: u8) -> Vec<u8> {
    let mut response = build_query("example.com", 1).unwrap();
    response[2] |= 0x80;
    response[3] |= rcode;
    response
}

fn framed(body: Vec<u8>) -> Vec<u8> {
    let len = (body.len() as u16).to_be_bytes();
    let mut framed = len.to_vec();
    framed.extend_from_slice(&body);
    framed
}

fn http(status: &str, headers: &str, body: &[u8]) -> Vec<u8> {
    let mut out = format!("HTTP/1.1 {status}\r\n{headers}\r\n\r\n").into_bytes();
    out.extend_from_slice(body);
    out
}

fn connector_for(
    data: Vec<u8>,
    chunk: usize,
) -> impl Fn(SocketAddr, &str, Duration) -> io::Result<Box<dyn IoStream>> {
    move |_, _, _| Ok(Box::new(MockStream::with_chunk(data.clone(), chunk)))
}

fn failing_read(
    kind: io::ErrorKind,
) -> impl Fn(SocketAddr, &str, Duration) -> io::Result<Box<dyn IoStream>> {
    move |_, _, _| Ok(Box::new(MockStream::with_read_err(kind)))
}

#[test]
fn unsupported_protocol_and_nonzero_rcode_are_reported() {
    let ip: IpAddr = "127.0.0.1".parse().unwrap();
    let timeout = Duration::from_millis(10);

    let mut unsupported = spec("dot");
    unsupported.protocol = "udp".into();
    let err = probe_candidate_with(&unsupported, ip, timeout, connect_dot).unwrap_err();
    assert_eq!(err.stage, "dns");
    assert!(err.detail.contains("unsupported protocol"));

    let err = probe_candidate_with(
        &spec("dot"),
        ip,
        timeout,
        connector_for(framed(dns_response_with_rcode(3)), 0),
    )
    .unwrap_err();
    assert_eq!(err.stage, "dns");
    assert!(err.detail.contains("RCODE=3"));
}

#[test]
fn dot_covers_empty_response_partial_reads_and_eof() {
    let ip: IpAddr = "127.0.0.1".parse().unwrap();
    let timeout = Duration::from_millis(10);

    let err =
        probe_candidate_with(&spec("dot"), ip, timeout, connector_for(vec![0, 0], 0)).unwrap_err();
    assert!(err.detail.contains("empty dot response"));

    let ok = probe_candidate_with(
        &spec("dot"),
        ip,
        timeout,
        connector_for(framed(dns_response()), 1),
    )
    .unwrap();
    assert_eq!(ok.ip, ip);

    let err = probe_candidate_with(
        &spec("dot"),
        ip,
        timeout,
        connector_for(vec![0, 5, 1, 2], 1),
    )
    .unwrap_err();
    assert!(err.detail.contains("eof") || err.detail.contains("parse"));
}

#[test]
fn doh_covers_status_length_and_read_error_paths() {
    let ip: IpAddr = "127.0.0.1".parse().unwrap();
    let timeout = Duration::from_millis(10);

    let big = vec![0u8; 70_000];
    let err = probe_candidate_with(&spec("doh"), ip, timeout, connector_for(big, 0)).unwrap_err();
    assert!(err.detail.contains("response too large"));

    let forbidden = http("403 Forbidden", "Content-Length: 0", b"");
    let err =
        probe_candidate_with(&spec("doh"), ip, timeout, connector_for(forbidden, 0)).unwrap_err();
    assert!(err.detail.contains("http status"), "detail={}", err.detail);

    let short = http("200 OK", "Content-Length: 100", b"ABCD");
    let err = probe_candidate_with(&spec("doh"), ip, timeout, connector_for(short, 0)).unwrap_err();
    assert!(err.detail.contains("short body"));

    let no_len = http(
        "200 OK",
        "Content-Type: application/dns-message",
        &dns_response(),
    );
    let ok = probe_candidate_with(&spec("doh"), ip, timeout, connector_for(no_len, 3)).unwrap();
    assert_eq!(ok.ip, ip);

    let err = probe_candidate_with(
        &spec("doh"),
        ip,
        timeout,
        failing_read(io::ErrorKind::WouldBlock),
    )
    .unwrap_err();
    assert!(err.detail.contains("no http header end"));

    let err = probe_candidate_with(
        &spec("doh"),
        ip,
        timeout,
        failing_read(io::ErrorKind::ConnectionReset),
    )
    .unwrap_err();
    assert!(err.detail.contains("mock read failure"));
}

#[test]
fn read_full_propagates_read_errors() {
    let mut stream = MockStream::with_read_err(io::ErrorKind::ConnectionReset);
    let mut buf = [0u8; 2];
    assert!(read_full(&mut stream, &mut buf).is_err());
}
