//! Тесты зашифрованного DNS на in-memory потоках.

use super::*;
use std::io::{Cursor, Read, Write};

/// Separate request/response buffers so in-memory streams can be used
/// for protocols that write a request before reading a response.
struct MemStream {
    input: Cursor<Vec<u8>>,
    output: Vec<u8>,
}

impl MemStream {
    fn new(input: Vec<u8>) -> Self {
        MemStream {
            input: Cursor::new(input),
            output: Vec::new(),
        }
    }
}

impl Read for MemStream {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        self.input.read(buf)
    }
}

impl Write for MemStream {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        self.output.extend_from_slice(buf);
        Ok(buf.len())
    }
    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

#[test]
fn decode_base64_basic() {
    let decode = hiawan_plugin_sdk::base64::decode_opt;
    assert_eq!(decode("AQID").unwrap(), vec![1, 2, 3]);
    assert_eq!(decode("TQ==").unwrap(), b"M".to_vec());
    assert!(decode("!bad!").is_none());
}
#[test]
fn parse_doh_resp_ok() {
    let resp = b"HTTP/1.1 200 OK\r\nContent-Length: 4\r\n\r\nABCD";
    assert_eq!(parse_doh_response(resp).unwrap().unwrap(), b"ABCD");
}
#[test]
fn parse_doh_resp_bad_status() {
    let resp = b"HTTP/1.1 500 ERR\r\nContent-Length: 0\r\n\r\n";
    assert!(parse_doh_response(resp).unwrap().is_none());
}
#[test]
fn find_hdr_end_works() {
    assert_eq!(find_hdr_end(b"a\r\n\r\nb"), Some(5));
    assert_eq!(find_hdr_end(b"abc"), None);
}

#[test]
fn ca_store_helpers() {
    let mut store = RootCertStore::empty();
    add_pem_certs(&mut store, TEST_CA_PEM.as_bytes());
    assert!(!store.is_empty());
    drop(load_roots());
}

#[test]
fn tls_config_and_error_helpers() {
    seed_test_roots();
    assert!(tls_config().is_ok());
    assert_eq!(invalid_sni_error().kind(), io::ErrorKind::InvalidInput);
    let e = tls_conn_error(rustls::Error::General("boom".into()));
    assert!(e.to_string().contains("boom"));
}

#[test]
fn connect_tls_rejects_bad_sni() {
    seed_test_roots();
    let err = match connect_tls(
        "127.0.0.1:1".parse().unwrap(),
        "",
        Duration::from_millis(100),
    ) {
        Ok(_) => panic!("empty sni must be rejected"),
        Err(e) => e,
    };
    assert_eq!(err.kind(), io::ErrorKind::InvalidInput);
}

#[test]
fn encrypted_dns_over_memory_streams() {
    let mut response = Vec::new();
    response.extend_from_slice(&3u16.to_be_bytes());
    response.extend_from_slice(b"abc");
    let mut dot = MemStream::new(response);
    let resp = forward_dot_conn(&mut dot, b"query", Duration::from_millis(100))
        .unwrap()
        .unwrap();
    assert_eq!(resp, b"abc");
    assert_eq!(dot.output.len(), 2 + 5);

    let mut doh = MemStream::new(b"HTTP/1.1 200 OK\r\nContent-Length: 4\r\n\r\nABCD".to_vec());
    let resp = forward_doh_conn(&mut doh, "example.com", "/dns-query", b"q")
        .unwrap()
        .unwrap();
    assert_eq!(resp, b"ABCD");
    assert!(String::from_utf8_lossy(&doh.output).contains("POST /dns-query HTTP/1.1"));

    let mut short = Cursor::new(vec![1u8, 2]);
    let mut buf = [0u8; 3];
    assert!(!read_full(&mut short, &mut buf).unwrap());
}

struct FaultStream {
    kind: io::ErrorKind,
}

impl Read for FaultStream {
    fn read(&mut self, _buf: &mut [u8]) -> io::Result<usize> {
        Err(io::Error::new(self.kind, "fault injection"))
    }
}

impl Write for FaultStream {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        Ok(buf.len())
    }
    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

#[test]
fn encrypted_dns_empty_and_error_paths() {
    let mut empty = MemStream::new(Vec::new());
    assert!(forward_dot_conn(&mut empty, b"q", Duration::from_millis(1))
        .unwrap()
        .is_none());

    let mut zero = MemStream::new(vec![0, 0]);
    assert!(forward_dot_conn(&mut zero, b"q", Duration::from_millis(1))
        .unwrap()
        .is_none());

    let mut short = MemStream::new(vec![0, 3, 1, 2]);
    assert!(forward_dot_conn(&mut short, b"q", Duration::from_millis(1))
        .unwrap()
        .is_none());

    let huge = vec![0u8; 70_000];
    let mut big = MemStream::new(huge);
    assert!(
        forward_doh_conn(&mut big, "example.com", "/dns-query", b"q")
            .unwrap()
            .is_none()
    );

    let mut no_header = MemStream::new(b"not http".to_vec());
    assert!(
        forward_doh_conn(&mut no_header, "example.com", "/dns-query", b"q")
            .unwrap()
            .is_none()
    );

    let mut forbidden =
        MemStream::new(b"HTTP/1.1 403 Forbidden\r\nContent-Length: 0\r\n\r\n".to_vec());
    assert!(
        forward_doh_conn(&mut forbidden, "example.com", "/dns-query", b"q")
            .unwrap()
            .is_none()
    );

    let mut truncated =
        MemStream::new(b"HTTP/1.1 200 OK\r\nContent-Length: 100\r\n\r\nABCD".to_vec());
    assert!(
        forward_doh_conn(&mut truncated, "example.com", "/dns-query", b"q")
            .unwrap()
            .is_none()
    );

    let mut no_len = MemStream::new(b"HTTP/1.1 200 OK\r\nConnection: close\r\n\r\nABCD".to_vec());
    assert_eq!(
        forward_doh_conn(&mut no_len, "example.com", "/dns-query", b"q")
            .unwrap()
            .unwrap(),
        b"ABCD"
    );

    let mut would_block = FaultStream {
        kind: io::ErrorKind::WouldBlock,
    };
    assert!(
        forward_doh_conn(&mut would_block, "example.com", "/dns-query", b"q")
            .unwrap()
            .is_none()
    );

    let mut broken = FaultStream {
        kind: io::ErrorKind::ConnectionReset,
    };
    let err = forward_doh_conn(&mut broken, "example.com", "/dns-query", b"q").unwrap_err();
    assert_eq!(err.kind(), io::ErrorKind::ConnectionReset);

    let mut buf = [0u8; 2];
    let mut would_block = FaultStream {
        kind: io::ErrorKind::WouldBlock,
    };
    assert!(!read_full(&mut would_block, &mut buf).unwrap());
    let mut broken = FaultStream {
        kind: io::ErrorKind::ConnectionReset,
    };
    assert!(read_full(&mut broken, &mut buf).is_err());
}

#[test]
fn connect_and_forward_over_local_tcp() {
    seed_test_roots();
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    let server = std::thread::spawn(move || {
        for _ in 0..3 {
            if let Ok((sock, _)) = listener.accept() {
                drop(sock);
            }
        }
    });
    let timeout = Duration::from_millis(200);
    assert!(connect_tls(addr, "localhost", timeout).is_ok());
    let _ = forward_dot(addr, "localhost", b"q", timeout);
    let _ = forward_doh(
        addr,
        "example.com",
        "/dns-query",
        "localhost",
        b"q",
        timeout,
    );
    server.join().unwrap();
}
