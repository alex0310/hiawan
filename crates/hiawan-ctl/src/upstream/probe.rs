//! Активная проверка кандидата: TCP + TLS + DNS probe.

use super::parse::UpstreamSpec;
use super::resolve::{build_query, parse_rcode};
use rustls::pki_types::{CertificateDer, ServerName};
use rustls::{ClientConfig, ClientConnection, RootCertStore, StreamOwned};
use std::fs;
use std::io::{self, Read, Write};
use std::net::{IpAddr, SocketAddr, TcpStream};
use std::os::unix::io::FromRawFd;
use std::sync::{Arc, OnceLock};
use std::time::Duration;

static ROOTS: OnceLock<RootCertStore> = OnceLock::new();
static TLS_CFG: OnceLock<Arc<ClientConfig>> = OnceLock::new();

/// In-memory doubles implement the same byte-oriented interface as the TLS
/// stream; production still uses `StreamOwned<ClientConnection, TcpStream>`.
trait IoStream: Read + Write {}
impl<T: Read + Write> IoStream for T {}

type Connector = fn(SocketAddr, &str, Duration) -> io::Result<Box<dyn IoStream>>;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProbeOk {
    pub ip: IpAddr,
    pub rtt_ms: u128,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProbeErr {
    pub ip: IpAddr,
    pub stage: &'static str,
    pub detail: String,
}

pub fn probe_candidate(
    spec: &UpstreamSpec,
    ip: IpAddr,
    timeout: Duration,
) -> Result<ProbeOk, ProbeErr> {
    probe_candidate_with(spec, ip, timeout, connect_tls)
}

fn probe_candidate_with(
    spec: &UpstreamSpec,
    ip: IpAddr,
    timeout: Duration,
    connect: Connector,
) -> Result<ProbeOk, ProbeErr> {
    let start = std::time::Instant::now();
    let addr = SocketAddr::new(ip, spec.port);
    let sni = spec.sni.as_deref().unwrap_or(&spec.address);
    let mut tls = connect(addr, sni, timeout).map_err(|e| ProbeErr {
        ip,
        stage: "tls",
        detail: e.to_string(),
    })?;
    let stream: &mut dyn IoStream = tls.as_mut();
    let resp = match spec.protocol.as_str() {
        "dot" => probe_dot(stream, timeout),
        "doh" => probe_doh(
            stream,
            sni,
            spec.path.as_deref().unwrap_or("/dns-query"),
            timeout,
        ),
        _ => Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "unsupported protocol for probe",
        )),
    }
    .map_err(|e| ProbeErr {
        ip,
        stage: "dns",
        detail: e.to_string(),
    })?;
    let rcode = parse_rcode(&resp).map_err(|e| ProbeErr {
        ip,
        stage: "dns",
        detail: e,
    })?;
    if rcode != 0 {
        return Err(ProbeErr {
            ip,
            stage: "dns",
            detail: format!("RCODE={rcode}"),
        });
    }
    Ok(ProbeOk {
        ip,
        rtt_ms: start.elapsed().as_millis(),
    })
}

fn tls_config() -> io::Result<Arc<ClientConfig>> {
    if let Some(c) = TLS_CFG.get() {
        return Ok(Arc::clone(c));
    }
    let roots = ROOTS.get_or_init(load_roots);
    if roots.is_empty() {
        return Err(io::Error::new(
            io::ErrorKind::NotFound,
            "no CA certs loaded",
        ));
    }
    let cfg = ClientConfig::builder()
        .with_root_certificates(roots.clone())
        .with_no_client_auth();
    let arc = Arc::new(cfg);
    let _ = TLS_CFG.set(Arc::clone(&arc));
    Ok(TLS_CFG.get().cloned().unwrap_or(arc))
}

fn load_roots() -> RootCertStore {
    let mut store = RootCertStore::empty();
    for path in [
        "/etc/ssl/certs/ca-certificates.crt",
        "/etc/ssl/cert.pem",
        "/etc/pki/tls/certs/ca-bundle.crt",
    ] {
        if let Ok(pem) = fs::read(path) {
            add_pem_certs(&mut store, &pem);
            if !store.is_empty() {
                break;
            }
        }
    }
    store
}

fn add_pem_certs(store: &mut RootCertStore, pem: &[u8]) {
    let s = String::from_utf8_lossy(pem);
    let mut rest = s.as_ref();
    while let Some(start) = rest.find("-----BEGIN CERTIFICATE-----") {
        rest = &rest[start + 27..];
        let Some(end) = rest.find("-----END CERTIFICATE-----") else {
            break;
        };
        let b64: String = rest[..end].chars().filter(|c| !c.is_whitespace()).collect();
        rest = &rest[end + 25..];
        if let Some(der) = decode_base64(&b64) {
            let _ = store.add(CertificateDer::from(der));
        }
    }
}

fn decode_base64(s: &str) -> Option<Vec<u8>> {
    let mut out = Vec::with_capacity(s.len() * 3 / 4);
    let mut val: u32 = 0;
    let mut bits: u32 = 0;
    for b in s.bytes() {
        let v = match b {
            b'A'..=b'Z' => b - b'A',
            b'a'..=b'z' => b - b'a' + 26,
            b'0'..=b'9' => b - b'0' + 52,
            b'+' => 62,
            b'/' => 63,
            b'=' => break,
            _ => return None,
        } as u32;
        val = (val << 6) | v;
        bits += 6;
        if bits >= 8 {
            bits -= 8;
            out.push(((val >> bits) & 0xFF) as u8);
        }
    }
    Some(out)
}

fn server_name(sni: &str) -> io::Result<ServerName<'static>> {
    ServerName::try_from(sni.to_string())
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "bad sni"))
}

fn client_conn_error(e: rustls::Error) -> io::Error {
    io::Error::other(e.to_string())
}

fn connect_tls(addr: SocketAddr, sni: &str, timeout: Duration) -> io::Result<Box<dyn IoStream>> {
    let cfg = tls_config()?;
    let name = server_name(sni)?;
    let tcp = connect_marked_timeout(addr, timeout)?;
    tcp.set_read_timeout(Some(timeout))?;
    tcp.set_write_timeout(Some(timeout))?;
    tcp.set_nodelay(true)?;
    let conn = ClientConnection::new(cfg, name).map_err(client_conn_error)?;
    Ok(Box::new(StreamOwned::new(conn, tcp)))
}

fn connect_marked_timeout(addr: SocketAddr, timeout: Duration) -> io::Result<TcpStream> {
    let domain = if addr.is_ipv4() {
        libc::AF_INET
    } else {
        libc::AF_INET6
    };
    let fd = unsafe { libc::socket(domain, libc::SOCK_STREAM | libc::SOCK_CLOEXEC, 0) };
    if fd < 0 {
        return Err(io::Error::last_os_error());
    }
    let mark: libc::c_uint = hiawan_core::mark::HIAWAN_BYPASS_BIT as libc::c_uint;
    unsafe {
        let _ = libc::setsockopt(
            fd,
            libc::SOL_SOCKET,
            libc::SO_MARK,
            &mark as *const _ as *const libc::c_void,
            std::mem::size_of::<libc::c_uint>() as libc::socklen_t,
        );
        let flags = libc::fcntl(fd, libc::F_GETFL, 0);
        if flags >= 0 {
            let _ = libc::fcntl(fd, libc::F_SETFL, flags | libc::O_NONBLOCK);
        }
    }
    let ret = match addr {
        SocketAddr::V4(v4) => {
            let sa = libc::sockaddr_in {
                sin_family: libc::AF_INET as _,
                sin_port: v4.port().to_be(),
                sin_addr: libc::in_addr {
                    s_addr: u32::from(*v4.ip()).to_be(),
                },
                sin_zero: [0; 8],
            };
            unsafe {
                libc::connect(
                    fd,
                    &sa as *const libc::sockaddr_in as *const libc::sockaddr,
                    std::mem::size_of::<libc::sockaddr_in>() as libc::socklen_t,
                )
            }
        }
        SocketAddr::V6(v6) => {
            let sa = libc::sockaddr_in6 {
                sin6_family: libc::AF_INET6 as _,
                sin6_port: v6.port().to_be(),
                sin6_flowinfo: v6.flowinfo(),
                sin6_addr: libc::in6_addr {
                    s6_addr: v6.ip().octets(),
                },
                sin6_scope_id: v6.scope_id(),
            };
            unsafe {
                libc::connect(
                    fd,
                    &sa as *const libc::sockaddr_in6 as *const libc::sockaddr,
                    std::mem::size_of::<libc::sockaddr_in6>() as libc::socklen_t,
                )
            }
        }
    };
    finish_connect(fd, ret, timeout)
}

fn finish_connect(fd: libc::c_int, ret: libc::c_int, timeout: Duration) -> io::Result<TcpStream> {
    if ret < 0 {
        let err = io::Error::last_os_error();
        if err.raw_os_error() != Some(libc::EINPROGRESS) {
            unsafe {
                libc::close(fd);
            }
            return Err(err);
        }
        let mut pfd = libc::pollfd {
            fd,
            events: libc::POLLOUT,
            revents: 0,
        };
        let ms = timeout.as_millis().min(i32::MAX as u128) as libc::c_int;
        let pr = unsafe { libc::poll(&mut pfd, 1, ms) };
        if pr <= 0 {
            unsafe {
                libc::close(fd);
            }
            return Err(if pr == 0 {
                io::Error::new(io::ErrorKind::TimedOut, "connect timeout")
            } else {
                io::Error::last_os_error()
            });
        }
        let mut so_err: libc::c_int = 0;
        let mut len = std::mem::size_of::<libc::c_int>() as libc::socklen_t;
        let rc = unsafe {
            libc::getsockopt(
                fd,
                libc::SOL_SOCKET,
                libc::SO_ERROR,
                &mut so_err as *mut _ as *mut libc::c_void,
                &mut len,
            )
        };
        if rc < 0 || so_err != 0 {
            unsafe {
                libc::close(fd);
            }
            return Err(io::Error::from_raw_os_error(if rc < 0 {
                io::Error::last_os_error()
                    .raw_os_error()
                    .unwrap_or(libc::EIO)
            } else {
                so_err
            }));
        }
    }
    unsafe {
        let flags = libc::fcntl(fd, libc::F_GETFL, 0);
        if flags >= 0 {
            let _ = libc::fcntl(fd, libc::F_SETFL, flags & !libc::O_NONBLOCK);
        }
    }
    Ok(unsafe { TcpStream::from_raw_fd(fd) })
}

fn build_probe_query(host: &str) -> io::Result<Vec<u8>> {
    build_query(host, 1).map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, e))
}

fn probe_dot(tls: &mut dyn IoStream, _timeout: Duration) -> io::Result<Vec<u8>> {
    let q = build_probe_query("example.com")?;
    let len = (q.len() as u16).to_be_bytes();
    tls.write_all(&len)?;
    tls.write_all(&q)?;
    tls.flush()?;
    let mut lb = [0u8; 2];
    read_full(tls, &mut lb)?;
    let n = u16::from_be_bytes(lb) as usize;
    if n == 0 {
        return Err(io::Error::new(
            io::ErrorKind::UnexpectedEof,
            "empty dot response",
        ));
    }
    let mut buf = vec![0u8; n];
    read_full(tls, &mut buf)?;
    Ok(buf)
}

fn probe_doh(
    tls: &mut dyn IoStream,
    host: &str,
    path: &str,
    _timeout: Duration,
) -> io::Result<Vec<u8>> {
    let q = build_probe_query("example.com")?;
    let req = format!(
        "POST {} HTTP/1.1\r\nHost: {}\r\nContent-Type: application/dns-message\r\nAccept: application/dns-message\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
        path, host, q.len()
    );
    tls.write_all(req.as_bytes())?;
    tls.write_all(&q)?;
    tls.flush()?;
    read_doh_body(tls)
}

fn read_full(r: &mut dyn IoStream, buf: &mut [u8]) -> io::Result<()> {
    let mut off = 0;
    while off < buf.len() {
        let n = r.read(&mut buf[off..])?;
        if n == 0 {
            return Err(io::Error::new(io::ErrorKind::UnexpectedEof, "eof"));
        }
        off += n;
    }
    Ok(())
}

fn read_doh_body(tls: &mut dyn IoStream) -> io::Result<Vec<u8>> {
    let mut resp = Vec::with_capacity(4096);
    let mut tmp = [0u8; 2048];
    loop {
        match tls.read(&mut tmp) {
            Ok(0) => break,
            Ok(n) => {
                resp.extend_from_slice(&tmp[..n]);
                if resp.len() > 65536 {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        "response too large",
                    ));
                }
                if let Some(hend) = find_hdr_end(&resp) {
                    if let Some(cl) = header_content_length(&resp[..hend]) {
                        if resp.len() >= hend + cl {
                            return parse_doh_resp(&resp, hend, cl);
                        }
                    }
                }
            }
            Err(e)
                if e.kind() == io::ErrorKind::WouldBlock || e.kind() == io::ErrorKind::TimedOut =>
            {
                break
            }
            Err(e) => return Err(e),
        }
    }
    let hend = find_hdr_end(&resp)
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "no http header end"))?;
    let cl = header_content_length(&resp[..hend]).unwrap_or(resp.len().saturating_sub(hend));
    parse_doh_resp(&resp, hend, cl)
}

fn find_hdr_end(buf: &[u8]) -> Option<usize> {
    buf.windows(4).position(|w| w == b"\r\n\r\n").map(|p| p + 4)
}

fn header_content_length(hdr: &[u8]) -> Option<usize> {
    let hdr = String::from_utf8_lossy(hdr);
    for line in hdr.lines() {
        let lower = line.to_ascii_lowercase();
        if let Some(v) = lower.strip_prefix("content-length:") {
            return v.trim().parse().ok();
        }
    }
    None
}

fn parse_doh_resp(resp: &[u8], hend: usize, cl: usize) -> io::Result<Vec<u8>> {
    let hdr = String::from_utf8_lossy(&resp[..hend]);
    let status = hdr.lines().next().unwrap_or("");
    if !status.contains(" 200 ") && !status.ends_with(" 200") {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!("http status: {status}"),
        ));
    }
    let body = &resp[hend..];
    if body.len() < cl {
        return Err(io::Error::new(io::ErrorKind::UnexpectedEof, "short body"));
    }
    Ok(body[..cl].to_vec())
}

#[cfg(test)]
mod injected_tests;

#[cfg(test)]
mod tests {
    use super::super::parse::{parse_uri, ParseOptions};
    use super::*;

    #[test]
    fn decode_base64_works() {
        assert_eq!(decode_base64("AQID").unwrap(), vec![1, 2, 3]);
        assert_eq!(decode_base64("TQ==").unwrap(), b"M".to_vec());
        assert!(decode_base64("!bad!").is_none());
    }

    #[test]
    fn parse_doh_resp_cases() {
        let resp = b"HTTP/1.1 200 OK\r\nContent-Length: 4\r\n\r\nABCD";
        let hend = find_hdr_end(resp).unwrap();
        let b = parse_doh_resp(resp, hend, 4).unwrap();
        assert_eq!(b, b"ABCD");
        let resp = b"HTTP/1.1 403 Forbidden\r\nContent-Length: 0\r\n\r\n";
        let hend = find_hdr_end(resp).unwrap();
        assert!(parse_doh_resp(resp, hend, 0).is_err());
    }

    #[test]
    fn header_helpers() {
        assert_eq!(find_hdr_end(b"a\r\n\r\nb"), Some(5));
        assert_eq!(find_hdr_end(b"abc"), None);
        let hdr = b"HTTP/1.1 200 OK\r\nContent-Length: 12\r\n\r\n";
        assert_eq!(header_content_length(hdr), Some(12));
    }

    #[test]
    fn probe_candidate_rejects_unsupported() {
        let mut spec = parse_uri("https://1.1.1.1/dns-query#cf", &ParseOptions::default()).unwrap();
        spec.protocol = "udp".to_string();
        let err = probe_candidate(
            &spec,
            "127.0.0.1".parse().unwrap(),
            Duration::from_millis(50),
        )
        .unwrap_err();
        assert!(err.stage == "tls" || err.stage == "dns");
    }
}
