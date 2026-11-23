use rustls::client::Resumption;
use rustls::pki_types::{CertificateDer, ServerName};
use rustls::{ClientConfig, ClientConnection, RootCertStore, StreamOwned};
use std::fs;
use std::io::{self, Read, Write};
use std::net::{SocketAddr, TcpStream};
use std::sync::{Arc, OnceLock};
use std::time::Duration;

static ROOTS: OnceLock<RootCertStore> = OnceLock::new();
static CFG: OnceLock<Arc<ClientConfig>> = OnceLock::new();

pub struct TlsConn {
    pub addr: SocketAddr,
    pub sni: String,
    pub stream: StreamOwned<ClientConnection, TcpStream>,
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

fn tls_config() -> io::Result<Arc<ClientConfig>> {
    if let Some(c) = CFG.get() {
        return Ok(Arc::clone(c));
    }
    let roots = ROOTS.get_or_init(load_roots);
    if roots.is_empty() {
        return Err(io::Error::new(
            io::ErrorKind::NotFound,
            "no CA certs loaded",
        ));
    }
    let mut cfg = ClientConfig::builder()
        .with_root_certificates(roots.clone())
        .with_no_client_auth();
    cfg.resumption = Resumption::in_memory_sessions(4);
    cfg.max_fragment_size = Some(4096);
    let arc = Arc::new(cfg);
    let _ = CFG.set(Arc::clone(&arc));
    Ok(CFG.get().cloned().unwrap_or(arc))
}

pub fn connect_tls(addr: SocketAddr, sni: &str, timeout: Duration) -> io::Result<TlsConn> {
    let cfg = tls_config()?;
    let name = ServerName::try_from(sni.to_string())
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "bad sni"))?;
    let tcp = TcpStream::connect_timeout(&addr, timeout)?;
    tcp.set_read_timeout(Some(timeout))?;
    tcp.set_write_timeout(Some(timeout))?;
    tcp.set_nodelay(true)?;
    let conn = ClientConnection::new(cfg, name).map_err(|e| io::Error::other(e.to_string()))?;
    Ok(TlsConn {
        addr,
        sni: sni.to_string(),
        stream: StreamOwned::new(conn, tcp),
    })
}

pub fn forward_dot(
    addr: SocketAddr,
    sni: &str,
    query: &[u8],
    timeout: Duration,
) -> io::Result<Option<Vec<u8>>> {
    let mut c = connect_tls(addr, sni, timeout)?;
    forward_dot_conn(&mut c.stream, query, timeout)
}

pub fn forward_dot_conn(
    tls: &mut StreamOwned<ClientConnection, TcpStream>,
    query: &[u8],
    _timeout: Duration,
) -> io::Result<Option<Vec<u8>>> {
    let len = (query.len() as u16).to_be_bytes();
    tls.write_all(&len)?;
    tls.write_all(query)?;
    tls.flush()?;
    let mut lbuf = [0u8; 2];
    if !read_full(tls, &mut lbuf)? {
        return Ok(None);
    }
    let n = u16::from_be_bytes(lbuf) as usize;
    if n == 0 {
        return Ok(None);
    }
    let mut buf = vec![0u8; n];
    if !read_full(tls, &mut buf)? {
        return Ok(None);
    }
    Ok(Some(buf))
}

pub fn forward_doh(
    addr: SocketAddr,
    host: &str,
    path: &str,
    sni: &str,
    query: &[u8],
    timeout: Duration,
) -> io::Result<Option<Vec<u8>>> {
    let mut c = connect_tls(addr, sni, timeout)?;
    forward_doh_conn(&mut c.stream, host, path, query)
}

pub fn forward_doh_conn(
    tls: &mut StreamOwned<ClientConnection, TcpStream>,
    host: &str,
    path: &str,
    query: &[u8],
) -> io::Result<Option<Vec<u8>>> {
    let req = format!(
        "POST {} HTTP/1.1\r\nHost: {}\r\nContent-Type: application/dns-message\r\nAccept: application/dns-message\r\nContent-Length: {}\r\nConnection: keep-alive\r\n\r\n",
        path, host, query.len()
    );
    tls.write_all(req.as_bytes())?;
    tls.write_all(query)?;
    tls.flush()?;
    read_doh_response(tls)
}

fn read_doh_response(
    tls: &mut StreamOwned<ClientConnection, TcpStream>,
) -> io::Result<Option<Vec<u8>>> {
    let mut resp = Vec::with_capacity(4096);
    let mut tmp = [0u8; 2048];
    loop {
        match tls.read(&mut tmp) {
            Ok(0) => break,
            Ok(n) => {
                resp.extend_from_slice(&tmp[..n]);
                if resp.len() > 65536 {
                    return Ok(None);
                }
                if let Some(hend) = find_hdr_end(&resp) {
                    if let Some(cl) = header_content_length(&resp[..hend]) {
                        if resp.len() >= hend + cl {
                            return parse_doh_response(&resp);
                        }
                    }
                }
            }
            Err(e)
                if e.kind() == io::ErrorKind::WouldBlock
                    || e.kind() == io::ErrorKind::TimedOut
                    || e.kind() == io::ErrorKind::Interrupted =>
            {
                return Ok(None)
            }
            Err(e) => return Err(e),
        }
    }
    parse_doh_response(&resp)
}

fn read_full<R: Read>(r: &mut R, buf: &mut [u8]) -> io::Result<bool> {
    let mut off = 0;
    while off < buf.len() {
        match r.read(&mut buf[off..]) {
            Ok(0) => return Ok(false),
            Ok(n) => off += n,
            Err(e)
                if e.kind() == io::ErrorKind::WouldBlock
                    || e.kind() == io::ErrorKind::TimedOut
                    || e.kind() == io::ErrorKind::Interrupted =>
            {
                return Ok(false)
            }
            Err(e) => return Err(e),
        }
    }
    Ok(true)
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

fn parse_doh_response(resp: &[u8]) -> io::Result<Option<Vec<u8>>> {
    let Some(hend) = find_hdr_end(resp) else {
        return Ok(None);
    };
    let hdr = &resp[..hend];
    let hdrs = String::from_utf8_lossy(hdr);
    let status = hdrs.lines().next().unwrap_or("");
    if !status.contains(" 200 ") && !status.ends_with(" 200") {
        return Ok(None);
    }
    let body = &resp[hend..];
    if let Some(cl) = header_content_length(hdr) {
        if body.len() < cl {
            return Ok(None);
        }
        return Ok(Some(body[..cl].to_vec()));
    }
    if body.is_empty() {
        Ok(None)
    } else {
        Ok(Some(body.to_vec()))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn decode_base64_basic() {
        assert_eq!(decode_base64("AQID").unwrap(), vec![1, 2, 3]);
        assert_eq!(decode_base64("TQ==").unwrap(), b"M".to_vec());
        assert!(decode_base64("!bad!").is_none());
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
}
