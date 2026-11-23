use std::io;
use std::net::{Ipv4Addr, Ipv6Addr, SocketAddr, ToSocketAddrs, UdpSocket};
use std::os::fd::AsRawFd;
use std::str::FromStr;
use std::time::Duration;

/// `HIAWAN_BYPASS_BIT` from hiawan-core. The FPTN control channel is
/// hiawan's own traffic: without this bit the nft queue hooks would hand
/// the login/WS sockets to the classifier, which has no route for them
/// until the tunnel is up — a bootstrapping deadlock.
/// Bit 30 is reserved for zapret/zapret2 desync_mark.
const HIAWAN_BYPASS_BIT: u32 = 0x1000_0000;

/// Effective `SO_MARK` for plugin control-plane sockets: keep the route bits
/// (policy routing) but add the bypass bit so the packets are not queued.
pub fn control_plane_mark(fwmark: u32) -> u32 {
    if fwmark == 0 {
        0
    } else {
        fwmark | HIAWAN_BYPASS_BIT
    }
}

#[derive(Clone, Debug)]
pub struct IpAddr {
    pub v4: Ipv4Addr,
    pub v6: Ipv6Addr,
}

#[derive(Clone, Debug)]
pub struct IpAddress {
    inner: std::net::IpAddr,
}

impl IpAddress {
    pub fn from_string(s: &str) -> Option<Self> {
        std::net::IpAddr::from_str(s)
            .ok()
            .map(|inner| IpAddress { inner })
    }
    pub fn is_empty(&self) -> bool {
        false
    }
    #[allow(clippy::inherent_to_string)]
    pub fn to_string(&self) -> String {
        self.inner.to_string()
    }
    pub fn is_ipv4(&self) -> bool {
        matches!(self.inner, std::net::IpAddr::V4(_))
    }
    pub fn is_ipv6(&self) -> bool {
        matches!(self.inner, std::net::IpAddr::V6(_))
    }
    pub fn v4(&self) -> Option<Ipv4Addr> {
        match self.inner {
            std::net::IpAddr::V4(a) => Some(a),
            _ => None,
        }
    }
    pub fn v6(&self) -> Option<Ipv6Addr> {
        match self.inner {
            std::net::IpAddr::V6(a) => Some(a),
            _ => None,
        }
    }
}

pub fn resolve_domain(host: &str) -> Option<String> {
    let host = host.trim();
    if host.is_empty() {
        return None;
    }
    if let Ok(v4) = Ipv4Addr::from_str(host) {
        return Some(v4.to_string());
    }
    match (host, 0u16).to_socket_addrs() {
        Ok(addrs) => addrs
            .map(|a| a.ip())
            .find(|ip| ip.is_ipv4())
            .map(|ip| ip.to_string()),
        Err(e) => {
            log::error!("failed to resolve {}: {}", host, e);
            None
        }
    }
}

pub fn is_ipv4_literal(s: &str) -> bool {
    Ipv4Addr::from_str(s.trim()).is_ok()
}
pub fn is_ipv6_literal(s: &str) -> bool {
    Ipv6Addr::from_str(s.trim()).is_ok()
}

pub fn resolve_addrs_marked(
    host: &str,
    port: u16,
    fwmark: u32,
    timeout: Duration,
) -> io::Result<Vec<SocketAddr>> {
    let host = host.trim().trim_start_matches('[').trim_end_matches(']');
    if let Ok(ip) = std::net::IpAddr::from_str(host) {
        return Ok(vec![SocketAddr::new(ip, port)]);
    }
    if fwmark == 0 {
        return (host, port).to_socket_addrs().map(|i| i.collect());
    }
    let mut out = resolve_dns_marked(host, fwmark, timeout)?;
    if out.is_empty() {
        return Err(io::Error::new(io::ErrorKind::NotFound, "no address"));
    }
    out.sort_by_key(|ip| if ip.is_ipv4() { 0 } else { 1 });
    Ok(out
        .into_iter()
        .map(|ip| SocketAddr::new(ip, port))
        .collect())
}

fn set_mark(sock: &UdpSocket, fwmark: u32) -> io::Result<()> {
    let effective = control_plane_mark(fwmark);
    if effective == 0 {
        return Ok(());
    }
    #[cfg(test)]
    if std::env::var_os("FPTN_TEST_SKIP_MARK").is_some() {
        return Ok(());
    }
    let rc = unsafe {
        libc::setsockopt(
            sock.as_raw_fd(),
            libc::SOL_SOCKET,
            libc::SO_MARK,
            &effective as *const u32 as *const libc::c_void,
            std::mem::size_of::<u32>() as libc::socklen_t,
        )
    };
    if rc < 0 {
        Err(io::Error::last_os_error())
    } else {
        Ok(())
    }
}

fn resolv_conf_servers() -> Vec<std::net::IpAddr> {
    let mut out = Vec::new();
    if let Ok(s) = std::fs::read_to_string("/etc/resolv.conf") {
        for line in s.lines() {
            let line = line.trim();
            if let Some(rest) = line.strip_prefix("nameserver") {
                let ip = rest.split_whitespace().next().unwrap_or("");
                if let Ok(ip) = std::net::IpAddr::from_str(ip) {
                    out.push(ip);
                }
            }
        }
    }
    if out.is_empty() {
        out.push(std::net::IpAddr::V4(Ipv4Addr::new(1, 1, 1, 1)));
        out.push(std::net::IpAddr::V4(Ipv4Addr::new(8, 8, 8, 8)));
    }
    out
}

/// DNS servers used by the marked resolver. In test builds a local UDP server
/// can be injected via `FPTN_TEST_DNS`; production always uses resolv.conf.
fn dns_servers() -> Vec<SocketAddr> {
    #[cfg(test)]
    if let Ok(addr) = std::env::var("FPTN_TEST_DNS") {
        if let Ok(addr) = addr.parse() {
            return vec![addr];
        }
    }
    resolv_conf_servers()
        .into_iter()
        .map(|ip| SocketAddr::new(ip, 53))
        .collect()
}

fn resolve_dns_marked(
    host: &str,
    fwmark: u32,
    timeout: Duration,
) -> io::Result<Vec<std::net::IpAddr>> {
    let servers = dns_servers();
    let mut out = Vec::new();
    for qtype in [1u16, 28u16] {
        // A, AAAA
        for server in &servers {
            if let Ok(mut ips) = query_one(host, *server, qtype, fwmark, timeout) {
                out.append(&mut ips);
                if !out.is_empty() {
                    break;
                }
            }
        }
    }
    out.dedup();
    Ok(out)
}

fn query_one(
    host: &str,
    server: SocketAddr,
    qtype: u16,
    fwmark: u32,
    timeout: Duration,
) -> io::Result<Vec<std::net::IpAddr>> {
    let bind = if server.is_ipv4() {
        "0.0.0.0:0"
    } else {
        "[::]:0"
    };
    let sock = UdpSocket::bind(bind)?;
    set_mark(&sock, fwmark)?;
    sock.set_read_timeout(Some(timeout))?;
    sock.set_write_timeout(Some(timeout))?;
    let mut q = Vec::with_capacity(512);
    let id: u16 = 0x1234;
    q.extend_from_slice(&id.to_be_bytes());
    q.extend_from_slice(&0x0100u16.to_be_bytes()); // RD
    q.extend_from_slice(&1u16.to_be_bytes()); // qdcount
    q.extend_from_slice(&0u16.to_be_bytes());
    q.extend_from_slice(&0u16.to_be_bytes());
    q.extend_from_slice(&0u16.to_be_bytes());
    for label in host.trim_end_matches('.').split('.') {
        let b = label.as_bytes();
        if b.is_empty() || b.len() > 63 {
            return Err(io::Error::new(io::ErrorKind::InvalidInput, "bad label"));
        }
        q.push(b.len() as u8);
        q.extend_from_slice(b);
    }
    q.push(0);
    q.extend_from_slice(&qtype.to_be_bytes());
    q.extend_from_slice(&1u16.to_be_bytes()); // IN
    sock.send_to(&q, server)?;
    let mut buf = [0u8; 1500];
    let (n, _) = sock.recv_from(&mut buf)?;
    parse_dns_answers(&buf[..n], id, qtype)
}

fn parse_dns_answers(buf: &[u8], id: u16, qtype: u16) -> io::Result<Vec<std::net::IpAddr>> {
    if buf.len() < 12 || u16::from_be_bytes([buf[0], buf[1]]) != id {
        return Err(io::Error::new(io::ErrorKind::InvalidData, "dns id"));
    }
    let qd = u16::from_be_bytes([buf[4], buf[5]]) as usize;
    let an = u16::from_be_bytes([buf[6], buf[7]]) as usize;
    let mut off = 12usize;
    for _ in 0..qd {
        off = skip_name(buf, off)?;
        if off + 4 > buf.len() {
            return Err(io::Error::new(io::ErrorKind::InvalidData, "dns q"));
        }
        off += 4;
    }
    let mut out = Vec::new();
    for _ in 0..an {
        off = skip_name(buf, off)?;
        if off + 10 > buf.len() {
            break;
        }
        let atype = u16::from_be_bytes([buf[off], buf[off + 1]]);
        let rdlen = u16::from_be_bytes([buf[off + 8], buf[off + 9]]) as usize;
        off += 10;
        if off + rdlen > buf.len() {
            break;
        }
        if atype == 1 && rdlen == 4 && qtype == 1 {
            out.push(std::net::IpAddr::V4(Ipv4Addr::new(
                buf[off],
                buf[off + 1],
                buf[off + 2],
                buf[off + 3],
            )));
        } else if atype == 28 && rdlen == 16 && qtype == 28 {
            let mut oct = [0u8; 16];
            oct.copy_from_slice(&buf[off..off + 16]);
            out.push(std::net::IpAddr::V6(Ipv6Addr::from(oct)));
        }
        off += rdlen;
    }
    Ok(out)
}

fn skip_name(buf: &[u8], mut off: usize) -> io::Result<usize> {
    for _ in 0..128 {
        if off >= buf.len() {
            return Err(io::Error::new(io::ErrorKind::InvalidData, "name"));
        }
        let b = buf[off];
        if b == 0 {
            return Ok(off + 1);
        }
        if b & 0xC0 == 0xC0 {
            return Ok(off + 2);
        }
        let len = (b & 0x3F) as usize;
        off += 1 + len;
    }
    Err(io::Error::new(io::ErrorKind::InvalidData, "name loop"))
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn control_plane_mark_adds_bypass_bit() {
        assert_eq!(control_plane_mark(0), 0);
        assert_eq!(control_plane_mark(0x0001_0000), 0x1001_0000);
        assert_eq!(control_plane_mark(0x1000_0000), 0x1000_0000);
    }
    #[test]
    fn ip_literals() {
        assert!(is_ipv4_literal("1.2.3.4"));
        assert!(is_ipv6_literal("::1"));
        let a = resolve_addrs_marked("127.0.0.1", 443, 1, Duration::from_secs(1)).unwrap();
        assert_eq!(a[0], SocketAddr::new("127.0.0.1".parse().unwrap(), 443));
    }
    #[test]
    fn parse_dns_a() {
        let mut buf = vec![0u8; 12];
        buf[0] = 0x12;
        buf[1] = 0x34;
        buf[7] = 1; // id, ancount=1
                    // no question encoded; simulate by setting qd=0
        buf.extend_from_slice(&[0xC0, 0x0C, 0, 1, 0, 1, 0, 0, 0, 60, 0, 4, 1, 2, 3, 4]);
        let ips = parse_dns_answers(&buf, 0x1234, 1).unwrap();
        assert_eq!(ips, vec![std::net::IpAddr::V4(Ipv4Addr::new(1, 2, 3, 4))]);
    }
    #[test]
    fn skip_name_ptr() {
        let buf = [0xC0, 0x0C];
        assert_eq!(skip_name(&buf, 0).unwrap(), 2);
    }

    // The DNS/mark hooks are process-wide environment variables, so tests that
    // set them must not run concurrently.
    static ENV_LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());

    #[test]
    fn ip_address_helpers() {
        let v4 = IpAddress::from_string("1.2.3.4").unwrap();
        assert!(!v4.is_empty());
        assert_eq!(v4.to_string(), "1.2.3.4");
        assert!(v4.is_ipv4());
        assert!(!v4.is_ipv6());
        assert_eq!(v4.v4(), Some(Ipv4Addr::new(1, 2, 3, 4)));
        assert_eq!(v4.v6(), None);
        let v6 = IpAddress::from_string("::1").unwrap();
        assert_eq!(v6.to_string(), "::1");
        assert!(v6.is_ipv6());
        assert!(!v6.is_ipv4());
        assert_eq!(v6.v6(), Some(Ipv6Addr::LOCALHOST));
        assert_eq!(v6.v4(), None);
        assert!(IpAddress::from_string("not-an-ip").is_none());
    }

    #[test]
    fn domain_resolution() {
        assert_eq!(resolve_domain(""), None);
        assert_eq!(resolve_domain("   "), None);
        assert_eq!(resolve_domain("1.2.3.4").as_deref(), Some("1.2.3.4"));
        assert!(resolve_domain("localhost").is_some());
        assert!(resolve_domain("this host is not valid").is_none());
    }

    #[test]
    fn marked_resolution_with_literal_and_unmarked_host() {
        let a = resolve_addrs_marked("[::1]", 80, 1, Duration::from_millis(1)).unwrap();
        assert_eq!(
            a,
            vec![SocketAddr::new(
                std::net::IpAddr::V6(Ipv6Addr::LOCALHOST),
                80
            )]
        );
        let a = resolve_addrs_marked(" localhost ", 443, 0, Duration::from_secs(1)).unwrap();
        assert!(a.iter().any(|s| s.ip().is_ipv4()));
    }

    #[test]
    fn mark_and_conf_helpers() {
        let _guard = ENV_LOCK.lock().unwrap();
        let sock = UdpSocket::bind("127.0.0.1:0").unwrap();
        set_mark(&sock, 0).unwrap();
        std::env::set_var("FPTN_TEST_SKIP_MARK", "1");
        set_mark(&sock, 1).unwrap();
        std::env::remove_var("FPTN_TEST_SKIP_MARK");
        assert!(!resolv_conf_servers().is_empty());
        assert!(
            resolve_dns_marked("bad..label", 0, Duration::from_millis(1))
                .unwrap()
                .is_empty()
        );
        assert!(query_one(
            "bad..label",
            SocketAddr::new(std::net::IpAddr::V4(Ipv4Addr::LOCALHOST), 53),
            1,
            0,
            Duration::from_millis(1)
        )
        .is_err());
    }

    fn local_dns_server() -> (SocketAddr, std::thread::JoinHandle<()>) {
        let sock = UdpSocket::bind("127.0.0.1:0").unwrap();
        let addr = sock.local_addr().unwrap();
        sock.set_read_timeout(Some(Duration::from_secs(2))).unwrap();
        let handle = std::thread::spawn(move || {
            let mut buf = [0u8; 512];
            while let Ok((n, peer)) = sock.recv_from(&mut buf) {
                let mut resp = buf[..n].to_vec();
                if resp.len() < 12 {
                    continue;
                }
                resp[2] |= 0x84; // QR | RD
                resp[7] = 2; // two answers, so the marked resolver sorts them
                resp.extend_from_slice(&[0xC0, 0x0C, 0, 1, 0, 1, 0, 0, 0, 60, 0, 4, 127, 0, 0, 9]);
                resp.extend_from_slice(&[0xC0, 0x0C, 0, 1, 0, 1, 0, 0, 0, 60, 0, 4, 127, 0, 0, 10]);
                let _ = sock.send_to(&resp, peer);
            }
        });
        (addr, handle)
    }

    #[test]
    fn marked_resolution_uses_dns_and_sorts_answers() {
        let _guard = ENV_LOCK.lock().unwrap();
        let (addr, server) = local_dns_server();
        std::env::set_var("FPTN_TEST_DNS", addr.to_string());
        std::env::set_var("FPTN_TEST_SKIP_MARK", "1");
        let addrs =
            resolve_addrs_marked("example.test", 443, 1, Duration::from_millis(500)).unwrap();
        std::env::remove_var("FPTN_TEST_DNS");
        std::env::remove_var("FPTN_TEST_SKIP_MARK");
        assert_eq!(
            addrs,
            vec![
                SocketAddr::new(std::net::IpAddr::V4(Ipv4Addr::new(127, 0, 0, 9)), 443),
                SocketAddr::new(std::net::IpAddr::V4(Ipv4Addr::new(127, 0, 0, 10)), 443),
            ]
        );
        assert!(query_one("x.y", addr, 28, 0, Duration::from_millis(500))
            .unwrap()
            .is_empty());
        server.join().unwrap();
    }
}
