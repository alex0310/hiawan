//! Bootstrap/system DNS resolution for upstream hostnames.

use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, ToSocketAddrs, UdpSocket};
use std::os::unix::io::AsRawFd;
use std::time::Duration;

type QueryFn = fn(&str, IpAddr, u16) -> Result<Vec<IpAddr>, String>;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FamilyFilter {
    Any,
    Ipv4Only,
    Ipv6Only,
}

impl FamilyFilter {
    pub fn allows(self, ip: IpAddr) -> bool {
        match self {
            FamilyFilter::Any => true,
            FamilyFilter::Ipv4Only => ip.is_ipv4(),
            FamilyFilter::Ipv6Only => ip.is_ipv6(),
        }
    }
}

pub fn resolve_host(
    host: &str,
    port: u16,
    bootstrap: Option<IpAddr>,
    filter: FamilyFilter,
) -> Result<Vec<IpAddr>, String> {
    if let Ok(ip) = host.parse::<IpAddr>() {
        return if filter.allows(ip) {
            Ok(vec![ip])
        } else {
            Err(format!("адрес {ip} отфильтрован"))
        };
    }
    let mut ips = if let Some(b) = bootstrap {
        resolve_via_bootstrap(host, b, query_bootstrap)?
    } else {
        resolve_system(host, port)?
    };
    ips.retain(|ip| filter.allows(*ip));
    ips.sort();
    ips.dedup();
    if ips.is_empty() {
        return Err(format!(
            "не удалось резолвить {host} (нет подходящих адресов)"
        ));
    }
    Ok(ips)
}

fn resolve_system(host: &str, port: u16) -> Result<Vec<IpAddr>, String> {
    let addrs = (host, port)
        .to_socket_addrs()
        .map_err(|e| format!("system resolve {host}: {e}"))?;
    Ok(addrs.map(|a| a.ip()).collect())
}

fn resolve_via_bootstrap(
    host: &str,
    bootstrap: IpAddr,
    query: QueryFn,
) -> Result<Vec<IpAddr>, String> {
    let mut out = Vec::new();
    for qtype in [1u16, 28u16] {
        // A, AAAA
        if let Ok(mut ips) = query(host, bootstrap, qtype) {
            out.append(&mut ips);
        }
    }
    if out.is_empty() {
        // retry once to get a real error if both failed
        let _ = query(host, bootstrap, 1)
            .map_err(|e| format!("bootstrap resolve {host} via {bootstrap}: {e}"))?;
    }
    Ok(out)
}

fn bind_error(e: io::Error) -> String {
    format!("bind: {e}")
}

fn socket_option_error(e: io::Error) -> String {
    e.to_string()
}

fn send_error_for(server: SocketAddr) -> impl Fn(io::Error) -> String {
    move |e| format!("send to {server}: {e}")
}

fn recv_error_for(server: SocketAddr) -> impl Fn(io::Error) -> String {
    move |e| format!("recv from {server}: {e}")
}

fn query_bootstrap(host: &str, bootstrap: IpAddr, qtype: u16) -> Result<Vec<IpAddr>, String> {
    let server = SocketAddr::new(bootstrap, 53);
    let sock = UdpSocket::bind(if bootstrap.is_ipv4() {
        "0.0.0.0:0"
    } else {
        "[::]:0"
    })
    .map_err(bind_error)?;
    set_bypass_mark(sock.as_raw_fd());
    sock.set_read_timeout(Some(Duration::from_secs(3)))
        .map_err(socket_option_error)?;
    sock.set_write_timeout(Some(Duration::from_secs(3)))
        .map_err(socket_option_error)?;
    let query = build_query(host, qtype)?;
    sock.send_to(&query, server)
        .map_err(send_error_for(server))?;
    let mut buf = [0u8; 1500];
    let (n, _) = sock.recv_from(&mut buf).map_err(recv_error_for(server))?;
    parse_answers(&buf[..n], qtype)
}

pub(crate) fn build_query(host: &str, qtype: u16) -> Result<Vec<u8>, String> {
    let mut out = Vec::with_capacity(64);
    let id: u16 = (std::process::id() as u16) ^ 0x5a5a;
    out.extend_from_slice(&id.to_be_bytes());
    out.extend_from_slice(&0x0100u16.to_be_bytes()); // RD
    out.extend_from_slice(&1u16.to_be_bytes()); // QDCOUNT
    out.extend_from_slice(&0u16.to_be_bytes()); // ANCOUNT
    out.extend_from_slice(&0u16.to_be_bytes()); // NSCOUNT
    out.extend_from_slice(&0u16.to_be_bytes()); // ARCOUNT
    for label in host.trim_end_matches('.').split('.') {
        if label.is_empty() || label.len() > 63 {
            return Err(format!("некорректное имя: {host}"));
        }
        out.push(label.len() as u8);
        out.extend_from_slice(label.as_bytes());
    }
    out.push(0);
    out.extend_from_slice(&qtype.to_be_bytes());
    out.extend_from_slice(&1u16.to_be_bytes()); // IN
    Ok(out)
}

pub(crate) fn parse_answers(buf: &[u8], qtype: u16) -> Result<Vec<IpAddr>, String> {
    if buf.len() < 12 {
        return Err("короткий DNS ответ".into());
    }
    let flags = u16::from_be_bytes([buf[2], buf[3]]);
    let rcode = flags & 0x000f;
    if rcode != 0 {
        return Err(format!("DNS RCODE={rcode}"));
    }
    let qd = u16::from_be_bytes([buf[4], buf[5]]) as usize;
    let an = u16::from_be_bytes([buf[6], buf[7]]) as usize;
    let mut off = 12usize;
    for _ in 0..qd {
        off = skip_name(buf, off)?;
        if off + 4 > buf.len() {
            return Err("короткий DNS вопрос".into());
        }
        off += 4;
    }
    let mut ips = Vec::new();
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
            ips.push(IpAddr::V4(Ipv4Addr::new(
                buf[off],
                buf[off + 1],
                buf[off + 2],
                buf[off + 3],
            )));
        } else if atype == 28 && rdlen == 16 && qtype == 28 {
            let mut b = [0u8; 16];
            b.copy_from_slice(&buf[off..off + 16]);
            ips.push(IpAddr::V6(Ipv6Addr::from(b)));
        }
        off += rdlen;
    }
    Ok(ips)
}

pub(crate) fn parse_rcode(buf: &[u8]) -> Result<u8, String> {
    if buf.len() < 12 {
        return Err("короткий DNS ответ".into());
    }
    let flags = u16::from_be_bytes([buf[2], buf[3]]);
    Ok((flags & 0x000f) as u8)
}

fn set_bypass_mark(fd: std::os::unix::io::RawFd) {
    let mark: libc::c_uint = hiawan_core::mark::HIAWAN_BYPASS_BIT as libc::c_uint;
    unsafe {
        let _ = libc::setsockopt(
            fd,
            libc::SOL_SOCKET,
            libc::SO_MARK,
            &mark as *const _ as *const libc::c_void,
            std::mem::size_of::<libc::c_uint>() as libc::socklen_t,
        );
    }
}

fn skip_name(buf: &[u8], mut off: usize) -> Result<usize, String> {
    let mut jumps = 0usize;
    let mut end = None;
    loop {
        if off >= buf.len() {
            return Err("короткое DNS имя".into());
        }
        let b = buf[off];
        if b == 0 {
            off += 1;
            return Ok(end.unwrap_or(off));
        }
        if b & 0xC0 == 0xC0 {
            if off + 1 >= buf.len() {
                return Err("короткий DNS pointer".into());
            }
            let ptr = (((b & 0x3F) as usize) << 8) | buf[off + 1] as usize;
            if end.is_none() {
                end = Some(off + 2);
            }
            off = ptr;
            jumps += 1;
            if jumps > 16 {
                return Err("петля в DNS имени".into());
            }
            continue;
        }
        let len = b as usize;
        off += 1 + len;
        if off > buf.len() {
            return Err("короткое DNS имя".into());
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn build_query_has_qname() {
        let q = build_query("example.com", 1).unwrap();
        assert!(q.windows(8).any(|w| w == b"\x07example"));
        assert!(q.ends_with(&[0, 0, 1, 0, 1]));
    }

    #[test]
    fn parse_a_answer() {
        // Minimal response: id, flags NOERROR, qd=1, an=1
        let mut buf = vec![0u8; 12];
        buf[2] = 0x81;
        buf[3] = 0x80; // standard response, noerror
        buf[5] = 1;
        buf[7] = 1; // qd, an
                    // question: example.com A IN
        buf.extend_from_slice(&[7]);
        buf.extend_from_slice(b"example");
        buf.extend_from_slice(&[3]);
        buf.extend_from_slice(b"com");
        buf.extend_from_slice(&[0, 0, 1, 0, 1]);
        // answer: pointer to name, A, IN, ttl, rdlen=4, 1.2.3.4
        buf.extend_from_slice(&[0xC0, 0x0C, 0, 1, 0, 1, 0, 0, 0, 60, 0, 4, 1, 2, 3, 4]);
        let ips = parse_answers(&buf, 1).unwrap();
        assert_eq!(ips, vec![IpAddr::V4(Ipv4Addr::new(1, 2, 3, 4))]);
    }

    #[test]
    fn parse_aaaa_and_errors() {
        let mut buf = vec![0u8; 12];
        buf[2] = 0x81;
        buf[3] = 0x80;
        buf[5] = 0;
        buf[7] = 1;
        let mut ip6 = [0u8; 16];
        ip6[15] = 1;
        // name: example.com
        buf.extend_from_slice(&[7]);
        buf.extend_from_slice(b"example");
        buf.extend_from_slice(&[3]);
        buf.extend_from_slice(b"com");
        buf.extend_from_slice(&[0]);
        buf.extend_from_slice(&[0, 28, 0, 1, 0, 0, 0, 60, 0, 16]);
        buf.extend_from_slice(&ip6);
        let ips = parse_answers(&buf, 28).unwrap();
        assert_eq!(ips, vec![IpAddr::V6(Ipv6Addr::LOCALHOST)]);
        assert!(parse_answers(&[0u8; 3], 1).is_err());
        let mut bad = vec![0u8; 12];
        bad[3] = 3; // NXDOMAIN
        assert!(parse_answers(&bad, 1).is_err());
    }

    #[test]
    fn family_filter() {
        assert!(FamilyFilter::Any.allows("1.2.3.4".parse().unwrap()));
        assert!(FamilyFilter::Ipv4Only.allows("1.2.3.4".parse().unwrap()));
        assert!(!FamilyFilter::Ipv4Only.allows("::1".parse().unwrap()));
    }

    #[test]
    fn resolve_system_reports_lookup_errors() {
        // An interior NUL is rejected locally, so no resolver traffic is needed.
        assert!(resolve_system("bad\0host", 53).is_err());
    }

    #[test]
    fn bootstrap_resolution_uses_injected_query() {
        fn success(host: &str, _b: IpAddr, qtype: u16) -> Result<Vec<IpAddr>, String> {
            assert_eq!(host, "example.test");
            if qtype == 1 {
                Ok(vec!["1.2.3.4".parse().unwrap()])
            } else {
                Ok(vec![])
            }
        }
        fn failure(_host: &str, _b: IpAddr, _qtype: u16) -> Result<Vec<IpAddr>, String> {
            Err("boom".into())
        }
        let bootstrap: IpAddr = "127.0.0.1".parse().unwrap();
        assert_eq!(
            resolve_via_bootstrap("example.test", bootstrap, success).unwrap(),
            vec!["1.2.3.4".parse::<IpAddr>().unwrap()]
        );
        let err = resolve_via_bootstrap("example.test", bootstrap, failure).unwrap_err();
        assert!(err.contains("bootstrap resolve"), "{err}");
    }

    #[test]
    fn bootstrap_query_rejects_bad_name_without_sending() {
        // Fails in build_query after binding a local socket; no packet is sent.
        assert!(query_bootstrap("", "127.0.0.1".parse().unwrap(), 1).is_err());
    }

    #[test]
    fn bootstrap_error_helpers_keep_context() {
        let server: SocketAddr = "127.0.0.1:53".parse().unwrap();
        let e = || io::Error::other("synthetic");
        assert!(bind_error(e()).starts_with("bind: "));
        assert_eq!(socket_option_error(e()), "synthetic");
        assert!(send_error_for(server)(e()).contains("send to 127.0.0.1:53"));
        assert!(recv_error_for(server)(e()).contains("recv from 127.0.0.1:53"));
    }

    #[test]
    fn rcode_and_bypass_mark_are_local_operations() {
        let mut response = vec![0u8; 12];
        response[3] = 0x82; // SERVFAIL
        assert_eq!(parse_rcode(&response), Ok(2));
        assert!(parse_rcode(&[0, 1]).is_err());
        let file = std::fs::File::open("/dev/null").unwrap();
        set_bypass_mark(file.as_raw_fd());
    }
}

#[test]
fn resolve_host_filters_literals_and_uses_bootstrap() {
    assert!(FamilyFilter::Ipv6Only.allows("::1".parse().unwrap()));
    assert!(!FamilyFilter::Ipv6Only.allows("1.2.3.4".parse().unwrap()));
    assert!(resolve_host("1.2.3.4", 53, None, FamilyFilter::Ipv6Only).is_err());
    assert_eq!(
        resolve_host("::1", 53, None, FamilyFilter::Any).unwrap(),
        vec!["::1".parse::<IpAddr>().unwrap()]
    );
    assert_eq!(
        resolve_host("1.2.3.4", 53, None, FamilyFilter::Ipv4Only).unwrap(),
        vec!["1.2.3.4".parse::<IpAddr>().unwrap()]
    );

    fn query(host: &str, _b: IpAddr, qtype: u16) -> Result<Vec<IpAddr>, String> {
        assert_eq!(host, "example.test");
        if qtype == 1 {
            Ok(vec!["1.2.3.4".parse().unwrap()])
        } else {
            Err("no AAAA".into())
        }
    }
    assert_eq!(
        resolve_via_bootstrap("example.test", "8.8.8.8".parse().unwrap(), query).unwrap(),
        vec!["1.2.3.4".parse::<IpAddr>().unwrap()]
    );
    fn failing(_host: &str, _b: IpAddr, _qtype: u16) -> Result<Vec<IpAddr>, String> {
        Err("offline".into())
    }
    assert!(resolve_via_bootstrap("example.test", "8.8.8.8".parse().unwrap(), failing).is_err());
}

#[test]
fn dns_parsers_cover_truncated_and_pointer_paths() {
    assert!(parse_rcode(&[0u8; 3]).is_err());
    let mut short_q = vec![0u8; 12];
    short_q[5] = 1; // qd=1 without question bytes
    assert!(parse_answers(&short_q, 1).is_err());

    assert!(skip_name(&[], 0).is_err());
    assert!(skip_name(&[0xC0], 0).is_err());
    let mut pointer = vec![0u8; 14];
    pointer[0] = 0xC0;
    pointer[1] = 0x0C;
    assert_eq!(skip_name(&pointer, 0).unwrap(), 2);
    let mut loop_buf = vec![0u8; 4];
    loop_buf[0] = 0xC0;
    loop_buf[1] = 0; // self pointer
    assert!(skip_name(&loop_buf, 0).is_err());
    assert!(skip_name(&[4, b'a', b'b'], 0).is_err());
    assert_eq!(skip_name(&[1, b'a', 0], 0).unwrap(), 3);
}
