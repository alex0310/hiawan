//! Разбор адресов upstream: UDP/DoT/DoH, hostname → SocketAddr, SNI/Host.
//! Вынесен из `config.rs`, чтобы сохранить лимит 500 строк на файл.

use std::net::{IpAddr, SocketAddr, ToSocketAddrs};

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Upstream {
    Udp(SocketAddr),
    Dot {
        addr: SocketAddr,
        sni: String,
    },
    Doh {
        addr: SocketAddr,
        host: String,
        path: String,
        sni: String,
    },
}

impl Upstream {
    pub fn addr(&self) -> SocketAddr {
        match self {
            Upstream::Udp(a) => *a,
            Upstream::Dot { addr, .. } => *addr,
            Upstream::Doh { addr, .. } => *addr,
        }
    }
}

pub fn split_upstream_address(s: &str) -> (&str, Option<String>, Option<String>) {
    let s = s.trim();
    let rest = match s.find("://") {
        Some(i) => &s[i + 3..],
        None => s,
    };
    let (main, sni) = match rest.rsplit_once('#') {
        Some((a, b)) if !b.is_empty() => (a, Some(b.to_string())),
        _ => (rest, None),
    };
    let (authority, path) = match main.split_once('/') {
        Some((a, p)) if !p.is_empty() => (a, Some(format!("/{p}"))),
        Some((a, _)) => (a, Some("/".to_string())),
        None => (main, None),
    };
    (authority, path, sni)
}

pub fn parse_upstream(s: &str) -> Option<Upstream> {
    let s = s.trim();
    if let Some(rest) = s.strip_prefix("udp://") {
        return parse_socket_addr(rest, 53).map(Upstream::Udp);
    }
    if let Some(rest) = s.strip_prefix("tls://") {
        return parse_dot(rest);
    }
    if let Some(rest) = s.strip_prefix("https://") {
        return parse_doh(rest);
    }
    parse_socket_addr(s, 53).map(Upstream::Udp)
}

fn parse_dot(rest: &str) -> Option<Upstream> {
    let (addr_s, sni) = split_hash(rest);
    let addr = parse_socket_addr(addr_s, 853)?;
    let sni = if sni.is_empty() {
        host_from_authority(addr_s).unwrap_or(addr.ip().to_string())
    } else {
        sni.to_string()
    };
    Some(Upstream::Dot { addr, sni })
}

fn parse_doh(rest: &str) -> Option<Upstream> {
    let (main, sni) = split_hash(rest);
    let (authority, path) = match main.split_once('/') {
        Some((a, p)) => (a, format!("/{}", p)),
        None => (main, "/dns-query".to_string()),
    };
    let addr = parse_socket_addr(authority, 443)?;
    let host = if sni.is_empty() {
        host_from_authority(authority).unwrap_or(addr.ip().to_string())
    } else {
        sni.to_string()
    };
    let sni = host.clone();
    Some(Upstream::Doh {
        addr,
        host,
        path,
        sni,
    })
}

pub fn host_from_authority(s: &str) -> Option<String> {
    if let Ok(a) = s.parse::<SocketAddr>() {
        return Some(a.ip().to_string());
    }
    if let Ok(ip) = s.parse::<IpAddr>() {
        return Some(ip.to_string());
    }
    if let Some((host, port)) = s.rsplit_once(':') {
        if !host.contains(':') || host.starts_with('[') {
            let h = host.trim_start_matches('[').trim_end_matches(']');
            if port.parse::<u16>().is_ok() {
                return Some(h.to_string());
            }
        }
    }
    if s.parse::<IpAddr>().is_ok() {
        return Some(s.to_string());
    }
    if !s.is_empty() {
        return Some(s.to_string());
    }
    None
}
fn split_hash(s: &str) -> (&str, &str) {
    match s.rsplit_once('#') {
        Some((a, b)) => (a, b),
        None => (s, ""),
    }
}

pub fn parse_socket_addr(s: &str, default_port: u16) -> Option<SocketAddr> {
    if let Ok(a) = s.parse::<SocketAddr>() {
        return Some(a);
    }
    if let Ok(ip) = s.parse::<IpAddr>() {
        return Some(SocketAddr::new(ip, default_port));
    }
    if let Some((host, port)) = s.rsplit_once(':') {
        if !host.contains(':') || host.starts_with('[') {
            let host = host.trim_start_matches('[').trim_end_matches(']');
            if let Ok(p) = port.parse::<u16>() {
                if let Ok(ip) = host.parse::<IpAddr>() {
                    return Some(SocketAddr::new(ip, p));
                }
                if let Ok(mut addrs) = (host, p).to_socket_addrs() {
                    if let Some(a) = addrs.next() {
                        return Some(a);
                    }
                }
            }
        }
    }
    if let Ok(mut addrs) = (s, default_port).to_socket_addrs() {
        if let Some(a) = addrs.next() {
            return Some(a);
        }
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_addr_variants() {
        assert_eq!(
            parse_socket_addr("1.2.3.4", 53),
            Some("1.2.3.4:53".parse().unwrap())
        );
        assert_eq!(
            parse_socket_addr("[::1]:5353", 53),
            Some("[::1]:5353".parse().unwrap())
        );
        assert_eq!(parse_socket_addr("garbage", 53), None);
    }

    #[test]
    fn parse_upstream_uri_forms() {
        let u = parse_upstream("tls://1.1.1.1:853#cloudflare-dns.com").unwrap();
        match u {
            Upstream::Dot { addr, sni } => {
                assert_eq!(addr.port(), 853);
                assert_eq!(sni, "cloudflare-dns.com");
            }
            _ => panic!("dot"),
        }
        let u = parse_upstream("https://1.1.1.1/dns-query#cloudflare-dns.com").unwrap();
        match u {
            Upstream::Doh {
                addr, host, path, ..
            } => {
                assert_eq!(addr.port(), 443);
                assert_eq!(host, "cloudflare-dns.com");
                assert_eq!(path, "/dns-query");
            }
            _ => panic!("doh"),
        }
        let u = parse_upstream("udp://8.8.8.8").unwrap();
        assert!(matches!(u, Upstream::Udp(a) if a.port()==53));
    }
}
