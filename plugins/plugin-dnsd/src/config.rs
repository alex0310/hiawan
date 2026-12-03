//! Разбор config.json для plugin-dnsd.

use hiawan_plugin_sdk::json::{self, JVal};
use std::fmt;
use std::fs;
use std::net::{IpAddr, SocketAddr, ToSocketAddrs};
use std::path::Path;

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

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DnsdConfig {
    pub listen: SocketAddr,
    pub upstreams: Vec<Upstream>,
    pub fakeip: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ConfigError {
    Io(String),
    Json(String),
    Missing(&'static str),
    BadValue(&'static str),
}

impl fmt::Display for ConfigError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            ConfigError::Io(e) => write!(f, "config io: {e}"),
            ConfigError::Json(e) => write!(f, "config json: {e}"),
            ConfigError::Missing(k) => write!(f, "config missing: {k}"),
            ConfigError::BadValue(k) => write!(f, "config bad value: {k}"),
        }
    }
}

impl std::error::Error for ConfigError {}

pub fn load_config(path: &Path) -> Result<DnsdConfig, ConfigError> {
    let text = fs::read_to_string(path).map_err(|e| ConfigError::Io(e.to_string()))?;
    parse_config(&text)
}

pub fn parse_config(text: &str) -> Result<DnsdConfig, ConfigError> {
    let v = json::parse(text).map_err(|e| ConfigError::Json(format!("{e:?}")))?;
    let listen = match v.get("listen").and_then(|x| x.as_str()) {
        Some(s) => parse_socket_addr(s, 53).ok_or(ConfigError::BadValue("listen"))?,
        None => "127.0.0.1:5353"
            .parse()
            .map_err(|_| ConfigError::BadValue("listen"))?,
    };
    let upstreams = parse_upstreams(&v)?;
    if upstreams.is_empty() {
        return Err(ConfigError::Missing("upstreams"));
    }
    let fakeip = v
        .get("fakeip")
        .and_then(|x| x.as_str())
        .map(|s| s.to_string());
    Ok(DnsdConfig {
        listen,
        upstreams,
        fakeip,
    })
}

fn parse_upstreams(v: &JVal) -> Result<Vec<Upstream>, ConfigError> {
    let arr = v
        .get("servers")
        .or_else(|| v.get("upstreams"))
        .and_then(|x| x.as_arr())
        .ok_or(ConfigError::Missing("servers"))?;
    let mut out = Vec::new();
    for item in arr {
        let u = match item {
            JVal::Str(s) => parse_upstream(s).ok_or(ConfigError::BadValue("servers.address"))?,
            JVal::Obj(_) => {
                parse_upstream_obj(item).ok_or(ConfigError::BadValue("servers.address"))?
            }
            _ => return Err(ConfigError::BadValue("servers")),
        };
        out.push(u);
    }
    Ok(out)
}

fn parse_upstream_obj(item: &JVal) -> Option<Upstream> {
    let address = item.get("address").and_then(|x| x.as_str())?;
    let protocol = item.get("protocol").and_then(|x| x.as_str());
    let port = item.get("port").and_then(|x| x.as_u64()).map(|p| p as u16);
    let sni = item
        .get("sni")
        .and_then(|x| x.as_str())
        .map(|s| s.to_string());
    let path = item
        .get("path")
        .and_then(|x| x.as_str())
        .map(|s| s.to_string());
    if protocol.is_none() && port.is_none() && sni.is_none() && path.is_none() {
        return parse_upstream(address);
    }
    let proto = protocol.unwrap_or("udp");
    let default_port = match proto {
        "dot" | "tls" => 853,
        "doh" | "https" => 443,
        _ => 53,
    };
    let addr = parse_socket_addr(address, port.unwrap_or(default_port))?;
    let default_host = host_from_authority(address).unwrap_or_else(|| addr.ip().to_string());
    match proto {
        "udp" => Some(Upstream::Udp(addr)),
        "dot" | "tls" => Some(Upstream::Dot {
            addr,
            sni: sni.unwrap_or(default_host),
        }),
        "doh" | "https" => Some(Upstream::Doh {
            addr,
            host: sni.clone().unwrap_or_else(|| default_host.clone()),
            path: path.unwrap_or_else(|| "/dns-query".to_string()),
            sni: sni.unwrap_or(default_host),
        }),
        _ => None,
    }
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
        host_from_authority(addr_s).unwrap_or_else(|| addr.ip().to_string())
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
        host_from_authority(authority).unwrap_or_else(|| addr.ip().to_string())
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

fn host_from_authority(s: &str) -> Option<String> {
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
    use std::io::Write;

    #[test]
    fn parse_minimal_with_defaults() {
        let cfg = parse_config(r#"{"servers":[{"address":"1.1.1.1:53"}]}"#).unwrap();
        assert_eq!(cfg.listen, "127.0.0.1:5353".parse().unwrap());
        assert!(matches!(cfg.upstreams[0], Upstream::Udp(a) if a == "1.1.1.1:53".parse().unwrap()));
        assert_eq!(cfg.fakeip, None);
    }

    #[test]
    fn parse_full_config() {
        let cfg = parse_config(
            r#"{"listen":"127.0.0.1:5353","servers":[{"address":"8.8.8.8:53"},{"address":"1.0.0.1"}],"fakeip":"198.18.0.0/15"}"#,
        ).unwrap();
        assert_eq!(cfg.upstreams.len(), 2);
        assert_eq!(cfg.upstreams[1].addr().port(), 53);
        assert_eq!(cfg.fakeip.as_deref(), Some("198.18.0.0/15"));
    }

    #[test]
    fn parse_string_servers_and_upstreams_alias() {
        let cfg = parse_config(r#"{"upstreams":["9.9.9.9:53"]}"#).unwrap();
        assert_eq!(cfg.upstreams[0].addr(), "9.9.9.9:53".parse().unwrap());
    }

    #[test]
    fn parse_errors() {
        assert!(matches!(parse_config("{"), Err(ConfigError::Json(_))));
        assert!(matches!(
            parse_config(r#"{"listen":"127.0.0.1:5353"}"#),
            Err(ConfigError::Missing("servers"))
        ));
        assert!(matches!(
            parse_config(r#"{"servers":[]}"#),
            Err(ConfigError::Missing("upstreams"))
        ));
        assert!(matches!(
            parse_config(r#"{"servers":[{"address":"bad host"}]}"#),
            Err(ConfigError::BadValue("servers.address"))
        ));
        assert!(matches!(
            parse_config(r#"{"listen":"bad","servers":["1.1.1.1"]}"#),
            Err(ConfigError::BadValue("listen"))
        ));
    }

    #[test]
    fn load_config_reads_file() {
        let dir = std::env::temp_dir().join(format!("hiawan-dnsd-cfg-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let p = dir.join("config.json");
        let mut f = std::fs::File::create(&p).unwrap();
        f.write_all(br#"{"servers":["1.1.1.1:53"]}"#).unwrap();
        let cfg = load_config(&p).unwrap();
        assert_eq!(cfg.upstreams.len(), 1);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn load_config_io_error() {
        let e = load_config(Path::new("/no/such/config.json")).unwrap_err();
        assert!(matches!(e, ConfigError::Io(_)));
        assert!(!e.to_string().is_empty());
    }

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

    #[test]
    fn parse_structured_upstream_defaults() {
        let cfg = parse_config(r#"{"servers":[{"protocol":"dot","address":"1.1.1.1"}]}"#).unwrap();
        match &cfg.upstreams[0] {
            Upstream::Dot { addr, sni } => {
                assert_eq!(addr, &"1.1.1.1:853".parse().unwrap());
                assert_eq!(sni, "1.1.1.1");
            }
            _ => panic!("dot"),
        }
        let cfg = parse_config(r#"{"servers":[{"protocol":"doh","address":"1.1.1.1"}]}"#).unwrap();
        match &cfg.upstreams[0] {
            Upstream::Doh {
                addr,
                host,
                path,
                sni,
            } => {
                assert_eq!(addr, &"1.1.1.1:443".parse().unwrap());
                assert_eq!(host, "1.1.1.1");
                assert_eq!(path, "/dns-query");
                assert_eq!(sni, "1.1.1.1");
            }
            _ => panic!("doh"),
        }
    }

    #[test]
    fn parse_structured_upstream_object() {
        let cfg = parse_config(r#"{"servers":[{"protocol":"dot","address":"1.1.1.1","port":853,"sni":"cloudflare-dns.com"}]}"#).unwrap();
        match &cfg.upstreams[0] {
            Upstream::Dot { addr, sni } => {
                assert_eq!(addr, &"1.1.1.1:853".parse().unwrap());
                assert_eq!(sni, "cloudflare-dns.com");
            }
            _ => panic!("dot"),
        }
        let cfg = parse_config(r#"{"servers":[{"protocol":"doh","address":"1.1.1.1","port":443,"sni":"dns.example","path":"/dns-query"}]}"#).unwrap();
        match &cfg.upstreams[0] {
            Upstream::Doh { host, path, .. } => {
                assert_eq!(host, "dns.example");
                assert_eq!(path, "/dns-query");
            }
            _ => panic!("doh"),
        }
    }

    #[test]
    fn error_display_and_upstream_addr_are_complete() {
        assert_eq!(ConfigError::Io("x".into()).to_string(), "config io: x");
        assert_eq!(ConfigError::Json("x".into()).to_string(), "config json: x");
        assert_eq!(ConfigError::Missing("x").to_string(), "config missing: x");
        assert_eq!(
            ConfigError::BadValue("x").to_string(),
            "config bad value: x"
        );

        let dot = Upstream::Dot {
            addr: "1.1.1.1:853".parse().unwrap(),
            sni: "x".into(),
        };
        assert_eq!(dot.addr().port(), 853);
        let doh = Upstream::Doh {
            addr: "1.1.1.1:443".parse().unwrap(),
            host: "x".into(),
            path: "/p".into(),
            sni: "x".into(),
        };
        assert_eq!(doh.addr().port(), 443);
    }

    #[test]
    fn hostname_upstream_resolves_and_preserves_sni() {
        let cfg = parse_config(r#"{"servers":["https://localhost:8443/dns-query#example.com"]}"#)
            .unwrap();
        match &cfg.upstreams[0] {
            Upstream::Doh {
                host, sni, path, ..
            } => {
                assert_eq!(host, "example.com");
                assert_eq!(sni, "example.com");
                assert_eq!(path, "/dns-query");
            }
            _ => panic!("doh"),
        }
        let cfg = parse_config(r#"{"servers":["tls://localhost:853#dns.example"]}"#).unwrap();
        match &cfg.upstreams[0] {
            Upstream::Dot { sni, .. } => assert_eq!(sni, "dns.example"),
            _ => panic!("dot"),
        }
    }

    #[test]
    fn config_parsers_cover_remaining_error_paths() {
        assert!(parse_config(r#"{"listen":"bad"}"#).is_err());
        assert!(parse_config(r#"{"servers":{}}"#).is_err());
        assert!(parse_config(r#"{"servers":[1]}"#).is_err());
        assert!(parse_config(r#"{"servers":["bad-address"]}"#).is_err());
        assert!(parse_config(r#"{"servers":[]}"#).is_err());
        assert!(parse_config("not json").is_err());

        assert!(parse_upstream("tls://bad-address").is_none());
        assert!(parse_upstream("https://bad-address").is_none());
        assert!(parse_upstream("udp://bad-address").is_none());
        assert!(parse_upstream("").is_none());
        assert!(parse_socket_addr("1.2.3.4:bad", 53).is_none());
        assert!(parse_socket_addr("bad:53", 53).is_none());
        assert!(parse_socket_addr("[::1]:53", 53).is_some());

        let bad_obj = json::parse(r#"{"protocol":"unknown","address":"1.2.3.4"}"#).unwrap();
        assert!(super::parse_upstream_obj(&bad_obj).is_none());
    }
}
