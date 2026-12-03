//! Разбор config.json для plugin-dnsd.

use hiawan_plugin_sdk::json::{self, JVal};
use std::fmt;
use std::fs;
use std::net::SocketAddr;
use std::path::Path;

pub use crate::upstream::{
    host_from_authority, parse_socket_addr, parse_upstream, split_upstream_address, Upstream,
};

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

/// Разобрать объект `servers[]` с явными полями `protocol`/`port`/`sni`/`path`.
/// Адрес может содержать схему (`https://host:8443/`) — она отбрасывается в
/// `split_upstream_address`, чтобы URI-форма и структурированная форма были
/// эквивалентны.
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
    let (authority, uri_path, uri_sni) = split_upstream_address(address);
    let addr = parse_socket_addr(authority, port.unwrap_or(default_port))?;
    let default_host = host_from_authority(authority).unwrap_or(addr.ip().to_string());
    let sni = sni.or(uri_sni);
    let path = path.or(uri_path);
    match proto {
        "udp" => Some(Upstream::Udp(addr)),
        "dot" | "tls" => Some(Upstream::Dot {
            addr,
            sni: sni.unwrap_or(default_host),
        }),
        "doh" | "https" => {
            let host = sni.clone().unwrap_or(default_host.clone());
            Some(Upstream::Doh {
                addr,
                host: host.clone(),
                path: path.unwrap_or("/dns-query".to_string()),
                sni: sni.unwrap_or(default_host),
            })
        }
        _ => None,
    }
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
    #[test]
    fn structured_object_accepts_uri_address_with_protocol() {
        let cfg =
            parse_config(r#"{"servers":[{"address":"https://localhost:8443/","protocol":"doh"}]}"#)
                .unwrap();
        match &cfg.upstreams[0] {
            Upstream::Doh {
                host, sni, path, ..
            } => {
                assert_eq!(host, "localhost");
                assert_eq!(sni, "localhost");
                assert_eq!(path, "/");
            }
            _ => panic!("doh"),
        }
        let cfg = parse_config(
            r#"{"servers":[{"address":"https://localhost:8443/dns-query#example.com","protocol":"doh"}]}"#,
        )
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
        let cfg = parse_config(
            r#"{"servers":[{"address":"tls://localhost:853#dns.example","protocol":"dot"}]}"#,
        )
        .unwrap();
        match &cfg.upstreams[0] {
            Upstream::Dot { sni, .. } => assert_eq!(sni, "dns.example"),
            _ => panic!("dot"),
        }
        assert!(
            parse_config(r#"{"servers":[{"address":"https://bad host/","protocol":"doh"}]}"#)
                .is_err()
        );
        assert_eq!(
            split_upstream_address("https://1.1.1.1:8443/"),
            ("1.1.1.1:8443", Some("/".to_string()), None)
        );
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
}
