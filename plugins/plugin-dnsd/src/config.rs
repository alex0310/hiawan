//! Разбор config.json для plugin-dnsd.

use hiawan_plugin_sdk::json::{self, JVal};
use std::fmt;
use std::fs;
use std::net::SocketAddr;
use std::path::Path;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DnsdConfig {
    pub listen: SocketAddr,
    pub upstreams: Vec<SocketAddr>,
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
        Some(s) => parse_addr(s).ok_or(ConfigError::BadValue("listen"))?,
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

fn parse_upstreams(v: &JVal) -> Result<Vec<SocketAddr>, ConfigError> {
    let arr = v
        .get("servers")
        .or_else(|| v.get("upstreams"))
        .and_then(|x| x.as_arr())
        .ok_or(ConfigError::Missing("servers"))?;
    let mut out = Vec::new();
    for item in arr {
        let addr_str = match item {
            JVal::Str(s) => s.as_str(),
            JVal::Obj(_) => item
                .get("address")
                .and_then(|x| x.as_str())
                .ok_or(ConfigError::BadValue("servers.address"))?,
            _ => return Err(ConfigError::BadValue("servers")),
        };
        let addr = parse_addr(addr_str).ok_or(ConfigError::BadValue("servers.address"))?;
        out.push(addr);
    }
    Ok(out)
}

fn parse_addr(s: &str) -> Option<SocketAddr> {
    if let Ok(a) = s.parse::<SocketAddr>() {
        return Some(a);
    }
    // allow "1.2.3.4" or "1.2.3.4:53" or "[::1]:53"; default port 53
    if let Ok(ip) = s.parse::<std::net::IpAddr>() {
        return Some(SocketAddr::new(ip, 53));
    }
    // host:port where host is IPv4 without brackets
    if let Some((host, port)) = s.rsplit_once(':') {
        if !host.contains(':') {
            if let (Ok(ip), Ok(p)) = (host.parse::<std::net::IpAddr>(), port.parse::<u16>()) {
                return Some(SocketAddr::new(ip, p));
            }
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
        assert_eq!(cfg.upstreams, vec!["1.1.1.1:53".parse().unwrap()]);
        assert_eq!(cfg.fakeip, None);
    }

    #[test]
    fn parse_full_config() {
        let cfg = parse_config(
            r#"{"listen":"127.0.0.1:5353","servers":[{"address":"8.8.8.8:53"},{"address":"1.0.0.1"}],"fakeip":"198.18.0.0/15"}"#,
        )
        .unwrap();
        assert_eq!(cfg.upstreams.len(), 2);
        assert_eq!(cfg.upstreams[1].port(), 53);
        assert_eq!(cfg.fakeip.as_deref(), Some("198.18.0.0/15"));
    }

    #[test]
    fn parse_string_servers_and_upstreams_alias() {
        let cfg = parse_config(r#"{"upstreams":["9.9.9.9:53"]}"#).unwrap();
        assert_eq!(cfg.upstreams[0], "9.9.9.9:53".parse().unwrap());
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
            parse_config(r#"{"servers":[{"address":"bad"}]}"#),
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
        assert_eq!(parse_addr("1.2.3.4"), Some("1.2.3.4:53".parse().unwrap()));
        assert_eq!(
            parse_addr("[::1]:5353"),
            Some("[::1]:5353".parse().unwrap())
        );
        assert_eq!(parse_addr("garbage"), None);
    }
}
