//! Парсинг upstream URI в структурированные поля.

use serde_json::{json, Map, Value};
use std::net::IpAddr;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UpstreamSpec {
    pub protocol: String,
    pub address: String,
    pub port: u16,
    pub sni: Option<String>,
    pub path: Option<String>,
    pub detour: Option<String>,
    pub origin_url: Option<String>,
}

impl UpstreamSpec {
    pub fn to_json(&self) -> Value {
        let mut m = Map::new();
        m.insert("protocol".to_string(), json!(self.protocol));
        m.insert("address".to_string(), json!(self.address));
        m.insert("port".to_string(), json!(self.port));
        if let Some(sni) = &self.sni {
            m.insert("sni".to_string(), json!(sni));
        }
        if let Some(path) = &self.path {
            m.insert("path".to_string(), json!(path));
        }
        if let Some(detour) = &self.detour {
            m.insert("detour".to_string(), json!(detour));
        }
        if let Some(origin_url) = &self.origin_url {
            m.insert("origin_url".to_string(), json!(origin_url));
        }
        Value::Object(m)
    }

    pub fn is_ip(&self) -> bool {
        self.address.parse::<IpAddr>().is_ok()
    }

    pub fn hostname(&self) -> &str {
        self.sni.as_deref().unwrap_or(&self.address)
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct ParseOptions {
    pub sni_override: Option<String>,
    pub detour: Option<String>,
}

pub fn parse_uri(uri: &str, opts: &ParseOptions) -> Result<UpstreamSpec, String> {
    let s = uri.trim();
    if s.is_empty() {
        return Err("пустой upstream URI".to_string());
    }
    let mut spec = if let Some(rest) = s.strip_prefix("tls://") {
        parse_dot(rest)?
    } else if let Some(rest) = s.strip_prefix("dot://") {
        parse_dot(rest)?
    } else if let Some(rest) = s.strip_prefix("https://") {
        parse_doh(rest)?
    } else if let Some(rest) = s.strip_prefix("doh://") {
        parse_doh(rest)?
    } else if let Some(rest) = s.strip_prefix("udp://") {
        let (host, port) = parse_host_port(rest, 53)?;
        UpstreamSpec {
            protocol: "udp".to_string(),
            address: host,
            port,
            sni: None,
            path: None,
            detour: None,
            origin_url: None,
        }
    } else {
        let (host, port) = parse_host_port(s, 53)?;
        UpstreamSpec {
            protocol: "udp".to_string(),
            address: host,
            port,
            sni: None,
            path: None,
            detour: None,
            origin_url: None,
        }
    };
    if let Some(sni) = &opts.sni_override {
        spec.sni = Some(sni.clone());
    }
    spec.detour = opts.detour.clone();
    if !spec.is_ip() {
        spec.origin_url = Some(s.to_string());
        if spec.sni.is_none() {
            spec.sni = Some(spec.address.clone());
        }
    }
    Ok(spec)
}

fn parse_dot(rest: &str) -> Result<UpstreamSpec, String> {
    let (addr_s, sni) = split_hash(rest);
    let (host, port) = parse_host_port(addr_s, 853)?;
    let sni = if sni.is_empty() {
        host.clone()
    } else {
        sni.to_string()
    };
    Ok(UpstreamSpec {
        protocol: "dot".to_string(),
        address: host,
        port,
        sni: Some(sni),
        path: None,
        detour: None,
        origin_url: None,
    })
}

fn parse_doh(rest: &str) -> Result<UpstreamSpec, String> {
    let (main, sni) = split_hash(rest);
    let (authority, path) = match main.split_once('/') {
        Some((a, p)) => (a, format!("/{}", p)),
        None => (main, "/dns-query".to_string()),
    };
    let (host, port) = parse_host_port(authority, 443)?;
    let sni = if sni.is_empty() {
        host.clone()
    } else {
        sni.to_string()
    };
    Ok(UpstreamSpec {
        protocol: "doh".to_string(),
        address: host,
        port,
        sni: Some(sni),
        path: Some(path),
        detour: None,
        origin_url: None,
    })
}

fn split_hash(s: &str) -> (&str, &str) {
    match s.rsplit_once('#') {
        Some((a, b)) => (a, b),
        None => (s, ""),
    }
}

fn parse_host_port(s: &str, default_port: u16) -> Result<(String, u16), String> {
    let s = s.trim();
    if s.is_empty() {
        return Err("пустой адрес upstream".to_string());
    }
    if let Some(rest) = s.strip_prefix('[') {
        let Some(end) = rest.find(']') else {
            return Err(format!("некорректный IPv6 адрес: {s}"));
        };
        let host = &rest[..end];
        let tail = &rest[end + 1..];
        let port = if tail.is_empty() {
            default_port
        } else if let Some(p) = tail.strip_prefix(':') {
            p.parse::<u16>()
                .map_err(|_| format!("некорректный порт: {s}"))?
        } else {
            return Err(format!("некорректный адрес: {s}"));
        };
        return Ok((host.to_string(), port));
    }
    if let Some((host, port)) = s.rsplit_once(':') {
        if !host.is_empty() && !host.contains(':') {
            let port = port
                .parse::<u16>()
                .map_err(|_| format!("некорректный порт: {s}"))?;
            return Ok((host.to_string(), port));
        }
    }
    Ok((s.to_string(), default_port))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn opts() -> ParseOptions {
        ParseOptions::default()
    }

    #[test]
    fn parse_ip_with_fragment() {
        let u = parse_uri("tls://9.9.9.9:853#dns.quad9.net", &opts()).unwrap();
        assert_eq!(u.protocol, "dot");
        assert_eq!(u.address, "9.9.9.9");
        assert_eq!(u.port, 853);
        assert_eq!(u.sni.as_deref(), Some("dns.quad9.net"));
        assert!(u.origin_url.is_none());
        let u = parse_uri("https://1.1.1.1:8443/#cloudflare-dns.com", &opts()).unwrap();
        assert_eq!(u.address, "1.1.1.1");
        assert_eq!(u.port, 8443);
        assert_eq!(u.path.as_deref(), Some("/"));
        assert_eq!(u.sni.as_deref(), Some("cloudflare-dns.com"));
    }

    #[test]
    fn parse_hostname_defaults() {
        let u = parse_uri("https://dns-ai.ru", &opts()).unwrap();
        assert_eq!(u.protocol, "doh");
        assert_eq!(u.address, "dns-ai.ru");
        assert_eq!(u.port, 443);
        assert_eq!(u.sni.as_deref(), Some("dns-ai.ru"));
        assert_eq!(u.path.as_deref(), Some("/dns-query"));
        assert_eq!(u.origin_url.as_deref(), Some("https://dns-ai.ru"));
        let u = parse_uri("https://geohide.ru/", &opts()).unwrap();
        assert_eq!(u.path.as_deref(), Some("/"));
        assert_eq!(u.sni.as_deref(), Some("geohide.ru"));
        let u = parse_uri("https://geohide.ru:8443/", &opts()).unwrap();
        assert_eq!(u.port, 8443);
        assert_eq!(u.path.as_deref(), Some("/"));
    }

    #[test]
    fn parse_ip_literal_https() {
        let u = parse_uri("https://1.1.1.1", &opts()).unwrap();
        assert_eq!(u.protocol, "doh");
        assert_eq!(u.address, "1.1.1.1");
        assert_eq!(u.port, 443);
        assert_eq!(u.path.as_deref(), Some("/dns-query"));
        assert_eq!(u.sni.as_deref(), Some("1.1.1.1"));
        assert!(u.origin_url.is_none());
    }

    #[test]
    fn parse_sni_override_and_detour() {
        let opts = ParseOptions {
            sni_override: Some("custom.sni".into()),
            detour: Some("wg0".into()),
        };
        let u = parse_uri("https://dns-ai.ru/dns-query", &opts).unwrap();
        assert_eq!(u.sni.as_deref(), Some("custom.sni"));
        assert_eq!(u.detour.as_deref(), Some("wg0"));
    }

    #[test]
    fn parse_errors() {
        assert!(parse_uri("", &opts()).is_err());
        assert!(parse_uri("tls://[::1", &opts()).is_err());
        assert!(parse_uri("tls://host:notaport", &opts()).is_err());
    }

    #[test]
    fn parse_bracketed_ipv6_port_error() {
        assert_eq!(
            parse_host_port("[::1]:853", 53).unwrap(),
            ("::1".to_string(), 853)
        );
        assert!(parse_uri("tls://[::1]:bad#ip6", &opts()).is_err());
        assert!(parse_uri("https://[::1]:bad/", &opts()).is_err());
    }

    #[test]
    fn parse_uri_covers_all_schemes_and_host_port_branches() {
        let dot = parse_uri("dot://dns.example#decoy.example", &opts()).unwrap();
        assert_eq!(dot.protocol, "dot");
        assert_eq!(dot.port, 853);
        assert_eq!(dot.sni.as_deref(), Some("decoy.example"));

        let doh = parse_uri("doh://dns.example/dns-query", &opts()).unwrap();
        assert_eq!(doh.protocol, "doh");
        assert_eq!(doh.port, 443);
        assert_eq!(doh.path.as_deref(), Some("/dns-query"));

        let udp = parse_uri("udp://dns.example:5353", &opts()).unwrap();
        assert_eq!(udp.protocol, "udp");
        assert_eq!(udp.port, 5353);

        let bare = parse_uri("dns.example:5353", &opts()).unwrap();
        assert_eq!(bare.address, "dns.example");
        assert_eq!(bare.port, 5353);

        let hostname = parse_uri("dns.example", &opts()).unwrap();
        assert_eq!(hostname.sni.as_deref(), Some("dns.example"));
        assert_eq!(hostname.origin_url.as_deref(), Some("dns.example"));

        let v6 = parse_uri("[::1]", &opts()).unwrap();
        assert_eq!(v6.address, "::1");
        assert_eq!(v6.port, 53);

        for bad in ["dot://", "https://", "tls://", "[::1", "[::1]x", "x:bad"] {
            assert!(parse_uri(bad, &opts()).is_err(), "{bad}");
        }
    }

    #[test]
    fn to_json_has_origin_url() {
        let u = parse_uri("https://cf.dns-ai.ru/dns-query", &opts()).unwrap();
        let v = u.to_json();
        assert_eq!(v["origin_url"], "https://cf.dns-ai.ru/dns-query");
        assert_eq!(v["sni"], "cf.dns-ai.ru");
    }
}
