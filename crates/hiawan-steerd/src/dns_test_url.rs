//! Подготовка URL для `dns.test`: адрес из spec может содержать `#SNI`.
//!
//! Формат `https://<IP>/dns-query#<host>`: подключаемся к IP, но TLS SNI и
//! HTTP Host должны быть `<host>`. curl для этого требует `--resolve`.

use std::net::IpAddr;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DohTest {
    pub url: String,
    /// `--resolve <host>:<port>:<ip>` — только когда в адресе IP + явный SNI.
    pub resolve: Option<(String, u16, String)>,
}

pub fn parse_doh_address(raw: &str) -> Option<DohTest> {
    let (base, sni) = match raw.split_once('#') {
        Some((u, s)) if !s.is_empty() => (u, Some(s)),
        _ => (raw, None),
    };
    let rest = base.strip_prefix("https://")?;
    let (authority, path) = match rest.split_once('/') {
        Some((a, p)) => (a, p),
        None => (rest, ""),
    };
    if authority.is_empty() {
        return None;
    }
    let (host, port) = match authority.rsplit_once(':') {
        Some((h, p)) if h.parse::<IpAddr>().is_ok() => (h, p.parse::<u16>().ok()?),
        _ => (authority, 443),
    };
    if sni.is_none() || host.parse::<IpAddr>().is_err() {
        return Some(DohTest {
            url: base.to_string(),
            resolve: None,
        });
    }
    let sni = sni.unwrap_or(host).to_string();
    Some(DohTest {
        url: format!("https://{sni}:{port}/{path}"),
        resolve: Some((sni, port, host.to_string())),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ip_with_sni_uses_resolve() {
        assert_eq!(
            parse_doh_address("https://109.120.187.249/dns-query#dns.magicdns.ru"),
            Some(DohTest {
                url: "https://dns.magicdns.ru:443/dns-query".into(),
                resolve: Some(("dns.magicdns.ru".into(), 443, "109.120.187.249".into())),
            })
        );
    }

    #[test]
    fn plain_uri_and_hostname_are_untouched() {
        assert_eq!(
            parse_doh_address("https://dns.magicdns.ru/dns-query"),
            Some(DohTest {
                url: "https://dns.magicdns.ru/dns-query".into(),
                resolve: None,
            })
        );
        assert_eq!(
            parse_doh_address("https://1.1.1.1:8443/dns-query"),
            Some(DohTest {
                url: "https://1.1.1.1:8443/dns-query".into(),
                resolve: None,
            })
        );
    }

    #[test]
    fn rejects_non_https_and_empty_authority() {
        assert_eq!(parse_doh_address("8.8.8.8:53"), None);
        assert_eq!(parse_doh_address("https:///dns-query"), None);
    }
}
