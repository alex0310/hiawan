use std::io;
use std::time::Duration;

use crate::transport::http;
use crate::transport::tls::TlsStream;

pub const API_LOGIN: &str = "/api/v1/login";
pub const API_DNS: &str = "/api/v1/dns";
pub const API_WS: &str = "/api/v1/fptn";

/// Build the `Client-Agent` header value, matching upstream
/// `FptnClient(<os>/<version>)`.
pub fn client_agent(version: &str) -> String {
    format!("FptnClient(Linux/{})", version)
}

fn json_escape(s: &str) -> String {
    let mut out = String::with_capacity(s.len() + 2);
    for c in s.chars() {
        match c {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            _ => out.push(c),
        }
    }
    out
}

/// Extract a top-level string value from a flat JSON object. Sufficient for
/// the small FPTN API responses; not a general JSON parser.
pub fn json_value(body: &str, key: &str) -> Option<String> {
    let pattern = format!("\"{}\"", key);
    let after_key = &body[body.find(&pattern)? + pattern.len()..];
    let rest = after_key[after_key.find(':')? + 1..].trim_start();
    let rest = rest.strip_prefix('"')?;
    let mut out = String::new();
    let mut chars = rest.chars();
    while let Some(c) = chars.next() {
        match c {
            '"' => return Some(out),
            '\\' => {
                if let Some(e) = chars.next() {
                    match e {
                        'n' => out.push('\n'),
                        'r' => out.push('\r'),
                        't' => out.push('\t'),
                        '"' => out.push('"'),
                        '\\' => out.push('\\'),
                        '/' => out.push('/'),
                        other => out.push(other),
                    }
                }
            }
            _ => out.push(c),
        }
    }
    None
}

/// Log in and return the JWT access token.
pub fn login(
    host: &str,
    port: u16,
    sni: &str,
    username: &str,
    password: &str,
    reality: bool,
    timeout: Duration,
) -> io::Result<String> {
    login_with_mark(host, port, sni, username, password, reality, timeout, 0)
}

#[allow(clippy::too_many_arguments)]
pub fn login_with_mark(
    host: &str,
    port: u16,
    sni: &str,
    username: &str,
    password: &str,
    reality: bool,
    timeout: Duration,
    fwmark: u32,
) -> io::Result<String> {
    let mut stream = TlsStream::connect_with_mark(host, port, sni, reality, timeout, fwmark)?;
    let body = format!(
        r#"{{ "username": "{}", "password": "{}" }}"#,
        json_escape(username),
        json_escape(password)
    );
    let host_header = format!("{}:{}", host, port);
    let resp = http::request(
        &mut stream,
        &host_header,
        "POST",
        API_LOGIN,
        &[("Content-Type", "application/json".to_string())],
        Some(body.as_bytes()),
        timeout,
    )?;
    if resp.status() != 200 {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            format!("login failed: HTTP {}", resp.status()),
        ));
    }
    json_value(resp.body_str(), "access_token").ok_or_else(|| {
        io::Error::new(
            io::ErrorKind::InvalidData,
            "no access_token in login response",
        )
    })
}

/// Fetch DNS settings; returns `(dns, dns_ipv6)`.
pub fn dns(
    host: &str,
    port: u16,
    sni: &str,
    token: &str,
    reality: bool,
    timeout: Duration,
) -> io::Result<(String, String)> {
    dns_with_mark(host, port, sni, token, reality, timeout, 0)
}

pub fn dns_with_mark(
    host: &str,
    port: u16,
    sni: &str,
    token: &str,
    reality: bool,
    timeout: Duration,
    fwmark: u32,
) -> io::Result<(String, String)> {
    let mut stream = TlsStream::connect_with_mark(host, port, sni, reality, timeout, fwmark)?;
    let host_header = format!("{}:{}", host, port);
    let resp = http::request(
        &mut stream,
        &host_header,
        "GET",
        API_DNS,
        &[("Authorization", format!("Bearer {}", token))],
        None,
        timeout,
    )?;
    if resp.status() != 200 {
        return Err(io::Error::new(
            io::ErrorKind::ConnectionRefused,
            format!("dns failed: HTTP {}", resp.status()),
        ));
    }
    let dns = json_value(resp.body_str(), "dns")
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "no dns in response"))?;
    let dns_ipv6 = json_value(resp.body_str(), "dns_ipv6").unwrap_or_default();
    Ok((dns, dns_ipv6))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn json_extracts_values() {
        let body = r#"{"access_token": "abc.def.ghi", "x": 1}"#;
        assert_eq!(
            json_value(body, "access_token").as_deref(),
            Some("abc.def.ghi")
        );
        let dns = r#"{"dns": "8.8.8.8", "dns_ipv6": "2001:4860:4860::8888" }"#;
        assert_eq!(json_value(dns, "dns").as_deref(), Some("8.8.8.8"));
        assert_eq!(
            json_value(dns, "dns_ipv6").as_deref(),
            Some("2001:4860:4860::8888")
        );
    }

    #[test]
    fn json_handles_escapes() {
        let body = r#"{"token": "a\"b\nc"}"#;
        assert_eq!(json_value(body, "token").as_deref(), Some("a\"b\nc"));
    }
}
