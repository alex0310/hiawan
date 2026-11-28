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

/// Interpret a login HTTP response. Kept separate from the TLS/HTTP exchange so
/// the status and body handling can be exercised without a server.
fn login_response(body: &str, status: u16) -> io::Result<String> {
    if status != 200 {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            format!("login failed: HTTP {}", status),
        ));
    }
    json_value(body, "access_token").ok_or_else(|| {
        io::Error::new(
            io::ErrorKind::InvalidData,
            "no access_token in login response",
        )
    })
}

/// Interpret a DNS HTTP response (same rationale as [`login_response`]).
fn dns_response(body: &str, status: u16) -> io::Result<(String, String)> {
    if status != 200 {
        return Err(io::Error::new(
            io::ErrorKind::ConnectionRefused,
            format!("dns failed: HTTP {}", status),
        ));
    }
    let dns = json_value(body, "dns")
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "no dns in response"))?;
    let dns_ipv6 = json_value(body, "dns_ipv6").unwrap_or_default();
    Ok((dns, dns_ipv6))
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
    login_response(resp.body_str(), resp.status())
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
    dns_response(resp.body_str(), resp.status())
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
        let all = r#"{"token":"a\rb\tc\"d\\e\/f\qg"}"#;
        assert_eq!(
            json_value(all, "token").as_deref(),
            Some("a\rb\tc\"d\\e/fqg")
        );
        assert_eq!(json_value(r#"{"token":"abc"#, "token"), None);
    }

    #[test]
    fn client_agent_and_json_escape() {
        assert_eq!(client_agent("1.2.3"), "FptnClient(Linux/1.2.3)");
        assert_eq!(json_escape("a\"b\\c\nd\re\tf"), "a\\\"b\\\\c\\nd\\re\\tf");
    }

    #[test]
    fn login_response_covers_success_and_failures() {
        let ok = r#"{"access_token":"tok.en"}"#;
        assert_eq!(login_response(ok, 200).unwrap(), "tok.en");
        let e = login_response(ok, 401).unwrap_err();
        assert_eq!(e.kind(), io::ErrorKind::PermissionDenied);
        assert!(e.to_string().contains("HTTP 401"));
        let e = login_response(r#"{"other":1}"#, 200).unwrap_err();
        assert_eq!(e.kind(), io::ErrorKind::InvalidData);
    }

    #[test]
    fn dns_response_covers_success_and_failures() {
        let ok = r#"{"dns":"1.1.1.1","dns_ipv6":"fd00::1"}"#;
        assert_eq!(
            dns_response(ok, 200).unwrap(),
            ("1.1.1.1".to_string(), "fd00::1".to_string())
        );
        assert_eq!(
            dns_response(r#"{"dns":"8.8.8.8"}"#, 200).unwrap(),
            ("8.8.8.8".to_string(), String::new())
        );
        let e = dns_response(ok, 500).unwrap_err();
        assert_eq!(e.kind(), io::ErrorKind::ConnectionRefused);
        assert!(e.to_string().contains("HTTP 500"));
        let e = dns_response(r#"{"other":1}"#, 200).unwrap_err();
        assert_eq!(e.kind(), io::ErrorKind::InvalidData);
    }

    #[test]
    fn login_and_dns_wrappers_report_unreachable_endpoint() {
        // No real network/root: 127.0.0.1:1 refuses the TCP connect at once.
        let t = Duration::from_millis(50);
        assert!(login("127.0.0.1", 1, "sni", "u", "p", false, t).is_err());
        assert!(dns("127.0.0.1", 1, "sni", "tok", false, t).is_err());
    }
}
