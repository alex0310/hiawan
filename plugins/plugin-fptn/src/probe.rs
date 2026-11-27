//! `fptn.probe` / `fptn-tcp-probe`: TCP RTT до сервера FPTN.
//! Чистый разбор параметров + один системный вызов в glue-части плагина.

use std::net::{TcpStream, ToSocketAddrs};
use std::time::{Duration, Instant};

pub const DEFAULT_PROBE_TIMEOUT_MS: u64 = 3000;
pub const MAX_PROBE_TIMEOUT_MS: u64 = 30_000;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProbeTarget {
    pub host: String,
    pub port: u16,
    pub timeout_ms: u64,
}

pub fn parse_target(host: &str, port: u16, timeout_ms: Option<u64>) -> Result<ProbeTarget, String> {
    let host = host.trim();
    if host.is_empty() || host.len() > 253 || host.chars().any(|c| c.is_whitespace()) {
        return Err("invalid probe host".to_string());
    }
    if port == 0 {
        return Err("invalid probe port".to_string());
    }
    let timeout_ms = timeout_ms.unwrap_or(DEFAULT_PROBE_TIMEOUT_MS);
    if timeout_ms == 0 || timeout_ms > MAX_PROBE_TIMEOUT_MS {
        return Err("invalid probe timeout".to_string());
    }
    Ok(ProbeTarget {
        host: host.to_string(),
        port,
        timeout_ms,
    })
}

/// RTT в миллисекундах; `0` допустим для очень быстрого loopback.
pub fn probe_tcp(target: &ProbeTarget) -> Result<u64, String> {
    let addr = (target.host.as_str(), target.port)
        .to_socket_addrs()
        .map_err(|e| format!("resolve: {e}"))?
        .next()
        .ok_or("no address".to_string())?;
    let timeout = Duration::from_millis(target.timeout_ms);
    let started = Instant::now();
    let stream = TcpStream::connect_timeout(&addr, timeout).map_err(|e| format!("connect: {e}"))?;
    let rtt = started.elapsed().as_millis().min(u64::MAX as u128) as u64;
    drop(stream);
    Ok(rtt)
}

/// Экранирование текста ошибки для JSON-ответа (без внешней зависимости).
pub fn json_error(text: &str) -> String {
    let escaped = text
        .replace('\\', "\\\\")
        .replace('"', "\\\"")
        .replace('\n', "\\n");
    format!("\"{escaped}\"")
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::TcpListener;

    #[test]
    fn parses_and_validates_target() {
        let t = parse_target(" 127.0.0.1 ", 443, None).unwrap();
        assert_eq!(t.host, "127.0.0.1");
        assert_eq!(t.timeout_ms, DEFAULT_PROBE_TIMEOUT_MS);
        assert!(parse_target("", 443, None).is_err());
        assert!(parse_target("host", 0, None).is_err());
        assert!(parse_target("host", 443, Some(0)).is_err());
        assert!(parse_target("host", 443, Some(MAX_PROBE_TIMEOUT_MS + 1)).is_err());
    }

    #[test]
    fn json_error_is_escaped() {
        assert_eq!(json_error("a\"b\\c\nd"), "\"a\\\"b\\\\c\\nd\"");
    }

    #[test]
    fn loopback_probe_returns_rtt() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        let target = parse_target("127.0.0.1", port, Some(1000)).unwrap();
        assert!(probe_tcp(&target).is_ok());
        let bad = parse_target("127.0.0.1", 1, Some(50)).unwrap();
        assert!(probe_tcp(&bad).is_err());
        let unresolved = parse_target("no-such-host.invalid", 443, Some(50)).unwrap();
        assert!(probe_tcp(&unresolved).is_err());
    }
}
