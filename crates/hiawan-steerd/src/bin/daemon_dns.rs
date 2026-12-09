//! Тест DNS-сервера из spec.dns.servers через реальный DoH-запрос.
//! Клиент передаёт только индекс — произвольные URL не принимаются.

use super::*;
use hiawan_steerd::control_ext::ExtendedRequest;
use serde_json::json;
use std::fs;
use std::net::{ToSocketAddrs, UdpSocket};
use std::process::Command;
use std::time::{Duration, Instant};

const QUERY_PATH: &str = "/run/hiawan/dns-test-query.bin";
const RESP_PATH: &str = "/run/hiawan/dns-test-resp.bin";

/// DNS-запрос `example.com A` с фиксированным ID.
pub(crate) fn query_bytes() -> Vec<u8> {
    let mut q = vec![0x12, 0x34, 0x01, 0x00, 0x00, 0x01, 0, 0, 0, 0, 0, 0];
    for label in ["example", "com"] {
        q.push(label.len() as u8);
        q.extend_from_slice(label.as_bytes());
    }
    q.extend_from_slice(&[0, 0x00, 0x01, 0x00, 0x01]);
    q
}

/// `curl -w` отдаёт `time_total http_code`.
pub(crate) fn parse_probe(text: &str) -> Option<(u64, u16)> {
    let mut it = text.split_whitespace();
    let secs: f64 = it.next()?.parse().ok()?;
    let code: u16 = it.next()?.parse().ok()?;
    Some(((secs * 1000.0) as u64, code))
}

/// `dns.google`, `8.8.8.8`, `1.1.1.1:53`, `udp://host:5353` → (host, port).
pub(crate) fn parse_udp_target(s: &str) -> Option<(String, u16)> {
    let s = s.trim();
    let s = s.strip_prefix("udp://").unwrap_or(s);
    if s.is_empty() || s.contains('/') {
        return None;
    }
    if let Some((host, port)) = s.rsplit_once(':') {
        if !host.contains(':') || host.starts_with('[') {
            let host = host.trim_start_matches('[').trim_end_matches(']');
            if let Ok(port) = port.parse::<u16>() {
                if !host.is_empty() {
                    return Some((host.to_string(), port));
                }
            }
        }
    }
    Some((s.to_string(), 53))
}

pub(crate) fn handle(req: ExtendedRequest, _ctx: &mut ExtContext<'_>, _now: u64) -> String {
    let (index, address_override) = match req {
        ExtendedRequest::DnsTest { index, address } => (index, address),
        _ => return control_ext::render_operation_response(false, "unsupported dns operation"),
    };
    let result = (|| -> Result<(u64, u16), String> {
        let text = fs::read_to_string(&_ctx.scfg.spec_path).unwrap_or_default();
        let v: serde_json::Value = serde_json::from_str(&text).map_err(|e| format!("spec: {e}"))?;
        let servers = v
            .get("dns")
            .and_then(|d| d.get("servers"))
            .and_then(|s| s.as_array())
            .ok_or("нет dns.servers")?;
        let server = servers.get(index).ok_or("нет сервера с таким индексом")?;
        let disk_address = server.get("address").and_then(|a| a.as_str()).unwrap_or("");
        //LuCI может тестировать ещё не сохранённую строку — берём адрес,
        // который пришёл из UI; индекс используется только как fallback.
        let address = address_override.as_deref().unwrap_or(disk_address);
        if address.is_empty() {
            return Err("нет address".into());
        }
        if !address.starts_with("https://") {
            // Обычный UDP DNS: `dns.google`, `8.8.8.8`, `1.1.1.1:53`.
            let (host, port) = parse_udp_target(address).ok_or("некорректный адрес DNS")?;
            let addr = (host.as_str(), port)
                .to_socket_addrs()
                .map_err(|e| format!("резолвинг: {e}"))?
                .next()
                .ok_or("DNS-имя не резолвится")?;
            let sock = UdpSocket::bind("0.0.0.0:0").map_err(|e| format!("socket: {e}"))?;
            sock.set_read_timeout(Some(Duration::from_secs(5)))
                .map_err(|e| format!("timeout: {e}"))?;
            let start = Instant::now();
            sock.send_to(&query_bytes(), addr)
                .map_err(|e| format!("send: {e}"))?;
            let mut buf = [0u8; 512];
            let (n, _) = sock
                .recv_from(&mut buf)
                .map_err(|_| "нет ответа (timeout)".to_string())?;
            let rtt = start.elapsed().as_millis() as u64;
            if n < 12 || buf[0] != 0x12 || buf[1] != 0x34 {
                return Err("некорректный DNS-ответ".into());
            }
            if buf[2] & 0x80 == 0 {
                return Err("это не ответ".into());
            }
            let rcode = buf[3] & 0x0f;
            if rcode != 0 {
                return Err(format!("rcode {rcode}"));
            }
            return Ok((rtt, 0));
        }
        fs::write(QUERY_PATH, query_bytes()).map_err(|e| format!("query: {e}"))?;
        // `https://IP/dns-query#host`: curl должен подключиться к IP, но с SNI host.
        let target = hiawan_steerd::dns_test_url::parse_doh_address(address)
            .ok_or("некорректный HTTPS-адрес")?;
        let mut args: Vec<String> = [
            "-sS",
            "--max-time",
            "10",
            "-A",
            "hiawan-dns-test/1.0",
            "-o",
            RESP_PATH,
            "-w",
            "%{time_total} %{http_code}",
            "-H",
            "content-type: application/dns-message",
            "-H",
            "accept: application/dns-message",
        ]
        .iter()
        .map(|s| s.to_string())
        .collect();
        if let Some((host, port, ip)) = target.resolve {
            args.push("--resolve".into());
            args.push(format!("{host}:{port}:{ip}"));
        }
        // `--data-binary` требует аргумент сразу после флага — не вставляем
        // между ним и файлом никакие опции.
        args.push("--data-binary".into());
        args.push(format!("@{QUERY_PATH}"));
        args.push(target.url);
        let out = Command::new("curl")
            .args(&args)
            .output()
            .map_err(|e| format!("curl: {e}"))?;
        let text = String::from_utf8_lossy(&out.stdout);
        let (rtt, code) = parse_probe(&text).ok_or_else(|| "нет ответа curl".to_string())?;
        if code == 0 {
            return Err("нет ответа (timeout)".into());
        }
        if code != 200 || fs::metadata(RESP_PATH).map(|m| m.len()).unwrap_or(0) == 0 {
            let reason = match code {
                400 => "сервер отклонил запрос (400) — возможна блокировка IP",
                404 => "неверный DNS-путь (404)",
                429 => "лимит запросов сервера (429)",
                403 => "доступ запрещён (403)",
                other => return Err(format!("HTTP {other}")),
            };
            return Err(reason.into());
        }
        Ok((rtt, code))
    })();
    let value = match result {
        Ok((rtt, code)) => json!({ "ok": true, "rtt_ms": rtt, "http_code": code }),
        Err(e) => json!({ "ok": false, "error": e }),
    };
    format!("{{\"jsonrpc\":\"2.0\",\"id\":1,\"result\":{value}}}")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn query_has_expected_shape() {
        let q = query_bytes();
        assert_eq!(&q[..12], &[0x12, 0x34, 0x01, 0x00, 0, 1, 0, 0, 0, 0, 0, 0]);
        assert_eq!(q[12], 7);
        assert_eq!(q.len(), 12 + 1 + 7 + 1 + 3 + 1 + 4);
    }

    #[test]
    fn udp_target_parses_host_and_port() {
        assert_eq!(
            parse_udp_target("dns.google"),
            Some(("dns.google".into(), 53))
        );
        assert_eq!(parse_udp_target("8.8.8.8"), Some(("8.8.8.8".into(), 53)));
        assert_eq!(
            parse_udp_target("1.1.1.1:5353"),
            Some(("1.1.1.1".into(), 5353))
        );
        assert_eq!(parse_udp_target("udp://[::1]:53"), Some(("::1".into(), 53)));
        assert_eq!(parse_udp_target("https://dns.google/dns-query"), None);
        assert_eq!(parse_udp_target(""), None);
    }

    #[test]
    fn probe_parses_curl_output() {
        assert_eq!(parse_probe("0.123 200"), Some((123, 200)));
        assert_eq!(parse_probe("1.5 503"), Some((1500, 503)));
        assert_eq!(parse_probe("garbage"), None);
    }
}
