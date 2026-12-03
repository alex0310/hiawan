//! Тест DNS-сервера из spec.dns.servers через реальный DoH-запрос.
//! Клиент передаёт только индекс — произвольные URL не принимаются.

use super::*;
use hiawan_steerd::control_ext::ExtendedRequest;
use serde_json::json;
use std::fs;
use std::process::Command;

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

pub(crate) fn handle(req: ExtendedRequest, _ctx: &mut ExtContext<'_>, _now: u64) -> String {
    let index = match req {
        ExtendedRequest::DnsTest { index } => index,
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
        let address = server
            .get("address")
            .and_then(|a| a.as_str())
            .ok_or("нет address")?;
        if !address.starts_with("https://") {
            return Err("тест поддерживает только DoH (https://)".into());
        }
        fs::write(QUERY_PATH, query_bytes()).map_err(|e| format!("query: {e}"))?;
        let cmd = format!(
            "curl -sS --max-time 10 -o {RESP_PATH} -w '%{{time_total}} %{{http_code}}' -H 'content-type: application/dns-message' --data-binary @{QUERY_PATH} '{address}'"
        );
        let out = Command::new("sh")
            .args(["-c", &cmd])
            .output()
            .map_err(|e| format!("curl: {e}"))?;
        let text = String::from_utf8_lossy(&out.stdout);
        let (rtt, code) = parse_probe(&text).ok_or_else(|| "нет ответа curl".to_string())?;
        if code == 0 {
            return Err("нет ответа (timeout)".into());
        }
        if code != 200 || fs::metadata(RESP_PATH).map(|m| m.len()).unwrap_or(0) == 0 {
            return Err(format!("HTTP {code}"));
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
    fn probe_parses_curl_output() {
        assert_eq!(parse_probe("0.123 200"), Some((123, 200)));
        assert_eq!(parse_probe("1.5 503"), Some((1500, 503)));
        assert_eq!(parse_probe("garbage"), None);
    }
}
