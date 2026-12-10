//! Чистые хелперы для «реального» теста маршрута: разбор вывода `getent`,
//! `ping`, `ip route get` и рендеринг ответа ctl. Сеть остаётся в bin-обвязке.

use serde_json::json;

/// Первый IPv4-адрес из вывода `getent ahostsv4` / `nslookup`.
pub fn first_ip(text: &str) -> Option<String> {
    text.lines()
        .filter(|line| !line.trim_start().starts_with("Server:"))
        .flat_map(|line| line.split_whitespace())
        .find(|word| {
            let mut parts = word.split('.');
            parts.clone().count() == 4
                && parts
                    .all(|p| !p.is_empty() && p.len() <= 3 && p.bytes().all(|b| b.is_ascii_digit()))
        })
        .map(str::to_string)
}

/// `(принято пакетов, средний RTT мс)` из вывода busybox `ping -c 3`.
pub fn ping_stats(text: &str) -> Option<(u32, Option<u32>)> {
    // "3 packets transmitted, 3 packets received, 0% packet loss":
    // число принятых пакетов стоит непосредственно перед "received".
    let received = text.lines().find_map(|line| {
        let words: Vec<&str> = line.split_whitespace().collect();
        let pos = words.iter().position(|w| w.starts_with("transmitted"))?;
        words
            .iter()
            .skip(pos + 1)
            .take_while(|w| !w.contains('%'))
            .find_map(|w| w.trim_end_matches(',').parse::<u32>().ok())
    })?;
    let rtt = text.lines().find_map(|line| {
        let tail = line.split("= ").nth(1)?;
        let avg = tail.split_whitespace().next()?.split('/').nth(1)?;
        avg.parse::<f64>().ok().map(|v| (v.round() as u32).max(1))
    });
    Some((received, rtt))
}

/// `(устройство, таблица)` из строки `ip route get`.
pub fn route_info(text: &str) -> Option<(String, Option<u32>)> {
    let words: Vec<&str> = text.split_whitespace().collect();
    let dev = words
        .iter()
        .position(|w| *w == "dev")
        .and_then(|i| words.get(i + 1))?
        .to_string();
    let table = words
        .iter()
        .position(|w| *w == "table")
        .and_then(|i| words.get(i + 1))
        .and_then(|s| s.parse::<u32>().ok());
    Some((dev, table))
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RouteProbe {
    pub query: String,
    pub address: String,
    pub route: String,
    pub device: String,
    pub table: Option<u32>,
    pub route_id: u8,
    pub output: String,
    pub ping_received: Option<u32>,
    pub ping_rtt_ms: Option<u32>,
    pub http_code: Option<u16>,
    pub http_ms: Option<u32>,
    pub error: String,
}

impl RouteProbe {
    pub fn ok(&self) -> bool {
        self.error.is_empty()
            && self.http_code.is_some_and(|c| (200..400).contains(&c))
            && self.ping_received.is_some_and(|n| n > 0)
    }

    pub fn render(&self) -> String {
        json!({
            "ok": self.ok(),
            "query": self.query,
            "address": self.address,
            "route": self.route,
            "device": self.device,
            "table": self.table,
            "route_id": self.route_id,
            "output": self.output,
            "ping": { "received": self.ping_received, "rtt_ms": self.ping_rtt_ms },
            "availability": { "http": self.http_code, "ms": self.http_ms },
            "error": self.error,
        })
        .to_string()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_getent_output() {
        assert_eq!(
            first_ip("104.18.26.239 STREAM adguard-vpn.com\n104.18.27.239 STREAM"),
            Some("104.18.26.239".into())
        );
        assert_eq!(
            first_ip(
                "Server:\t127.0.0.1\nAddress:\t127.0.0.1:53\nName:\ta.example\nAddress: 1.2.3.4\n"
            ),
            Some("1.2.3.4".into())
        );
        assert_eq!(first_ip("bad\n"), None);
    }

    #[test]
    fn parses_ping_summary() {
        let text = "PING 1.1.1.1: 56 data bytes\n64 bytes from 1.1.1.1: seq=0 ttl=57 time=9.3 ms\n\n--- 1.1.1.1 ping statistics ---\n3 packets transmitted, 3 packets received, 0% packet loss\nround-trip min/avg/max/mdev = 8.1/9.2/10.3/0.4 ms\n";
        assert_eq!(ping_stats(text), Some((3, Some(9))));
        assert_eq!(
            ping_stats("1 packets transmitted, 0 packets received"),
            Some((0, None))
        );
        assert_eq!(ping_stats("garbage"), None);
    }

    #[test]
    fn parses_route_get() {
        let text = "104.18.26.239 dev tun-fptn0 table 102 src 172.20.255.1 mark 0x20000 uid 0";
        assert_eq!(route_info(text), Some(("tun-fptn0".into(), Some(102))));
        assert_eq!(
            route_info("x dev wan src 1.2.3.4"),
            Some(("wan".into(), None))
        );
        assert_eq!(route_info("garbage"), None);
    }

    #[test]
    fn renders_probe_json_and_ok() {
        let p = RouteProbe {
            query: "a.example".into(),
            address: "1.2.3.4".into(),
            route: "1.2.3.4 dev wan".into(),
            device: "wan".into(),
            table: None,
            route_id: 0,
            output: "direct".into(),
            ping_received: Some(3),
            ping_rtt_ms: Some(9),
            http_code: Some(200),
            http_ms: Some(15),
            error: String::new(),
        };
        assert!(p.ok());
        let v: serde_json::Value = serde_json::from_str(&p.render()).unwrap();
        assert_eq!(v["ok"], true);
        assert_eq!(v["ping"]["rtt_ms"], 9);
        assert_eq!(v["availability"]["http"], 200);
        let mut bad = p;
        bad.http_code = Some(451);
        assert!(!bad.ok());
    }
}
