//! пулы/стратегии FPTN (§10.1 ТЗ): выбор набора серверов и ротация туннеля.
//! Чистая логика без сети и без таймеров — системная обвязка подставляет счётчик.

use crate::config::ServerInfo;
use std::time::Duration;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Strategy {
    Rolling,
    DualRolling,
    TripleRolling,
    BrowserMimicry,
}

impl Strategy {
    /// Сколько серверов участвует в одной волне логина.
    pub fn window(self) -> usize {
        match self {
            Strategy::Rolling => 1,
            Strategy::DualRolling => 2,
            Strategy::TripleRolling => 3,
            Strategy::BrowserMimicry => 2,
        }
    }
}

/// Неизвестное значение не ломает соединение: используется `rolling`.
pub fn parse(text: &str) -> Strategy {
    match text.trim() {
        "dual-rolling-tunnel" | "dual_rolling" => Strategy::DualRolling,
        "triple-rolling-tunnel" | "triple_rolling" => Strategy::TripleRolling,
        "browser-mimicry" | "browser_mimicry" => Strategy::BrowserMimicry,
        _ => Strategy::Rolling,
    }
}

/// Выбрать окно серверов с ротацией по номеру попытки.
pub fn select(pool: &[ServerInfo], strategy: Strategy, rotation: usize) -> Vec<ServerInfo> {
    if pool.is_empty() {
        return Vec::new();
    }
    let count = strategy.window().min(pool.len());
    let mut out = Vec::with_capacity(count);
    for i in 0..count {
        let idx = rotation.saturating_add(i) % pool.len();
        out.push(pool[idx].clone());
    }
    out
}

/// `tunnel_lifetime` из спеки: число секунд, `Nm`, `Nh` или пусто.
pub fn parse_lifetime(text: &str) -> Option<Duration> {
    let value = text.trim();
    if value.is_empty() {
        return None;
    }
    let (digits, factor) = if let Some(n) = value.strip_suffix('m') {
        (n, 60u64)
    } else if let Some(h) = value.strip_suffix('h') {
        (h, 3600u64)
    } else {
        (value, 1u64)
    };
    let secs = digits.parse::<u64>().ok()?;
    if secs == 0 {
        return None;
    }
    Some(Duration::from_secs(secs.saturating_mul(factor)))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn pool() -> Vec<ServerInfo> {
        (0..4)
            .map(|i| ServerInfo {
                name: format!("s{i}"),
                host: format!("10.0.0.{i}"),
                port: 443,
                ..Default::default()
            })
            .collect()
    }

    #[test]
    fn strategy_windows_and_rotation() {
        assert_eq!(parse("rolling-tunnel"), Strategy::Rolling);
        assert_eq!(parse("dual-rolling-tunnel"), Strategy::DualRolling);
        assert_eq!(parse("triple-rolling-tunnel"), Strategy::TripleRolling);
        assert_eq!(parse("browser-mimicry"), Strategy::BrowserMimicry);
        assert_eq!(parse("unknown"), Strategy::Rolling);

        let servers = pool();
        let one = select(&servers, Strategy::Rolling, 2);
        assert_eq!(one[0].name, "s2");
        let two = select(&servers, Strategy::DualRolling, 3);
        assert_eq!(two[0].name, "s3");
        assert_eq!(two[1].name, "s0");
        assert_eq!(select(&servers, Strategy::TripleRolling, 0).len(), 3);
        assert!(select(&[], Strategy::Rolling, 0).is_empty());
    }

    #[test]
    fn lifetime_formats() {
        assert_eq!(parse_lifetime(""), None);
        assert_eq!(parse_lifetime("0"), None);
        assert_eq!(parse_lifetime("bad"), None);
        assert_eq!(parse_lifetime("30"), Some(Duration::from_secs(30)));
        assert_eq!(parse_lifetime("5m"), Some(Duration::from_secs(300)));
        assert_eq!(parse_lifetime("2h"), Some(Duration::from_secs(7200)));
    }
}
