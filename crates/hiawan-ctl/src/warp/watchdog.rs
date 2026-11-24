//! Watchdog/failover для WARP: handshake age, probe, roam decision.

use super::{EndpointPool, WARP_HANDSHAKE_MAX_AGE_SEC, WARP_PROBE_FAILURE_THRESHOLD};

/// Нужен ли failover: handshake старше 150 c И/ИЛИ N провалов активной пробы.
pub fn needs_failover(last_handshake_age_sec: u64, probe_failures: u32) -> bool {
    last_handshake_age_sec > WARP_HANDSHAKE_MAX_AGE_SEC
        || probe_failures >= WARP_PROBE_FAILURE_THRESHOLD
}

/// Парсит `wg show <iface> latest-handshakes`: строки `<peer_pubkey>\t<unix_ts>`.
/// Возвращает максимальный unix timestamp (0 = handshake не было).
pub fn parse_latest_handshake(output: &str) -> Option<u64> {
    let mut max_ts: Option<u64> = None;
    for line in output.lines() {
        let line = line.trim();
        if line.is_empty() {
            continue;
        }
        // Формат: <key>\t<ts>  или <key> <ts>
        let ts_str = line.rsplit(['\t', ' ']).next()?;
        let ts: u64 = ts_str.parse().ok()?;
        max_ts = Some(max_ts.map_or(ts, |m| m.max(ts)));
    }
    max_ts
}

/// Возраст handshake в секундах. Если handshake не было (ts==0) — считаем очень старым.
pub fn handshake_age_sec(now_unix: u64, last_handshake_unix: u64) -> u64 {
    if last_handshake_unix == 0 {
        return u64::MAX / 2;
    }
    now_unix.saturating_sub(last_handshake_unix)
}

/// Команда чтения handshake через `wg`/`awg`.
pub fn render_latest_handshake_cmd(driver: super::WarpDriver) -> String {
    let base = match driver {
        super::WarpDriver::Wireguard => "wg",
        super::WarpDriver::AmneziaWg => "awg",
    };
    std::format!("{} show {} latest-handshakes", base, super::WARP_IFACE)
}

/// Команда активной пробы через туннель. `trace` показывает и HTTP-код, и `warp=on`:
/// рукопожатие может быть, а Cloudflare — молча отбрасывать данные без PATCH/reg
/// (steer/wbreg.c, wbscan.c). DNS привязан к 1.1.1.1, чтобы не утекать через wan;
/// `-4` — чтобы curl не пытался AAAA через возможно отсутствующий IPv6.
pub fn render_probe_cmd() -> String {
    std::format!(
        "curl -4 -sS --interface {} --resolve one.one.one.one:443:1.1.1.1 --max-time 8 -w '\\n__HIAWAN_HTTP_STATUS:%{{http_code}}__' https://one.one.one.one/cdn-cgi/trace",
        super::WARP_IFACE
    )
}

/// Поле `key=value` из тела `/cdn-cgi/trace`.
pub fn trace_field<'a>(body: &'a str, key: &str) -> &'a str {
    let prefix = std::format!("{key}=");
    for line in body.lines() {
        if let Some(v) = line.strip_prefix(&prefix) {
            return v.trim();
        }
    }
    ""
}

/// Проба успешна при 2xx/3xx и (если trace вернул поля) `warp=on|plus` с колонией.
pub fn probe_ok(output: &str, exit_code: i32) -> bool {
    if exit_code != 0 {
        return false;
    }
    let (body, status) = crate::cli::parse_curl_http_output(output);
    let code_ok = match status {
        Some(s) => (200..400).contains(&s),
        None => matches!(output.trim().as_bytes().first(), Some(b'2' | b'3')),
    };
    if !code_ok {
        return false;
    }
    if body.contains("warp=") {
        let warp = trace_field(body, "warp");
        (warp == "on" || warp == "plus") && !trace_field(body, "colo").is_empty()
    } else {
        true
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum WatchdogAction {
    Healthy,
    Roam,
    FailOpen,
}

pub fn watchdog_tick(
    last_handshake_age_sec: u64,
    probe_failures: u32,
    pool: &mut EndpointPool,
) -> WatchdogAction {
    if !needs_failover(last_handshake_age_sec, probe_failures) {
        return WatchdogAction::Healthy;
    }
    if pool.advance().is_some() {
        WatchdogAction::Roam
    } else {
        WatchdogAction::FailOpen
    }
}

/// Решение watchdog с учётом активной пробы.
pub fn watchdog_decide(
    now_unix: u64,
    last_handshake_unix: Option<u64>,
    probe_failures: u32,
) -> (u64, bool) {
    let age = handshake_age_sec(now_unix, last_handshake_unix.unwrap_or(0));
    let failover = needs_failover(age, probe_failures);
    (age, failover)
}
