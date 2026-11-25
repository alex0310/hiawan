//! Чистая логика watchdog MASQUE (Sans-I/O): разбор пробы, решение о
//! рестарте/ротации порта/fail-open и состояние для `status`. Сетевые вызовы
//! и перезапуск демона остаются в `bin/glue/warp_masque_sys.rs`.

use hiawan_masque::config::MASQUE_PORTS;
use std::path::Path;

/// Сколько подряд неудачных проб допускаем до ротации порта.
pub const MASQUE_PROBE_FAILURE_THRESHOLD: u32 = 3;
/// Имя файла состояния рядом с секретным профилем enroll.
pub const MASQUE_WATCHDOG_STATE_NAME: &str = "masque-watchdog.json";

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ProbeResult {
    pub ok: bool,
    pub rtt_ms: Option<u64>,
}

/// Разбор вывода `hiawan-masque probe`: `{"probe_ok":true,"rtt_ms":58}`.
/// Ненулевой exit-code и не-JSON означают неудачу (RTT не публикуем).
pub fn parse_probe_output(text: &str, exit_code: i32) -> ProbeResult {
    if exit_code != 0 {
        return ProbeResult {
            ok: false,
            rtt_ms: None,
        };
    }
    let line = text
        .lines()
        .rev()
        .find(|s| !s.trim().is_empty())
        .unwrap_or("");
    let v: serde_json::Value = serde_json::from_str(line.trim()).unwrap_or(serde_json::Value::Null);
    let ok = v.get("probe_ok").and_then(|x| x.as_bool()).unwrap_or(false);
    ProbeResult {
        ok,
        rtt_ms: if ok {
            v.get("rtt_ms").and_then(|x| x.as_u64())
        } else {
            None
        },
    }
}

/// Следующий порт из списка точек Cloudflare; `None` — список исчерпан.
pub fn next_port(current: u16) -> Option<u16> {
    let idx = MASQUE_PORTS.iter().position(|p| *p == current)?;
    MASQUE_PORTS.get(idx + 1).copied()
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MasqueWatchdogAction {
    Healthy,
    Restart,
    RotatePort(u16),
    FailOpen,
}

/// Решение тика. Fail-open «липкий»: после снятия туннеля не перезапускаем его
/// фоново, пока оператор явно не поднимет `up`.
pub fn decide(
    daemon_alive: bool,
    failures: u32,
    current_port: u16,
    fail_open: bool,
) -> MasqueWatchdogAction {
    if fail_open {
        return MasqueWatchdogAction::FailOpen;
    }
    if !daemon_alive {
        return MasqueWatchdogAction::Restart;
    }
    if failures < MASQUE_PROBE_FAILURE_THRESHOLD {
        return MasqueWatchdogAction::Healthy;
    }
    match next_port(current_port) {
        Some(port) => MasqueWatchdogAction::RotatePort(port),
        None => MasqueWatchdogAction::FailOpen,
    }
}

/// Имя действия для JSON-отчёта/лога (без `Debug`-представления в интерфейсе).
pub fn action_name(action: MasqueWatchdogAction) -> &'static str {
    match action {
        MasqueWatchdogAction::Healthy => "healthy",
        MasqueWatchdogAction::Restart => "restart",
        MasqueWatchdogAction::RotatePort(_) => "rotate_port",
        MasqueWatchdogAction::FailOpen => "fail_open",
    }
}

/// Файл состояния лежит рядом с профилем enroll (не внутри секретного JSON).
pub fn state_path(enroll_path: &str) -> String {
    Path::new(enroll_path)
        .with_file_name(MASQUE_WATCHDOG_STATE_NAME)
        .to_string_lossy()
        .into_owned()
}

/// Единый JSON и для stdout watchdog, и для файла состояния `status`.
/// `fail_open` дублируется как метрика `hiawan_masque_fail_open` (0/1).
pub fn render_state_json(
    action: MasqueWatchdogAction,
    failures: u32,
    probe: &ProbeResult,
    port: u16,
    fail_open: bool,
) -> String {
    serde_json::json!({
        "action": action_name(action),
        "probe_ok": probe.ok,
        "rtt_ms": probe.rtt_ms,
        "probe_failures": failures,
        "port": port,
        "fail_open": fail_open,
        "hiawan_masque_fail_open": if fail_open { 1 } else { 0 },
    })
    .to_string()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn probe_output_parses_rtt_and_failures() {
        assert_eq!(
            parse_probe_output("{\"probe_ok\":true,\"rtt_ms\":58}\n", 0),
            ProbeResult {
                ok: true,
                rtt_ms: Some(58)
            }
        );
        assert_eq!(
            parse_probe_output("log\n{\"self_test\":true,\"probe_ok\":true,\"qsid\":0}", 0),
            ProbeResult {
                ok: true,
                rtt_ms: None
            }
        );
        assert_eq!(
            parse_probe_output("{\"probe_ok\":true,\"rtt_ms\":1}", 1),
            ProbeResult {
                ok: false,
                rtt_ms: None
            }
        );
        assert_eq!(
            parse_probe_output("curl: timeout", 0),
            ProbeResult {
                ok: false,
                rtt_ms: None
            }
        );
    }

    #[test]
    fn port_rotation_stops_at_last() {
        assert_eq!(next_port(443), Some(500));
        assert_eq!(next_port(8095), None);
        assert_eq!(next_port(9999), None);
    }

    #[test]
    fn watchdog_decides_restart_rotate_fail_open() {
        assert_eq!(decide(true, 0, 443, false), MasqueWatchdogAction::Healthy);
        assert_eq!(decide(false, 0, 443, false), MasqueWatchdogAction::Restart);
        assert_eq!(
            decide(true, MASQUE_PROBE_FAILURE_THRESHOLD, 443, false),
            MasqueWatchdogAction::RotatePort(500)
        );
        assert_eq!(
            decide(true, MASQUE_PROBE_FAILURE_THRESHOLD, 8095, false),
            MasqueWatchdogAction::FailOpen
        );
        // Повторный тик после fail-open не поднимает туннель снова.
        assert_eq!(decide(false, 99, 443, true), MasqueWatchdogAction::FailOpen);
    }

    #[test]
    fn state_json_exposes_metric_without_secrets() {
        let p = ProbeResult {
            ok: true,
            rtt_ms: Some(42),
        };
        let text = render_state_json(MasqueWatchdogAction::RotatePort(500), 3, &p, 500, false);
        let v: serde_json::Value = serde_json::from_str(&text).unwrap();
        assert_eq!(v["action"], "rotate_port");
        assert_eq!(v["rtt_ms"], 42);
        assert_eq!(v["probe_failures"], 3);
        assert_eq!(v["port"], 500);
        assert_eq!(v["hiawan_masque_fail_open"], 0);
        assert!(!text.contains("token"));
        assert_eq!(action_name(MasqueWatchdogAction::FailOpen), "fail_open");
        assert_eq!(action_name(MasqueWatchdogAction::Healthy), "healthy");
        assert_eq!(action_name(MasqueWatchdogAction::Restart), "restart");
    }

    #[test]
    fn state_file_sits_next_to_profile() {
        assert_eq!(
            state_path("/etc/hiawan/warp-masque.json"),
            "/etc/hiawan/masque-watchdog.json"
        );
        assert_eq!(state_path("masque.json"), "masque-watchdog.json");
    }
}
