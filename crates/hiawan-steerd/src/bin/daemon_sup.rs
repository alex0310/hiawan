//! Интеграция супервизора плагинов в epoll-цикл демона:
//! применение спеки, сигналы, таймеры backoff/RSS, ctl `apply`, shutdown.

use hiawan_core::logbuf::{LogLevel, LogRing};
use hiawan_steerd::config::DaemonConfig;
use hiawan_steerd::supervisor::{ApplyOutcome, PluginSupervisor, SupervisorConfig};

pub const RSS_CHECK_INTERVAL_MS: u64 = 5000;

pub fn sup_config(cfg: &DaemonConfig) -> SupervisorConfig {
    SupervisorConfig {
        spec_path: cfg.spec_path.clone(),
        ctl_socket: cfg.ctl_socket.clone(),
        dns_socket: cfg.dns_socket.clone(),
        allow_unsigned_plugins: cfg.allow_unsigned_plugins,
    }
}

pub fn log_info(ring: &mut LogRing, now_ms: u64, msg: &str) {
    let _ = ring.push(LogLevel::Info, now_ms, msg.as_bytes());
}

pub fn log_warn(ring: &mut LogRing, now_ms: u64, msg: &str) {
    let _ = ring.push(LogLevel::Warn, now_ms, msg.as_bytes());
}

pub fn apply_spec(
    sup: &mut PluginSupervisor,
    scfg: &SupervisorConfig,
    ring: &mut LogRing,
    now_ms: u64,
) -> ApplyOutcome {
    let mut sink = |m: &str| {
        if m.contains("ошибка")
            || m.contains("отклонён")
            || m.contains("запрещён")
            || m.contains("неожиданный")
            || m.contains("VmRSS")
        {
            log_warn(ring, now_ms, m);
        } else {
            log_info(ring, now_ms, m);
        }
    };
    let out = sup.apply_spec_path(scfg, now_ms, &mut sink);
    if !out.ok || out.degraded {
        log_warn(ring, now_ms, &format!("apply: {}", out.message));
    } else {
        log_info(ring, now_ms, &format!("apply: {}", out.message));
    }
    out
}

pub fn handle_sigchld(sup: &mut PluginSupervisor, ring: &mut LogRing, now_ms: u64) {
    let mut sink = |m: &str| {
        if m.contains("неожиданный") || m.contains("SIGKILL") {
            log_warn(ring, now_ms, m);
        } else {
            log_info(ring, now_ms, m);
        }
    };
    sup.reap_children(now_ms, &mut sink);
}

pub fn handle_tick(
    sup: &mut PluginSupervisor,
    scfg: &SupervisorConfig,
    ring: &mut LogRing,
    now_ms: u64,
    last_rss_check_ms: &mut u64,
) {
    let mut sink = |m: &str| {
        if m.contains("неожиданный")
            || m.contains("SIGKILL")
            || m.contains("VmRSS")
            || m.contains("ошибка")
            || m.contains("запрещён")
            || m.contains("spawn")
        {
            log_warn(ring, now_ms, m);
        } else {
            log_info(ring, now_ms, m);
        }
    };
    sup.tick(scfg, now_ms, &mut sink);
    if now_ms.saturating_sub(*last_rss_check_ms) >= RSS_CHECK_INTERVAL_MS {
        sup.check_rss(now_ms, &mut sink, hiawan_steerd::plugins::RSS_LIMIT_KB);
        *last_rss_check_ms = now_ms;
    }
}

/// Вычислить задержку до следующего пробуждения таймера (мс).
pub fn next_timer_ms(
    cfg: &DaemonConfig,
    sup: &PluginSupervisor,
    now_ms: u64,
    last_rss_check_ms: u64,
) -> u64 {
    let purge = cfg
        .min_ttl
        .saturating_mul(1000)
        .max(super::PURGE_INTERVAL_MS);
    let mut next = purge;
    if let Some(dl) = sup.next_deadline_ms() {
        let wait = dl.saturating_sub(now_ms).max(1);
        if wait < next {
            next = wait;
        }
    }
    let rss_wait = RSS_CHECK_INTERVAL_MS
        .saturating_sub(now_ms.saturating_sub(last_rss_check_ms))
        .max(1);
    if rss_wait < next {
        next = rss_wait;
    }
    next
}

/// Цикл graceful-shutdown: SIGTERM всем, ожидание завершения/таймаутов до ~5s.
pub fn shutdown_plugins(sup: &mut PluginSupervisor, scfg: &SupervisorConfig, ring: &mut LogRing) {
    let start = super::now_ms();
    let mut sink = |m: &str| {
        let now = super::now_ms();
        if m.contains("SIGKILL") || m.contains("неожиданный") {
            log_warn(ring, now, m);
        } else {
            log_info(ring, now, m);
        }
    };
    sup.shutdown_begin(start, &mut sink);
    // Ожидаем завершения: крутим reap+tick с короткими паузами, но не дольше 5 секунд.
    while sup.has_live_children() && super::now_ms().saturating_sub(start) < 5000 {
        sup.reap_children(super::now_ms(), &mut sink);
        sup.tick(scfg, super::now_ms(), &mut sink);
        if !sup.has_live_children() {
            break;
        }
        std::thread::sleep(std::time::Duration::from_millis(50));
        sup.reap_children(super::now_ms(), &mut sink);
    }
    // Финальная зачистка.
    sup.reap_children(super::now_ms(), &mut sink);
}

pub fn handle_ctl(
    listener: &std::os::unix::net::UnixListener,
    engine: &hiawan_core::engine::SteerEngine,
    ring: &mut LogRing,
    genl_ready: bool,
    metrics_listen: &str,
    supervisor: &mut PluginSupervisor,
    scfg: &SupervisorConfig,
) {
    use hiawan_steerd::control::{self, ControlRequest};
    use std::io::{BufRead, BufReader, Write};
    while let Ok((mut stream, _)) = listener.accept() {
        let _ = stream.set_read_timeout(Some(std::time::Duration::from_secs(2)));
        let mut line = String::new();
        {
            let mut reader = BufReader::new(&mut stream);
            if reader.read_line(&mut line).unwrap_or(0) == 0 {
                continue;
            }
        }
        let response = match control::parse_request(line.trim_end()) {
            Ok(ControlRequest::GetLogs { min_level, limit }) => {
                control::render_logs_response(ring, min_level, limit)
            }
            Ok(ControlRequest::Status) => control::render_status_response(
                genl_ready,
                engine.cache_len(),
                metrics_listen,
                ring.dropped(),
            ),
            Ok(ControlRequest::Apply) => {
                let out = apply_spec(supervisor, scfg, ring, super::now_ms());
                control::render_apply_response(out.ok, out.generation, out.degraded, &out.message)
            }
            Err(e) => control::render_error(e),
        };
        let _ = stream.write_all(response.as_bytes());
    }
}

pub fn handle_metrics(
    listener: &std::net::TcpListener,
    engine: &mut hiawan_core::engine::SteerEngine,
) {
    use hiawan_core::engine::{EngineAction, EngineEvent};
    use hiawan_core::metrics;
    use std::io::{Read, Write};
    while let Ok((mut stream, _)) = listener.accept() {
        let _ = stream.set_read_timeout(Some(std::time::Duration::from_secs(2)));
        let mut head = [0u8; 512];
        let n = stream.read(&mut head).unwrap_or(0);
        if !metrics::is_metrics_request(&head[..n]) {
            continue;
        }
        for action in engine.handle(EngineEvent::MetricsScrapeRequested) {
            if let EngineAction::SendHttpMetricsResponse { body } = action {
                let response = metrics::render_response(&body);
                let _ = stream.write_all(&response);
            }
        }
    }
}
