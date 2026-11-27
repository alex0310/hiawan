//! Интеграция супервизора плагинов в epoll-цикл демона:
//! применение спеки, сигналы, таймеры backoff/RSS, ctl `apply`, shutdown.

use hiawan_core::logbuf::{LogLevel, LogRing};
use hiawan_steerd::coexistence;
use hiawan_steerd::config::DaemonConfig;
use hiawan_steerd::control::{FptnStatusView, PluginStatusView, RssBudgetView, WarpStatusView};
use hiawan_steerd::fptn_runtime::FptnPhase;
use hiawan_steerd::plugins::{plugin_ready_path, read_vmrss_kb, PluginState};
use hiawan_steerd::route_policy;
use hiawan_steerd::supervisor::{ApplyOutcome, PluginSupervisor, SupervisorConfig};
use hiawan_steerd::warp_runtime::WarpRuntime;
use std::fs;
use std::process::{Command as Process, Stdio};

pub const RSS_CHECK_INTERVAL_MS: u64 = 5000;

pub fn sup_config(cfg: &DaemonConfig) -> SupervisorConfig {
    SupervisorConfig {
        spec_path: cfg.spec_path.clone(),
        ctl_socket: cfg.ctl_socket.clone(),
        dns_socket: cfg.dns_socket.clone(),
        allow_unsigned_plugins: cfg.allow_unsigned_plugins,
        require_manifests: cfg.require_manifests,
        require_manifest_signatures: cfg.require_manifest_signatures,
        require_index_signatures: cfg.require_index_signatures,
        index_path: cfg.index_path.clone(),
        index_sig_path: cfg.index_sig_path.clone(),
        plugin_base_dir: hiawan_steerd::manifests::DEFAULT_MANIFEST_DIR.to_string(),
        isolation: hiawan_steerd::plugin_isolation::IsolationConfig {
            enabled: cfg.plugin_isolation,
            dnsd_uid: cfg.dnsd_uid,
            dnsd_gid: cfg.dnsd_gid,
        },
    }
}

fn plugin_state_label(state: &PluginState) -> &'static str {
    match state {
        PluginState::Stopped => "stopped",
        PluginState::Starting => "starting",
        PluginState::Running { .. } => "running",
        PluginState::Backoff { .. } => "backoff",
        PluginState::Stopping { .. } => "stopping",
        PluginState::Degraded { .. } => "degraded",
    }
}

fn fptn_phase_label(phase: FptnPhase) -> &'static str {
    match phase {
        FptnPhase::Idle => "idle",
        FptnPhase::WaitingSocket => "waiting_socket",
        FptnPhase::Connecting => "connecting",
        FptnPhase::Starting => "starting",
        FptnPhase::Running => "running",
        FptnPhase::Stopping => "stopping",
        FptnPhase::Failed => "failed",
    }
}

/// Снимок управляемых процессов для JSON-RPC `status`.
pub fn status_views(
    sup: &PluginSupervisor,
    warp: &WarpRuntime,
) -> (
    Vec<PluginStatusView>,
    FptnStatusView,
    WarpStatusView,
    RssBudgetView,
) {
    let plugins = sup
        .plugins
        .values()
        .map(|p| PluginStatusView {
            name: p.entry.name.clone(),
            state: plugin_state_label(&p.entry.state).to_string(),
            pid: p.pid,
            generation: p.entry.generation,
            failures: p.failures,
            rss_kb: p.pid.and_then(read_vmrss_kb),
            ready: plugin_ready_path(&p.entry.name).exists(),
        })
        .collect();
    let fptn = FptnStatusView {
        phase: fptn_phase_label(sup.fptn.phase).to_string(),
        tun: sup.fptn.tun.clone(),
    };
    let budget = RssBudgetView {
        total_bytes: sup.running_rss_bytes(),
        limit_bytes: hiawan_steerd::rss_budget::TOTAL_BUDGET_BYTES,
        rejections: sup.rss_budget_rejections,
    };
    (plugins, fptn, warp.view(), budget)
}

/// Поднять/опустить WARP через демона. Секреты не принимаются и не логируются.
pub fn warp_command(
    scfg: &SupervisorConfig,
    warp: &mut WarpRuntime,
    up: bool,
    now_ms: u64,
) -> String {
    use hiawan_steerd::control;

    let text = fs::read_to_string(&scfg.spec_path).unwrap_or_default();
    *warp = WarpRuntime::from_spec_text(&text);
    if up && !warp.enabled {
        warp.mark_error("masque/warp не включён в spec.json", now_ms);
        return control::render_warp_response(false, &warp.state, &warp.error);
    }
    let args = warp.command_args(up);
    let outcome = Process::new("/usr/bin/hiawan-ctl")
        .args(&args)
        .stdin(Stdio::null())
        .output();
    match outcome {
        Ok(out) if out.status.success() => {
            if up {
                warp.mark_up(now_ms);
            } else {
                warp.mark_down(now_ms);
            }
            control::render_warp_response(true, &warp.state, "ok")
        }
        Ok(out) => {
            let code = out
                .status
                .code()
                .map(|c| c.to_string())
                .unwrap_or_else(|| "signal".to_string());
            warp.mark_error(&format!("hiawan-ctl: exit {code}"), now_ms);
            control::render_warp_response(false, &warp.state, &warp.error)
        }
        Err(e) => {
            warp.mark_error(&format!("hiawan-ctl: {e}"), now_ms);
            control::render_warp_response(false, &warp.state, &warp.error)
        }
    }
}

/// Перечитать секцию transports и привести туннель в соответствие со спекой.
/// Плохая спека оставляет туннель в покое (честный `no-op`).
pub fn refresh_warp(scfg: &SupervisorConfig, warp: &mut WarpRuntime, now_ms: u64) {
    let text = fs::read_to_string(&scfg.spec_path).unwrap_or_default();
    if hiawan_core::spec::parse_spec(&text).is_err() {
        return;
    }
    let was_up = warp.state == "up";
    *warp = WarpRuntime::from_spec_text(&text);
    if warp.enabled && warp.state != "up" {
        let _ = warp_command(scfg, warp, true, now_ms);
    } else if !warp.enabled && was_up {
        let _ = warp_command(scfg, warp, false, now_ms);
    }
}

pub fn log_info(ring: &mut LogRing, now_ms: u64, msg: &str) {
    let _ = ring.push(LogLevel::Info, now_ms, msg.as_bytes());
}

pub fn log_warn(ring: &mut LogRing, now_ms: u64, msg: &str) {
    let _ = ring.push(LogLevel::Warn, now_ms, msg.as_bytes());
}

/// Применить спеку и свежую политику маршрутизации доменов. Политика меняется
/// при успешном принятии спеки; degraded-состояние плагинов не отменяет её —
/// иначе после восстановления плагина маршруты останутся от старой спеки.
pub fn apply_spec(
    sup: &mut PluginSupervisor,
    scfg: &SupervisorConfig,
    ring: &mut LogRing,
    engine: &mut hiawan_core::engine::SteerEngine,
    now_ms: u64,
) -> ApplyOutcome {
    let coex = coexistence::detect(hiawan_core::mark::HIAWAN_BYPASS_BIT);
    engine.set_coexistence_conflict(coex.conflict);
    if coex.zapret_detected || coex.zapret2_detected {
        let level_msg = if coex.conflict {
            "конфликт"
        } else {
            "обнаружен"
        };
        log_warn(
            ring,
            now_ms,
            &format!(
                "coexistence: zapret2={level_msg}, reasons={:?}",
                coex.reasons
            ),
        );
    }
    let built = route_policy::build_from_spec(std::path::Path::new(&scfg.spec_path));
    let out = {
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
        sup.apply_spec_path(scfg, now_ms, &mut sink)
    };
    if !out.ok {
        log_warn(ring, now_ms, &format!("apply: {}", out.message));
    } else {
        engine.set_policy(built.policy);
        for w in &built.warnings {
            log_warn(ring, now_ms, w);
        }
        if coex.conflict {
            log_warn(
                ring,
                now_ms,
                "coexistence: fail-open, классификация/tunnel verdicts подавлены до снятия конфликта меток",
            );
        }
        if out.degraded {
            log_warn(ring, now_ms, &format!("apply: {}", out.message));
        } else {
            log_info(ring, now_ms, &format!("apply: {}", out.message));
        }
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
        sup.check_total_budget(&mut sink);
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

/// Всё состояние control-plane в одной структуре: сигнатура `handle_ctl`
/// не разрастается до 8 аргументов (clippy::too_many_arguments без подавления).
pub struct CtlContext<'a> {
    pub listener: &'a std::os::unix::net::UnixListener,
    pub engine: &'a mut hiawan_core::engine::SteerEngine,
    pub ring: &'a mut LogRing,
    pub genl_ready: bool,
    pub metrics_listen: &'a str,
    pub peer_policy: &'a hiawan_steerd::peercred::PeerPolicy,
    pub deny_limiter: &'a mut hiawan_steerd::peercred::DenyLimiter,
    pub supervisor: &'a mut PluginSupervisor,
    pub scfg: &'a SupervisorConfig,
    pub warp: &'a mut WarpRuntime,
}

pub fn handle_ctl(ctx: &mut CtlContext<'_>) {
    use hiawan_steerd::control::{self, ControlRequest};
    use std::io::Write;
    let CtlContext {
        listener,
        engine,
        ring,
        genl_ready,
        metrics_listen,
        peer_policy,
        deny_limiter,
        supervisor,
        scfg,
        warp,
    } = ctx;
    while let Ok((mut stream, _)) = listener.accept() {
        // SO_PEERCRED до чтения запроса: чужие uid/gid не получают ответа,
        // тело отклонённого запроса не дочитывается (§6/§13 ТЗ).
        use std::os::fd::AsRawFd;
        let now = super::now_ms();
        let cred = match hiawan_steerd::peercred::authorize(stream.as_raw_fd(), peer_policy) {
            Some(cred) => cred,
            None => {
                if let Ok(cred) = hiawan_steerd::peercred::peer_cred(stream.as_raw_fd()) {
                    if deny_limiter.should_log(&cred) {
                        log_warn(
                            ring,
                            now,
                            &format!(
                                "ctl denied pid={} uid={} gid={}; body not read",
                                cred.pid, cred.uid, cred.gid
                            ),
                        );
                    }
                }
                continue;
            }
        };
        let _ = stream.set_read_timeout(Some(std::time::Duration::from_secs(2)));
        let line = match control::read_bounded_line(&mut stream, control::MAX_CONTROL_FRAME) {
            Ok(Some(line)) => line,
            Ok(None) => continue,
            Err(e) => {
                if deny_limiter.should_log(&cred) {
                    log_warn(
                        ring,
                        now,
                        &format!(
                            "ctl frame rejected for uid={} gid={}: {e}",
                            cred.uid, cred.gid
                        ),
                    );
                }
                let response = control::render_error(e);
                let _ = stream.write_all(response.as_bytes());
                continue;
            }
        };
        let response = match control::parse_request(line.trim_end()) {
            Ok(ControlRequest::GetLogs { min_level, limit }) => {
                control::render_logs_response(ring, min_level, limit)
            }
            Ok(ControlRequest::Status) => {
                let (plugins, fptn, warp_view, _budget) = status_views(supervisor, warp);
                control::render_status_response(&control::StatusView {
                    genl_ready: *genl_ready,
                    dns_cache_len: engine.cache_len(),
                    metrics_listen,
                    log_dropped: ring.dropped(),
                    generation: supervisor.generation,
                    degraded: supervisor.status_degraded(),
                    plugins: &plugins,
                    fptn: &fptn,
                    warp: &warp_view,
                })
            }
            Ok(ControlRequest::Apply) => {
                let out = apply_spec(supervisor, scfg, ring, engine, super::now_ms());
                refresh_warp(scfg, warp, super::now_ms());
                control::render_apply_response(out.ok, out.generation, out.degraded, &out.message)
            }
            Ok(ControlRequest::PluginInstall { name }) => {
                // Вторая проверка по §8: перед вводом плагина в эксплуатацию.
                // Ошибка обязательно попадает в журнал и в метрику отказов.
                let result = supervisor.verify_plugin_install(&name, scfg);
                if let Err(message) = &result {
                    log_warn(
                        ring,
                        super::now_ms(),
                        &format!("plugin.install {name}: {message}"),
                    );
                }
                let ok = result.is_ok();
                let message = result.unwrap_or_else(|e| e);
                control::render_plugin_install_response(ok, &message)
            }
            Ok(ControlRequest::WarpUp) => warp_command(scfg, warp, true, super::now_ms()),
            Ok(ControlRequest::WarpDown) => warp_command(scfg, warp, false, super::now_ms()),
            Err(e) => control::render_error(e),
        };
        let _ = stream.write_all(response.as_bytes());
    }
}

pub fn handle_metrics(
    listener: &std::net::TcpListener,
    engine: &mut hiawan_core::engine::SteerEngine,
    sup: &PluginSupervisor,
    warp: &WarpRuntime,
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
            if let EngineAction::SendHttpMetricsResponse { mut body } = action {
                let (plugins, fptn, warp_view, budget) = status_views(sup, warp);
                body.extend_from_slice(
                    hiawan_steerd::control::render_runtime_metrics(
                        &plugins,
                        &fptn,
                        &warp_view,
                        &budget,
                        sup.signature_failures,
                    )
                    .as_bytes(),
                );
                let response = metrics::render_response(&body);
                let _ = stream.write_all(&response);
            }
        }
    }
}

#[cfg(test)]
#[path = "daemon_sup/tests.rs"]
mod tests;
