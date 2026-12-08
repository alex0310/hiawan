//! Интеграция супервизора плагинов в epoll-цикл демона:
//! применение спеки, сигналы, таймеры backoff/RSS, ctl `apply`, shutdown.

#[path = "daemon_ctl.rs"]
mod daemon_ctl;
#[path = "daemon_exclude.rs"]
mod daemon_exclude;
#[path = "daemon_nft.rs"]
mod daemon_nft;
#[path = "daemon_status.rs"]
mod daemon_status;
#[path = "daemon_zapret_auto.rs"]
mod daemon_zapret_auto;
pub(super) use daemon_exclude::ensure_zapret_exclusion;
pub(super) use daemon_status::{log_warp_error, refresh_warp, status_views, warp_command};
pub(super) use daemon_zapret_auto::apply_if_enabled as apply_zapret_autolists;
pub(super) use daemon_zapret_auto::handle as handle_zapret_auto;

use hiawan_core::logbuf::{LogLevel, LogRing};
use hiawan_steerd::coexistence;
use hiawan_steerd::config::DaemonConfig;
use hiawan_steerd::route_policy;
use hiawan_steerd::supervisor::{ApplyOutcome, PluginSupervisor, SupervisorConfig};
use hiawan_steerd::warp_runtime::WarpRuntime;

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
    spec_override: Option<&str>,
) -> ApplyOutcome {
    let local_cfg;
    let cfg = match spec_override {
        Some(path) => {
            local_cfg = SupervisorConfig {
                spec_path: path.to_string(),
                ..scfg.clone()
            };
            &local_cfg
        }
        None => scfg,
    };
    let spec_text = std::fs::read_to_string(&cfg.spec_path).unwrap_or_default();
    let baseline = sup
        .last_applied_spec
        .clone()
        .unwrap_or_else(|| spec_text.clone());
    daemon_ctl::snapshot_before_apply(&baseline);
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
    let built = route_policy::build_from_spec(std::path::Path::new(&cfg.spec_path));
    let started = std::time::Instant::now();
    let mut out = {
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
        sup.apply_spec_path(cfg, now_ms, &mut sink)
    };
    sup.last_apply_ms = started.elapsed().as_millis().min(u64::MAX as u128) as u64;
    // Синхронизация базового nftables: supremacy nft -f - (netlink batch) после
    // dry-run nft -c -f -. rtnetlink/плагины согласуются компенсационным откатом.
    if out.ok {
        sup.last_applied_spec = Some(spec_text.clone());
        if let Ok(prepared) = hiawan_steerd::plugins::prepare_spec_text(&spec_text) {
            if hiawan_steerd::nft_sync::needs_update(sup.last_nft_fingerprint, &prepared.plan) {
                let mut route_ids: Vec<u8> =
                    built.policy.domains().iter().map(|(_, id)| *id).collect();
                route_ids.push(built.policy.default_route_id());
                route_ids.sort_unstable();
                route_ids.dedup();
                match daemon_nft::apply_ruleset(
                    &route_ids,
                    built.policy.domains().len(),
                    ring,
                    now_ms,
                ) {
                    Ok(()) => {
                        sup.last_nft_fingerprint =
                            Some(hiawan_steerd::nft_sync::fingerprint(&prepared.plan));
                        let _ = ring.push(
                            LogLevel::Info,
                            now_ms,
                            b"event:spec.reloaded: nft ruleset applied",
                        );
                    }
                    Err(e) => {
                        sup.nft_batch_failures = sup.nft_batch_failures.saturating_add(1);
                        out.ok = false;
                        out.message = format!("nft: {e}");
                    }
                }
            }
        }
    }
    if out.ok {
        sup.applies_ok = sup.applies_ok.saturating_add(1);
    } else {
        sup.applies_failed = sup.applies_failed.saturating_add(1);
    }
    if !out.ok {
        let _ = ring.push(
            LogLevel::Warn,
            now_ms,
            format!("event:apply.failed: {}", out.message).as_bytes(),
        );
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
            let _ = ring.push(
                LogLevel::Warn,
                now_ms,
                b"event:plugin.unavail: applying degraded spec",
            );
            log_warn(ring, now_ms, &format!("apply: {}", out.message));
        } else {
            let _ = ring.push(LogLevel::Info, now_ms, b"event:spec.reloaded: applied");
            log_info(ring, now_ms, &format!("apply: {}", out.message));
        }
        super::daemon_dns_switch::sync(sup, ring, now_ms);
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
    super::daemon_dns_switch::sync(sup, ring, now_ms);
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
            Ok(ControlRequest::Apply { spec }) => {
                if let Err(e) = ensure_zapret_exclusion(scfg) {
                    log_warn(ring, super::now_ms(), &format!("zapret exclude: {e}"));
                }
                let out = apply_spec(
                    supervisor,
                    scfg,
                    ring,
                    engine,
                    super::now_ms(),
                    spec.as_deref(),
                );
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
            Ok(ControlRequest::Extended(req)) => daemon_ctl::handle(
                req,
                &mut daemon_ctl::ExtContext {
                    ring,
                    engine,
                    supervisor,
                    scfg,
                    warp,
                    genl_ready: *genl_ready,
                    ctl_denied: deny_limiter.denied_total(),
                },
            ),
            Err(e) => control::render_error(e),
        };
        let _ = stream.write_all(response.as_bytes());
    }
}

///bytes собранных метрик §9 (один источник и для TCP, и для ctl `metrics`).
pub fn metrics_body(
    engine: &hiawan_core::engine::SteerEngine,
    sup: &PluginSupervisor,
    warp: &WarpRuntime,
    ctl_denied: u64,
) -> String {
    let counters = engine.counters();
    let mut body = format!(
        "# TYPE hiawan_verdicts_total counter\nhiawan_verdicts_total {}\n\
         # TYPE hiawan_dpi_hits_total counter\nhiawan_dpi_hits_total {}\n",
        counters.verdicts, counters.dpi_hits
    );
    let (plugins, fptn, warp_view, budget) = status_views(sup, warp);
    let ruleset = hiawan_core::rules::render_nftables(&hiawan_core::rules::DEFAULT_NFT);
    let (nft_rules, nft_sets) = hiawan_steerd::metrics_view::nft_counts(&ruleset);
    body.push_str(&hiawan_steerd::metrics_view::render(
        &hiawan_steerd::metrics_view::MetricsView {
            core_rss_bytes: hiawan_steerd::metrics_view::self_rss_bytes(),
            uptime_seconds: engine.now_ms() / 1000,
            budget: &budget,
            applies_ok: sup.applies_ok,
            applies_failed: sup.applies_failed,
            applies_rolled_back: sup.applies_rolled_back,
            apply_duration_ms: sup.last_apply_ms,
            nft_rules,
            nft_sets,
            nft_batch_failures: sup.nft_batch_failures,
            plugins: &plugins,
            fptn: &fptn,
            warp: &warp_view,
            signature_failures: sup.signature_failures,
            ctl_denied,
            dns_cache_entries: engine.cache_len(),
            dns_fakeip_entries: 0,
            dns_reverse_entries: 0,
            active_conns: 0,
            rtt_ms: 0,
            ewma_rtt_ms: 0,
            jitter_ms: 0,
            pressure_level: 0,
            memory_available_bytes: 0,
            external_desync_present: u8::from(engine.coexistence_conflict()),
        },
    ));
    body
}

pub fn handle_metrics(
    listener: &std::net::TcpListener,
    engine: &mut hiawan_core::engine::SteerEngine,
    sup: &PluginSupervisor,
    warp: &WarpRuntime,
    ctl_deny: &hiawan_steerd::peercred::DenyLimiter,
) {
    use hiawan_core::metrics;
    use std::io::{Read, Write};
    while let Ok((mut stream, _)) = listener.accept() {
        let _ = stream.set_read_timeout(Some(std::time::Duration::from_secs(2)));
        let mut head = [0u8; 512];
        let n = stream.read(&mut head).unwrap_or(0);
        if !metrics::is_metrics_request(&head[..n]) {
            continue;
        }
        let body = metrics_body(engine, sup, warp, ctl_deny.denied_total());
        let response = metrics::render_response(body.as_bytes());
        let _ = stream.write_all(&response);
    }
}

#[cfg(test)]
#[path = "daemon_sup/tests.rs"]
mod tests;
