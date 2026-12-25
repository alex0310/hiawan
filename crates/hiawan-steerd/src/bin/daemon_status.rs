//! Снимки состояния processes/WARP для ctl и метрик (одна ответственность).

use hiawan_core::logbuf::{LogLevel, LogRing};
use hiawan_steerd::control::{FptnStatusView, PluginStatusView, RssBudgetView, WarpStatusView};
use hiawan_steerd::fptn_runtime::FptnPhase;
use hiawan_steerd::plugins::{plugin_ready_path, read_vmrss_kb, PluginState};
use hiawan_steerd::supervisor::{PluginSupervisor, SupervisorConfig};
use hiawan_steerd::warp_runtime::WarpRuntime;
use std::fs;
use std::process::{Command as Process, Stdio};

pub(crate) fn plugin_state_label(state: &PluginState) -> &'static str {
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
pub(crate) fn status_views(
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
        rtt_ms: sup.fptn.last_probe_rtt_ms,
        probe_rtt_ms: sup.fptn.last_probe_rtt_ms,
        ..Default::default()
    };
    let budget = RssBudgetView {
        total_bytes: sup.running_rss_bytes(),
        limit_bytes: hiawan_steerd::rss_budget::TOTAL_BUDGET_BYTES,
        rejections: sup.rss_budget_rejections,
    };
    (plugins, fptn, warp.view(), budget)
}

/// Проверить профиль WARP и выбрать транспорт по содержимому JSON:
/// WireGuard-профиль (`warp.json`) → `warp up --profile`, MASQUE-профиль
/// (`warp-masque.json`) → `warp masque up --config`. Если в спеке оставлен
/// путь MASQUE по умолчанию, а самого файла нет, но лежит добавленный
/// пользователем `warp.json`, берём его — иначе добавленный конфиг не
/// поднимался автоматически.
fn resolve_warp_profile(warp: &mut WarpRuntime) {
    use hiawan_steerd::warp_runtime::{
        profile_is_wireguard, DEFAULT_MASQUE_PROFILE, DEFAULT_WARP_PROFILE,
    };
    use std::path::Path;

    if !warp.enabled {
        return;
    }
    if !Path::new(&warp.config).exists()
        && warp.config == DEFAULT_MASQUE_PROFILE
        && Path::new(DEFAULT_WARP_PROFILE).exists()
    {
        warp.config = DEFAULT_WARP_PROFILE.to_string();
    }
    if let Ok(text) = fs::read_to_string(&warp.config) {
        warp.transport = if profile_is_wireguard(&text) {
            "wireguard".to_string()
        } else {
            "masque".to_string()
        };
    } else if warp.config == DEFAULT_WARP_PROFILE {
        warp.transport = "wireguard".to_string();
    }
}

/// Поднять/опустить WARP через демона. Секреты не принимаются и не логируются.
pub(crate) fn warp_command(
    scfg: &SupervisorConfig,
    warp: &mut WarpRuntime,
    up: bool,
    now_ms: u64,
) -> String {
    use hiawan_steerd::control;

    let text = fs::read_to_string(&scfg.spec_path).unwrap_or_default();
    *warp = WarpRuntime::from_spec_text(&text);
    resolve_warp_profile(warp);
    if up && !warp.enabled {
        warp.mark_error("masque/warp не включён в spec.json", now_ms);
        return control::render_warp_response(false, &warp.state, &warp.error);
    }
    if up && !std::path::Path::new(&warp.config).exists() {
        warp.mark_error(&format!("профиль WARP не найден: {}", warp.config), now_ms);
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

/// Ошибка WARP должна попадать в общий журнал — иначе UI показывает
/// `state=error`, но во вкладке Log пусто и причину не увидеть.
pub(crate) fn log_warp_error(ring: &mut LogRing, warp: &WarpRuntime, now_ms: u64) {
    if warp.state != "error" || warp.error.is_empty() {
        return;
    }
    let message = format!("warp: {}", warp.error);
    if ring
        .get_logs(LogLevel::Warn, 1)
        .first()
        .is_some_and(|e| e.message == message)
    {
        return;
    }
    let _ = ring.push(LogLevel::Warn, now_ms, message.as_bytes());
}
/// Перечитать секцию transports и привести туннель в соответствие со спекой.
/// Плохая спека оставляет туннель в покое (честный `no-op`).
pub(crate) fn refresh_warp(scfg: &SupervisorConfig, warp: &mut WarpRuntime, now_ms: u64) {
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
