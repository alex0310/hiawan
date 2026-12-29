//! Up/Down/status для короткоживущего конфигуратора `plugin-awg`.
//! Секреты в ответ не попадают: только имя интерфейса и stdout one-shot'а.

use super::*;
use hiawan_core::dns_cache::ROUTE_ID_AWG;
use hiawan_steerd::awg_config::{sync_firewall_zone, AwgPluginConfig};
use hiawan_steerd::control_ext::ExtendedRequest;
use hiawan_steerd::oneshot::{self, AwgBootstrap};
use hiawan_steerd::plugins::PLUGIN_RUN_BASE;
use hiawan_steerd::rtnetlink::{self, Rtnetlink, TunnelRouteIds};
use std::path::Path;

fn frame(result: serde_json::Value) -> String {
    format!("{{\"jsonrpc\":\"2.0\",\"id\":1,\"result\":{result}}}")
}

fn awg_config(scfg: &hiawan_steerd::supervisor::SupervisorConfig) -> Option<AwgPluginConfig> {
    let text = fs::read_to_string(&scfg.spec_path).unwrap_or_default();
    // `prepare_spec_text` резолвит `file:`-секреты так же, как apply_spec:
    // config.json конфигуратора должен содержать сам ключ, а не ссылку.
    hiawan_steerd::plugins::prepare_spec_text(&text)
        .ok()
        .and_then(|p| p.awg_config)
}

fn is_up(iface: &str) -> bool {
    Path::new("/sys/class/net").join(iface).exists()
}

/// Пакеты с меткой route 3 идут в таблицу 103 через AWG-интерфейс.
fn sync_route(iface: &str, up: bool, has_v6: bool, lines: &mut Vec<String>) {
    let Ok(mut rt) = Rtnetlink::open() else {
        lines.push("netlink недоступен".to_string());
        return;
    };
    let ids = TunnelRouteIds::new(ROUTE_ID_AWG);
    if up {
        if let Err(e) = rtnetlink::apply_tunnel_routing(&mut rt, ids, iface, has_v6) {
            lines.push(format!("route apply: {e}"));
        }
    } else {
        rtnetlink::cleanup_tunnel_routing(&mut rt, ids, Some(iface), has_v6);
    }
}

fn warp_cfg_path(spec: &serde_json::Value) -> String {
    spec.get("masque")
        .and_then(|m| m.get("config"))
        .and_then(serde_json::Value::as_str)
        .unwrap_or("/etc/hiawan/warp-masque.json")
        .to_string()
}

fn warp_spec(scfg: &hiawan_steerd::supervisor::SupervisorConfig) -> serde_json::Value {
    fs::read_to_string(&scfg.spec_path)
        .ok()
        .and_then(|t| serde_json::from_str(&t).ok())
        .unwrap_or(serde_json::Value::Null)
}

fn warp_config_body(ctx: &ExtContext<'_>, redact: bool) -> serde_json::Value {
    let spec = warp_spec(ctx.scfg);
    let cfg_path = warp_cfg_path(&spec);
    let mut profile: serde_json::Value = fs::read_to_string(&cfg_path)
        .ok()
        .and_then(|t| serde_json::from_str(&t).ok())
        .unwrap_or(serde_json::Value::Null);
    if redact {
        hiawan_steerd::control_ext::redact_warp_profile(&mut profile);
    }
    serde_json::json!({
        "configured": profile.is_object(),
        "config_path": cfg_path,
        "enabled": spec.get("masque").and_then(|m| m.get("enabled")),
        "profile": profile,
        "state": ctx.warp.state,
        "transport": ctx.warp.transport,
        "error": ctx.warp.error,
    })
}

fn awg_config_edit_body(scfg: &hiawan_steerd::supervisor::SupervisorConfig) -> serde_json::Value {
    let spec = warp_spec(scfg);
    let Some((name, output)) = spec
        .get("outputs")
        .and_then(serde_json::Value::as_object)
        .and_then(|outs| {
            outs.iter()
                .find(|(_, v)| v.get("plugin").and_then(serde_json::Value::as_str) == Some("awg"))
        })
    else {
        return serde_json::json!({ "ok": false, "message": "нет конфигурации AWG" });
    };
    let mut cfg = output.clone();
    if let Err(e) =
        hiawan_steerd::control_ext::resolve_secret_refs(&mut cfg, hiawan_steerd::secrets::resolve)
    {
        return serde_json::json!({ "ok": false, "message": e });
    }
    serde_json::json!({ "ok": true, "name": name, "config": cfg })
}

fn stop_awg_for_remove(scfg: &hiawan_steerd::supervisor::SupervisorConfig) {
    let Some(cfg) = awg_config(scfg) else {
        return;
    };
    if !is_up(&cfg.iface) {
        return;
    }
    let has_v6 = cfg.address.iter().any(|a| a.contains(':'));
    let mut lines = Vec::new();
    sync_route(&cfg.iface, false, has_v6, &mut lines);
    let bootstrap = AwgBootstrap::Down(cfg.iface.clone());
    let _ = oneshot::run_bootstrap(
        Path::new(PLUGIN_RUN_BASE),
        &bootstrap,
        scfg,
        &oneshot::SystemOneShotExecutor,
        &mut |m| lines.push(m.to_string()),
    );
    let _ = sync_firewall_zone(&cfg.iface, false, &mut |m| lines.push(m.to_string()));
}

pub(crate) fn handle(req: ExtendedRequest, ctx: &mut ExtContext<'_>, now: u64) -> String {
    match req {
        ExtendedRequest::WarpPkgStatus => super::daemon_pkg::status_json(super::daemon_pkg::WARP),
        ExtendedRequest::WarpInstall => {
            super::daemon_pkg::handle_action(super::daemon_pkg::WARP, "install", None)
        }
        ExtendedRequest::WarpRemove => {
            if super::daemon_pkg::busy(super::daemon_pkg::WARP) {
                return control_ext::render_operation_response(
                    false,
                    "operation already in progress",
                );
            }
            let scfg = ctx.scfg.clone();
            ctx.warp.mark_down(now);
            ctx.warp.enabled = false;
            event(ctx.ring, now, "warp: remove started");
            // Сначала опускаем туннель и снимаем PBR/fw4-правила (это может
            // занимать десятки секунд), затем отключаем masque и убираем его
            // маршрут/выход из spec, и только потом удаляем пакет —
            // всё в фоновом потоке, чтобы RPC LuCI не упирался в XHR timeout.
            super::daemon_pkg::handle_action(
                super::daemon_pkg::WARP,
                "remove",
                Some(Box::new(move || {
                    let text = fs::read_to_string(&scfg.spec_path).unwrap_or_default();
                    let mut warp = hiawan_steerd::warp_runtime::WarpRuntime::from_spec_text(&text);
                    let _ = super::warp_command(&scfg, &mut warp, false, now);
                    if let Ok(current) = fs::read_to_string(&scfg.spec_path) {
                        let cfg_path = warp_cfg_path(&warp_spec(&scfg));
                        if let Ok(next) = hiawan_steerd::warp_profile_state::disable_masque_routing(
                            &current, &cfg_path,
                        ) {
                            let _ = super::write_0600(&scfg.spec_path, &next);
                        }
                    }
                })),
            )
        }
        ExtendedRequest::AwgPkgStatus => super::daemon_pkg::status_json(super::daemon_pkg::AWG),
        ExtendedRequest::AwgInstall => {
            super::daemon_pkg::handle_action(super::daemon_pkg::AWG, "install", None)
        }
        ExtendedRequest::AwgRemove => {
            if super::daemon_pkg::busy(super::daemon_pkg::AWG) {
                return control_ext::render_operation_response(
                    false,
                    "operation already in progress",
                );
            }
            let scfg = ctx.scfg.clone();
            event(ctx.ring, now, "awg: remove started");
            super::daemon_pkg::handle_action(
                super::daemon_pkg::AWG,
                "remove",
                Some(Box::new(move || {
                    stop_awg_for_remove(&scfg);
                    // После удаления плагина убираем AWG-выход, правила на него
                    // и plugins.allow awg: иначе apply не находит манифест, а в
                    // Host List остаётся маршрут на несуществующий выход.
                    if let Ok(current) = fs::read_to_string(&scfg.spec_path) {
                        if let Ok(next) = hiawan_steerd::awg_config::disable_awg_routing(&current) {
                            let _ = super::write_0600(&scfg.spec_path, &next);
                        }
                    }
                })),
            )
        }
        ExtendedRequest::WarpConfig => frame(warp_config_body(ctx, true)),
        ExtendedRequest::WarpConfigEdit => frame(warp_config_body(ctx, false)),
        ExtendedRequest::AwgConfigEdit => frame(awg_config_edit_body(ctx.scfg)),
        ExtendedRequest::WarpConfigSave { text } => {
            let spec = warp_spec(ctx.scfg);
            let cfg_path = warp_cfg_path(&spec);
            let spec_text = fs::read_to_string(&ctx.scfg.spec_path).unwrap_or_default();
            let old: serde_json::Value = fs::read_to_string(&cfg_path)
                .ok()
                .and_then(|t| serde_json::from_str(&t).ok())
                .unwrap_or(serde_json::Value::Null);
            let merged = match hiawan_steerd::control_ext::merge_warp_profile(&old, &text) {
                Ok(v) => v,
                Err(e) => return control_ext::render_operation_response(false, &e),
            };
            let rendered = match serde_json::to_string_pretty(&merged) {
                Ok(s) => s,
                Err(e) => {
                    return control_ext::render_operation_response(false, &format!("render: {e}"))
                }
            };
            if let Err(e) = super::write_0600(&cfg_path, &rendered) {
                return control_ext::render_operation_response(false, &format!("{cfg_path}: {e}"));
            }
            // Сохранение/добавление профиля включает WARP: следующий apply
            // автоматически поднимет WireGuard или MASQUE по типу профиля.
            let enabled =
                match hiawan_steerd::warp_profile_state::set_masque(&spec_text, true, &cfg_path) {
                    Ok(t) => t,
                    Err(e) => return control_ext::render_operation_response(false, &e),
                };
            if let Err(e) = super::write_0600(&ctx.scfg.spec_path, &enabled) {
                return control_ext::render_operation_response(false, &format!("spec: {e}"));
            }
            event(ctx.ring, now, "warp: профиль обновлён через ctl");
            control_ext::render_operation_response(true, &format!("профиль сохранён: {cfg_path}"))
        }
        ExtendedRequest::AwgStatus => {
            let cfg = awg_config(ctx.scfg);
            let up = cfg.as_ref().is_some_and(|c| is_up(&c.iface));
            frame(serde_json::json!({
                "configured": cfg.is_some(),
                "up": up,
                "name": cfg.as_ref().map(|c| c.output_name.as_str()),
                "iface": cfg.as_ref().map(|c| c.iface.as_str()),
            }))
        }
        ExtendedRequest::AwgUp | ExtendedRequest::AwgDown => {
            let up = matches!(req, ExtendedRequest::AwgUp);
            let action = if up { "up" } else { "down" };
            let Some(cfg) = awg_config(ctx.scfg) else {
                return control_ext::render_operation_response(false, "AWG output не настроен");
            };
            // one-shot конфигуратор не идемпотентен: повторный `ip link add`
            // на существующий интерфейс возвращает EEXIST. Кнопки/RPC должны
            // быть идемпотентными — уже поднятый/опущенный туннель не ошибка.
            if is_up(&cfg.iface) == up {
                // Идемпотентно восстанавливаем fw4-зону: интерфейс мог быть
                // поднят до её создания (или зону удалили вручную).
                let mut lines = vec![if up {
                    "уже поднят"
                } else {
                    "уже опущен"
                }
                .to_string()];
                let fw_ok = sync_firewall_zone(&cfg.iface, up, &mut |m| lines.push(m.to_string()));
                lines.push(format!("fw4={fw_ok}"));
                return frame(serde_json::json!({
                    "ok": true,
                    "action": action,
                    "iface": cfg.iface,
                    "already": true,
                    "log": lines,
                }));
            }
            let mut lines = Vec::new();
            let has_v6 = cfg.address.iter().any(|a| a.contains(':'));
            // Снимаем rule/route до удаления интерфейса (del_route ищет ifindex).
            if !up {
                sync_route(&cfg.iface, false, has_v6, &mut lines);
            }
            let bootstrap = if up {
                AwgBootstrap::Up(Box::new(cfg.clone()))
            } else {
                AwgBootstrap::Down(cfg.iface.clone())
            };
            let bootstrap_ok = oneshot::run_bootstrap(
                Path::new(PLUGIN_RUN_BASE),
                &bootstrap,
                ctx.scfg,
                &oneshot::SystemOneShotExecutor,
                &mut |m| lines.push(m.to_string()),
            );
            // Конфигуратор остаётся резидентным после bootstrap, поэтому
            // wait_one_shot почти всегда даёт «таймаут»: истина — состояние
            // интерфейса, а не код выхода one-shot'а.
            let ok = is_up(&cfg.iface) == up;
            if ok {
                if up {
                    sync_route(&cfg.iface, true, has_v6, &mut lines);
                }
                // fw4-зона + masquerade: без них LAN-трафик до awg0 режется
                // policy drop (локальный curl через интерфейс при этом работает).
                let fw_ok = sync_firewall_zone(&cfg.iface, up, &mut |m| lines.push(m.to_string()));
                lines.push(format!("fw4={fw_ok}"));
            }
            lines.push(format!("bootstrap={bootstrap_ok}, состояние={ok}"));
            log_info(
                ctx.ring,
                now,
                &format!("plugin awg: {action} via ctl: ok={ok}"),
            );
            frame(serde_json::json!({
                "ok": ok,
                "action": action,
                "iface": cfg.iface,
                "log": lines,
            }))
        }
        _ => control_ext::render_operation_response(false, "unsupported awg request"),
    }
}
