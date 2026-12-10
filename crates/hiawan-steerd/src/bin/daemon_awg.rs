//! Up/Down/status для короткоживущего конфигуратора `plugin-awg`.
//! Секреты в ответ не попадают: только имя интерфейса и stdout one-shot'а.

use super::*;
use hiawan_steerd::awg_config::AwgPluginConfig;
use hiawan_steerd::control_ext::ExtendedRequest;
use hiawan_steerd::oneshot::{self, AwgBootstrap};
use hiawan_steerd::plugins::PLUGIN_RUN_BASE;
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

pub(crate) fn handle(req: ExtendedRequest, ctx: &mut ExtContext<'_>, now: u64) -> String {
    match req {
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
                return frame(serde_json::json!({
                    "ok": true,
                    "action": action,
                    "iface": cfg.iface,
                    "already": true,
                    "log": [if up { "уже поднят" } else { "уже опущен" }],
                }));
            }
            let bootstrap = if up {
                AwgBootstrap::Up(Box::new(cfg.clone()))
            } else {
                AwgBootstrap::Down(cfg.iface.clone())
            };
            let mut lines = Vec::new();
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
