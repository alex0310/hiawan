//! Up/Down/status для короткоживущего конфигуратора `plugin-awg`.
//! Секреты в ответ не попадают: только имя интерфейса и stdout one-shot'а.

use super::*;
use hiawan_steerd::awg_config::{extract_awg_config, AwgPluginConfig};
use hiawan_steerd::control_ext::ExtendedRequest;
use hiawan_steerd::oneshot::{self, AwgBootstrap};
use hiawan_steerd::plugins::PLUGIN_RUN_BASE;
use std::path::Path;

fn frame(result: serde_json::Value) -> String {
    format!("{{\"jsonrpc\":\"2.0\",\"id\":1,\"result\":{result}}}")
}

fn awg_config(scfg: &hiawan_steerd::supervisor::SupervisorConfig) -> Option<AwgPluginConfig> {
    let text = fs::read_to_string(&scfg.spec_path).unwrap_or_default();
    let spec = hiawan_core::spec::parse_spec(&text).ok()?;
    extract_awg_config(&spec)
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
            let bootstrap = if up {
                AwgBootstrap::Up(Box::new(cfg.clone()))
            } else {
                AwgBootstrap::Down(cfg.iface.clone())
            };
            let mut lines = Vec::new();
            let ok = oneshot::run_bootstrap(
                Path::new(PLUGIN_RUN_BASE),
                &bootstrap,
                ctx.scfg,
                &oneshot::SystemOneShotExecutor,
                &mut |m| lines.push(m.to_string()),
            );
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
