//! Управление FPTN из LuCI: подъём/остановка туннеля и удаление токена.
//! Секрет не печатается и не логируется — только путь к файлу.

use super::*;
use hiawan_steerd::control_ext::ExtendedRequest;
use std::fs;
use std::process::Stdio;

pub(crate) fn handle(req: ExtendedRequest, ctx: &mut ExtContext<'_>, now: u64) -> String {
    match req {
        ExtendedRequest::FptnUp => {
            let out = apply_spec(
                ctx.supervisor,
                ctx.scfg,
                ctx.ring,
                ctx.engine,
                now,
                Some(&ctx.scfg.spec_path),
            );
            if !out.ok {
                return control_ext::render_operation_response(
                    false,
                    &format!("apply: {}", out.message),
                );
            }
            control_ext::render_operation_response(true, "fptn: туннель поднят")
        }
        ExtendedRequest::FptnDown => {
            let mut sink = |m: &str| log_info(ctx.ring, now, m);
            ctx.supervisor.request_stop("fptn", now, false, &mut sink);
            ctx.supervisor.plugins.remove("fptn");
            hiawan_steerd::plugins::cleanup_plugin_socket("fptn");
            event(ctx.ring, now, "fptn: туннель остановлен");
            control_ext::render_operation_response(true, "fptn: туннель остановлен")
        }
        ExtendedRequest::FptnPkgStatus => super::daemon_pkg::status_json(super::daemon_pkg::FPTN),
        ExtendedRequest::FptnInstall => {
            event(ctx.ring, now, "fptn: install started");
            super::daemon_pkg::handle_action(super::daemon_pkg::FPTN, "install", None)
        }
        ExtendedRequest::FptnRemove => {
            if super::daemon_pkg::busy(super::daemon_pkg::FPTN) {
                return control_ext::render_operation_response(
                    false,
                    "operation already in progress",
                );
            }
            let mut sink = |m: &str| log_info(ctx.ring, now, m);
            ctx.supervisor.request_stop("fptn", now, false, &mut sink);
            ctx.supervisor.plugins.remove("fptn");
            hiawan_steerd::plugins::cleanup_plugin_socket("fptn");
            event(ctx.ring, now, "fptn: remove started");
            let scfg = ctx.scfg.clone();
            super::daemon_pkg::handle_action(
                super::daemon_pkg::FPTN,
                "remove",
                Some(Box::new(move || {
                    // Убираем FPTN-выход, правила на него и allow fptn из spec:
                    // иначе apply падает на отсутствующем manifest plugin-fptn.
                    if let Ok(current) = fs::read_to_string(&scfg.spec_path) {
                        if let Ok(next) = hiawan_steerd::fptn_admin::disable_routing(&current) {
                            let _ = super::write_0600(&scfg.spec_path, &next);
                        }
                    }
                })),
            )
        }
        ExtendedRequest::FptnCheckNet {
            sni,
            bypass_method,
            preferred_server,
            timeout_ms,
        } => {
            // Диагностика идёт отдельным короткоживущим процессом плагина:
            // его UDS занят супервизором, а TUN/маршруты не нужны. Секрет
            // передаётся только в окружение потомка и никогда не логируется.
            let result = (|| -> Result<serde_json::Value, String> {
                let fptn = ctx
                    .supervisor
                    .fptn
                    .cfg
                    .as_ref()
                    .or(ctx.supervisor.fptn.last_cfg.as_ref())
                    .ok_or_else(|| "fptn: нет активного выхода в spec.json".to_string())?;
                let arg = |value: &str, fallback: &str| {
                    if value.is_empty() {
                        fallback.to_string()
                    } else {
                        value.to_string()
                    }
                };
                let out = std::process::Command::new("/usr/libexec/hiawan/plugin-fptn")
                    .env_clear()
                    .env("FPTN_ACCESS_TOKEN", &fptn.access_token)
                    .arg("--check-network")
                    .arg("--sni")
                    .arg(arg(&sni, &fptn.sni))
                    .arg("--bypass-method")
                    .arg(arg(&bypass_method, &fptn.bypass_method))
                    .arg("--preferred-server")
                    .arg(arg(&preferred_server, &fptn.preferred_server))
                    .arg("--timeout-ms")
                    .arg(timeout_ms.to_string())
                    .stdout(Stdio::piped())
                    .stderr(Stdio::piped())
                    .output()
                    .map_err(|e| format!("plugin-fptn: {e}"))?;
                let text = String::from_utf8_lossy(&out.stdout);
                serde_json::from_str(text.trim())
                    .map_err(|_| "plugin-fptn: пустой или некорректный ответ".to_string())
            })();
            match result {
                Ok(v) => format!("{{\"jsonrpc\":\"2.0\",\"id\":1,\"result\":{v}}}"),
                Err(e) => control_ext::render_operation_response(false, &e),
            }
        }
        ExtendedRequest::FptnTokenDelete { name } => {
            let result = (|| -> Result<serde_json::Value, String> {
                let current = fs::read_to_string(&ctx.scfg.spec_path).unwrap_or_default();
                let (next, removed) = hiawan_steerd::fptn_admin::remove_output(&current, &name)?;
                // Файл секрета: путь из `file:`-ссылки или стандартное имя.
                // Токена могло не быть — выход всё равно удалён.
                let file = match removed
                    .as_deref()
                    .and_then(|v| v.strip_prefix(hiawan_core::secret::FILE_PREFIX))
                {
                    Some(path) => path.to_string(),
                    None => daemon_ops::secret_file_path(
                        daemon_ops::spec_base(&ctx.scfg.spec_path),
                        &daemon_ops::fptn_token_name(&name),
                    )?,
                };
                super::write_0600(&ctx.scfg.spec_path, &next).map_err(|e| format!("spec: {e}"))?;
                let file_removed = fs::remove_file(&file).is_ok();
                let out = apply_spec(
                    ctx.supervisor,
                    ctx.scfg,
                    ctx.ring,
                    ctx.engine,
                    now,
                    Some(&ctx.scfg.spec_path),
                );
                if !out.ok {
                    return Err(format!("apply: {}", out.message));
                }
                Ok(serde_json::json!({
                    "ok": true, "name": name, "file_removed": file_removed,
                    "generation": out.generation
                }))
            })();
            match result {
                Ok(v) => format!("{{\"jsonrpc\":\"2.0\",\"id\":1,\"result\":{v}}}"),
                Err(e) => control_ext::render_operation_response(false, &e),
            }
        }
        _ => control_ext::render_operation_response(false, "unsupported fptn operation"),
    }
}
