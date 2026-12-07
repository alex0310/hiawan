//! Управление FPTN из LuCI: подъём/остановка туннеля и удаление токена.
//! Секрет не печатается и не логируется — только путь к файлу.

use super::*;
use hiawan_steerd::control_ext::ExtendedRequest;
use std::fs;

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
