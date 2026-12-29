//! Управление FPTN из LuCI: подъём/остановка туннеля и удаление токена.
//! Секрет не печатается и не логируется — только путь к файлу.

use super::*;
use hiawan_steerd::control_ext::ExtendedRequest;
use std::fs;
use std::fs::OpenOptions;
use std::io::Write;
use std::process::Stdio;
use std::sync::{Mutex, OnceLock};
use std::thread;
use std::time::{SystemTime, UNIX_EPOCH};

const FPTN_PKG_BIN: &str = "/usr/sbin/hiawan-fptn-pkg";
const FPTN_PKG_LOG: &str = "/tmp/hiawan-fptn-pkg.log";
const FPTN_PLUGIN: &str = "/usr/libexec/hiawan/plugin-fptn";

#[derive(Clone)]
struct PkgState {
    busy: bool,
    op: &'static str,
    ok: bool,
    message: String,
    finished_ms: u64,
}

fn new_pkg_state() -> PkgState {
    PkgState {
        busy: false,
        op: "none",
        ok: true,
        message: String::new(),
        finished_ms: 0,
    }
}

fn pkg_state() -> &'static Mutex<PkgState> {
    static STATE: OnceLock<Mutex<PkgState>> = OnceLock::new();
    STATE.get_or_init(|| Mutex::new(new_pkg_state()))
}

fn pkg_now_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_millis() as u64
}

fn pkg_busy() -> bool {
    pkg_state().lock().map(|s| s.busy).unwrap_or(false)
}

fn pkg_started(op: &'static str) {
    if let Ok(mut s) = pkg_state().lock() {
        *s = PkgState {
            busy: true,
            op,
            ok: true,
            message: String::new(),
            finished_ms: 0,
        };
    }
}

fn pkg_finished(op: &'static str, ok: bool, message: &str) {
    if let Ok(mut s) = pkg_state().lock() {
        *s = PkgState {
            busy: false,
            op,
            ok,
            message: message.to_string(),
            finished_ms: pkg_now_ms(),
        };
    }
}

fn pkg_log(line: &str) {
    if let Ok(mut f) = OpenOptions::new()
        .create(true)
        .append(true)
        .open(FPTN_PKG_LOG)
    {
        let _ = writeln!(f, "{line}");
    }
}

fn run_pkg_action(action: &'static str) -> bool {
    pkg_log(&format!("$ {FPTN_PKG_BIN} {action}"));
    let cmd = format!("( {FPTN_PKG_BIN} {action} ) >>{FPTN_PKG_LOG} 2>&1");
    match std::process::Command::new("sh").args(["-c", &cmd]).status() {
        Ok(status) => status.success(),
        Err(e) => {
            pkg_log(&format!("spawn failed: {e}"));
            false
        }
    }
}

fn fptn_plugin_installed() -> bool {
    std::path::Path::new(FPTN_PLUGIN).exists()
}

fn pkg_status_json() -> String {
    let s = pkg_state()
        .lock()
        .map(|v| v.clone())
        .unwrap_or_else(|e| e.into_inner().clone());
    let tail = fs::read_to_string(FPTN_PKG_LOG)
        .unwrap_or_default()
        .lines()
        .rev()
        .take(30)
        .collect::<Vec<_>>()
        .into_iter()
        .rev()
        .collect::<Vec<_>>()
        .join("\n");
    let value = serde_json::json!({
        "installed": fptn_plugin_installed(),
        "busy": s.busy,
        "operation": s.op,
        "ok": s.ok,
        "message": s.message,
        "finished_ms": s.finished_ms,
        "log_tail": tail,
    });
    format!("{{\"jsonrpc\":\"2.0\",\"id\":1,\"result\":{value}}}")
}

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
        ExtendedRequest::FptnPkgStatus => pkg_status_json(),
        ExtendedRequest::FptnInstall => {
            if pkg_busy() {
                return control_ext::render_operation_response(
                    false,
                    "operation already in progress",
                );
            }
            event(ctx.ring, now, "fptn: install started");
            pkg_started("install");
            thread::spawn(|| {
                let _ = fs::write(FPTN_PKG_LOG, "fptn: installation started\n");
                let ok = run_pkg_action("install") && fptn_plugin_installed();
                let message = if ok { "installed" } else { "install failed" };
                pkg_log(message);
                pkg_finished("install", ok, message);
            });
            control_ext::render_operation_response(true, "installation started")
        }
        ExtendedRequest::FptnRemove => {
            if pkg_busy() {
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
            pkg_started("remove");
            thread::spawn(|| {
                let _ = fs::write(FPTN_PKG_LOG, "fptn: removal started\n");
                let ok = run_pkg_action("remove") && !fptn_plugin_installed();
                let message = if ok { "removed" } else { "remove failed" };
                pkg_log(message);
                pkg_finished("remove", ok, message);
            });
            control_ext::render_operation_response(true, "removal started")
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
