//! Управление Zapret2 из LuCI и наблюдаемый прогресс операций.
//! Только фиксированные команды, без параметров от клиента.

use super::*;
use hiawan_steerd::control_ext::ExtendedRequest;
use hiawan_steerd::zapret2_pkg;
use serde_json::{json, Value};
use std::fs::OpenOptions;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::{Mutex, OnceLock};
use std::thread;
use std::time::{SystemTime, UNIX_EPOCH};

const INSTALL_LOG: &str = "/tmp/hiawan-zapret2-install.log";
const INSTALL_CMD: &str = "curl -fsSL -o /tmp/hiawan-install-zapret2.sh https://raw.githubusercontent.com/alex0310/zapret2-openwrt/main/install-zapret2.sh && sh /tmp/hiawan-install-zapret2.sh --no-update --yes --no-lang-ru --allow-unsupported --start";
/// Перед установкой освобождаем page cache и tmpfs: на роутерах с 58 МБ RAM
/// распаковка архива + apk add в одной транзакции упиралась в OOM.
const PREPARE_CMD: &str =
    "sync; echo 3 > /proc/sys/vm/drop_caches 2>/dev/null; /etc/init.d/zapret2 stop >/dev/null 2>&1 || true; rm -rf /tmp/zapret2-install.*";
const CLEANUP_CMD: &str = "rm -f /var/cache/apk/APKINDEX.* 2>/dev/null";

#[derive(Debug, Clone, PartialEq, Eq)]
struct State {
    busy: bool,
    op: &'static str,
    ok: bool,
    message: String,
    finished_ms: u64,
}

fn new_state() -> State {
    State {
        busy: false,
        op: "none",
        ok: true,
        message: String::new(),
        finished_ms: 0,
    }
}

fn now_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_millis() as u64
}

fn state() -> &'static Mutex<State> {
    static STATE: OnceLock<Mutex<State>> = OnceLock::new();
    STATE.get_or_init(|| Mutex::new(new_state()))
}

fn is_busy() -> bool {
    state().lock().map(|s| s.busy).unwrap_or(false)
}

fn started(op: &'static str) {
    if let Ok(mut s) = state().lock() {
        *s = State {
            busy: true,
            op,
            ok: true,
            message: String::new(),
            finished_ms: 0,
        };
    }
}

fn finished(op: &'static str, ok: bool, message: String) {
    if let Ok(mut s) = state().lock() {
        *s = State {
            busy: false,
            op,
            ok,
            message,
            finished_ms: now_ms(),
        };
    }
}

fn log_append(line: &str) {
    if let Ok(mut f) = OpenOptions::new()
        .create(true)
        .append(true)
        .open(INSTALL_LOG)
    {
        let _ = writeln!(f, "{line}");
    }
}

/// Запуск шага установки с построчной записью вывода в INSTALL_LOG.
fn run_logged(cmd: &str) -> bool {
    log_append(&format!("$ {cmd}"));
    let wrapped = format!("( {cmd} ) >>{INSTALL_LOG} 2>&1");
    match Command::new("sh").args(["-c", &wrapped]).status() {
        Ok(status) => status.success(),
        Err(e) => {
            log_append(&format!("spawn failed: {e}"));
            false
        }
    }
}

/// Установщик и bootstrap должны использовать curl: на OpenWrt `wget`
/// это `uclient-fetch`, который не может открыть HTTPS к github.com.
fn ensure_curl() -> bool {
    let present = Command::new("sh")
        .args(["-c", "command -v curl >/dev/null 2>&1"])
        .status()
        .map(|s| s.success())
        .unwrap_or(false);
    if present {
        return true;
    }
    log_append("curl not found; installing...");
    run_logged(zapret2_pkg::curl_install_command(zapret2_pkg::uses_opkg()))
}

fn run(cmd: &str) -> (bool, String) {
    match Command::new("sh").args(["-c", cmd]).output() {
        Ok(out) => {
            let mut text = String::from_utf8_lossy(&out.stdout).into_owned();
            text.push_str(&String::from_utf8_lossy(&out.stderr));
            (out.status.success(), text)
        }
        Err(e) => (false, format!("spawn failed: {e}")),
    }
}

fn installed_fast() -> Option<String> {
    zapret2_pkg::installed_fast(zapret2_pkg::uses_opkg())
}

fn installed() -> Option<String> {
    if let Some(ver) = installed_fast() {
        return Some(ver);
    }
    if zapret2_pkg::uses_opkg() {
        let (ok, text) = run("opkg list-installed zapret2 2>/dev/null");
        return if ok {
            zapret2_pkg::parse_opkg_list_version(&text, "zapret2")
        } else {
            None
        };
    }
    let present = Command::new("apk")
        .args(["info", "-e", "zapret2"])
        .output()
        .map(|o| o.status.success())
        .unwrap_or(false);
    if !present {
        return None;
    }
    let out = Command::new("apk").args(["info", "zapret2"]).output();
    match out {
        Ok(o) => zapret2_pkg::parse_apk_list_version(&String::from_utf8_lossy(&o.stdout))
            .or_else(|| Some("unknown".to_string())),
        Err(_) => Some("unknown".to_string()),
    }
}

fn service_status() -> String {
    Command::new("/etc/init.d/zapret2")
        .arg("status")
        .output()
        .map(|o| String::from_utf8_lossy(&o.stdout).trim().to_string())
        .unwrap_or_else(|_| "not installed".to_string())
}

fn status_value() -> Value {
    let s = state()
        .lock()
        .map(|v| v.clone())
        .unwrap_or_else(|e| e.into_inner().clone());
    // Во время установки не запускаем apk/init.d: их блокировка и медленный
    // форк на 58 МБ роутере приводили к XHR timeout при поллинге статуса.
    let ver = if s.busy {
        installed_fast()
    } else {
        installed()
    };
    let service = if s.busy {
        if s.op == "remove" {
            "removing".to_string()
        } else {
            "installing".to_string()
        }
    } else {
        service_status()
    };
    let tail = std::fs::read_to_string(INSTALL_LOG)
        .unwrap_or_default()
        .lines()
        .rev()
        .take(40)
        .collect::<Vec<_>>()
        .into_iter()
        .rev()
        .collect::<Vec<_>>()
        .join("\n");
    json!({
        "installed": ver.is_some(),
        "configured": Path::new("/etc/config/zapret2").exists(),
        "version": ver,
        "service": service,
        "busy": s.busy,
        "operation": s.op,
        "ok": s.ok,
        "message": s.message,
        "finished_ms": s.finished_ms,
        "log_tail": tail,
    })
}

const ZAPRET_LIST_DIR: &str = "/opt/zapret2/ipset";
const MAX_ZAPRET_LIST_BYTES: usize = 512 * 1024;

/// Только файлы `/opt/zapret2/ipset/zapret_hosts_*.txt` — без путей от клиента.
pub(crate) fn zapret_list_path(name: &str) -> Option<PathBuf> {
    if name.is_empty()
        || name.len() > 128
        || name.contains('/')
        || name.contains("..")
        || name.contains('\0')
        || !name.starts_with("zapret_hosts_")
        || !name.ends_with(".txt")
    {
        return None;
    }
    Some(Path::new(ZAPRET_LIST_DIR).join(name))
}

fn wrap(value: Value) -> String {
    format!("{{\"jsonrpc\":\"2.0\",\"id\":1,\"result\":{value}}}")
}

pub(crate) fn list_files() -> String {
    let mut names = Vec::new();
    if let Ok(rd) = std::fs::read_dir(ZAPRET_LIST_DIR) {
        for entry in rd.flatten() {
            let name = entry.file_name().to_string_lossy().into_owned();
            if zapret_list_path(&name).is_some() && entry.path().is_file() {
                names.push(name);
            }
        }
    }
    names.sort();
    wrap(json!({ "ok": true, "files": names }))
}

pub(crate) fn list_get(name: &str) -> String {
    let Some(path) = zapret_list_path(name) else {
        return wrap(json!({ "ok": false, "error": "некорректное имя списка" }));
    };
    match std::fs::read_to_string(&path) {
        Ok(content) => wrap(json!({ "ok": true, "name": name, "content": content })),
        Err(e) => wrap(json!({ "ok": false, "error": format!("read: {e}") })),
    }
}

pub(crate) fn list_save(name: &str, text: &str) -> String {
    let Some(path) = zapret_list_path(name) else {
        return wrap(json!({ "ok": false, "error": "некорректное имя списка" }));
    };
    if text.len() > MAX_ZAPRET_LIST_BYTES {
        return wrap(json!({ "ok": false, "error": "слишком большой список" }));
    }
    match std::fs::write(&path, text) {
        Ok(()) => {
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                let _ = std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o644));
            }
            wrap(json!({ "ok": true, "name": name }))
        }
        Err(e) => wrap(json!({ "ok": false, "error": format!("write: {e}") })),
    }
}

pub(crate) fn handle(req: ExtendedRequest, ctx: &mut ExtContext<'_>, now: u64) -> String {
    match req {
        ExtendedRequest::Zapret2ListFiles => list_files(),
        ExtendedRequest::Zapret2ListGet { name } => list_get(&name),
        ExtendedRequest::Zapret2ListSave { name, text } => list_save(&name, &text),
        ExtendedRequest::Zapret2Status => {
            let v = status_value();
            format!("{{\"jsonrpc\":\"2.0\",\"id\":1,\"result\":{v}}}")
        }
        ExtendedRequest::Zapret2Install => {
            if is_busy() {
                return control_ext::render_operation_response(
                    false,
                    "operation already in progress",
                );
            }
            event(ctx.ring, now, "zapret2: install started");
            started("install");
            thread::spawn(|| {
                let _ = std::fs::write(INSTALL_LOG, "zapret2: installation started\n");
                let _ = run(PREPARE_CMD);
                let opkg = zapret2_pkg::uses_opkg();
                let missing =
                    zapret2_pkg::missing_zapret2_deps(&zapret2_pkg::installed_package_names(opkg));
                let deps_ok = run_logged(&zapret2_pkg::deps_command(&missing, opkg));
                let curl_ok = deps_ok && ensure_curl();
                let mut ok = deps_ok && curl_ok && run_logged(INSTALL_CMD);
                // Установщик может вернуть ненулевой код из-за проверки сервиса,
                // хотя пакеты установлены и демон запущен — верим фактическому
                // состоянию, а не коду возврата скрипта.
                if !ok && installed().is_some() && service_status() == "running" {
                    ok = true;
                }
                if ok {
                    let _ = run(CLEANUP_CMD);
                }
                let message = if ok { "installed" } else { "install failed" };
                log_append(message);
                finished("install", ok, message.to_string());
            });
            control_ext::render_operation_response(true, "installation started")
        }
        ExtendedRequest::Zapret2Remove => {
            if is_busy() {
                return control_ext::render_operation_response(
                    false,
                    "operation already in progress",
                );
            }
            event(ctx.ring, now, "zapret2: remove started");
            started("remove");
            thread::spawn(|| {
                let _ = std::fs::write(INSTALL_LOG, "zapret2: removal started\n");
                let opkg = zapret2_pkg::uses_opkg();
                let _ = run_logged(&zapret2_pkg::remove_command(opkg));
                if installed().is_some() {
                    let retry = if opkg {
                        "opkg remove luci-app-zapret2; opkg remove zapret2"
                    } else {
                        "apk del luci-app-zapret2; apk del zapret2"
                    };
                    let _ = run_logged(retry);
                }
                let ok = installed().is_none();
                if ok {
                    let _ = run(CLEANUP_CMD);
                }
                let message = if ok { "removed" } else { "remove failed" };
                log_append(message);
                finished("remove", ok, message.to_string());
            });
            control_ext::render_operation_response(true, "removal started")
        }
        _ => control_ext::render_operation_response(false, "unsupported zapret2 operation"),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn zapret_list_path_rejects_unsafe_names() {
        assert!(zapret_list_path("zapret_hosts_youtube.txt").is_some());
        assert!(zapret_list_path("zapret_hosts_user_exclude.txt").is_some());
        assert!(zapret_list_path("../zapret_hosts_x.txt").is_none());
        assert!(zapret_list_path("youtube.txt").is_none());
        assert!(zapret_list_path("/etc/passwd").is_none());
        assert!(zapret_list_path("zapret_hosts_x.txt/evil").is_none());
    }

    #[test]
    fn state_transitions_are_observable() {
        started("install");
        assert!(state().lock().unwrap().busy);
        finished("install", true, "installed".into());
        let s = state().lock().unwrap().clone();
        assert!(!s.busy);
        assert_eq!(s.op, "install");
        assert_eq!(s.message, "installed");
        assert_eq!(new_state().op, "none");
    }

    #[test]
    fn helpers_do_not_panic() {
        assert!(run("true").0);
        assert!(run_logged("true"));
        let _ = installed();
        let v = status_value();
        assert!(v.get("busy").is_some());
    }
}
