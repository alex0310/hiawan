//! Управление Zapret2 из LuCI и наблюдаемый прогресс операций.
//! Только фиксированные команды, без параметров от клиента.

use super::*;
use hiawan_steerd::control_ext::ExtendedRequest;
use serde_json::{json, Value};
use std::path::Path;
use std::process::Command;
use std::sync::{Mutex, OnceLock};
use std::thread;
use std::time::{SystemTime, UNIX_EPOCH};

const INSTALL_LOG: &str = "/tmp/hiawan-zapret2-install.log";
const INSTALL_CMD: &str = "curl -fsSL -o /tmp/hiawan-install-zapret2.sh https://raw.githubusercontent.com/alex0310/zapret2-openwrt/main/install-zapret2.sh && sh /tmp/hiawan-install-zapret2.sh --yes --no-lang-ru --allow-unsupported --start";
const REMOVE_CMD: &str =
    "/etc/init.d/zapret2 stop; /etc/init.d/zapret2 disable; apk del zapret2 luci-app-zapret2";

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

/// Установщик и bootstrap должны использовать curl: на OpenWrt `wget`
/// это `uclient-fetch`, который не может открыть HTTPS к github.com.
fn ensure_curl() -> (bool, String) {
    let present = Command::new("sh")
        .args(["-c", "command -v curl >/dev/null 2>&1"])
        .status()
        .map(|s| s.success())
        .unwrap_or(false);
    if present {
        return (true, String::new());
    }
    let (ok, text) = run("apk add --no-cache curl");
    if !ok {
        return (false, format!("curl install failed\n{text}"));
    }
    (true, format!("curl installed\n{text}"))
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

/// Версия установленного zapret2 из вывода `apk list --installed`.
pub(crate) fn installed_version(output: &str) -> Option<String> {
    for line in output.lines() {
        let name = line.split_whitespace().next().unwrap_or("");
        let Some(rest) = name.strip_prefix("zapret2-") else {
            continue;
        };
        if rest.is_empty() || !rest.chars().next().is_some_and(|c| c.is_ascii_digit()) {
            continue;
        }
        return Some(rest.to_string());
    }
    None
}

fn installed() -> Option<String> {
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
        Ok(o) => installed_version(&String::from_utf8_lossy(&o.stdout))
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
    let ver = installed();
    let tail = std::fs::read_to_string(INSTALL_LOG)
        .unwrap_or_default()
        .lines()
        .rev()
        .take(12)
        .collect::<Vec<_>>()
        .into_iter()
        .rev()
        .collect::<Vec<_>>()
        .join("\n");
    json!({
        "installed": ver.is_some(),
        "configured": Path::new("/etc/config/zapret2").exists(),
        "version": ver,
        "service": service_status(),
        "busy": s.busy,
        "operation": s.op,
        "ok": s.ok,
        "message": s.message,
        "finished_ms": s.finished_ms,
        "log_tail": tail,
    })
}

pub(crate) fn handle(req: ExtendedRequest, ctx: &mut ExtContext<'_>, now: u64) -> String {
    match req {
        ExtendedRequest::Zapret2Status => {
            let v = status_value();
            format!("{{\"jsonrpc\":\"2.0\",\"id\":1,\"result\":{v}}}")
        }
        ExtendedRequest::Zapret2Install => {
            event(ctx.ring, now, "zapret2: install started");
            started("install");
            thread::spawn(|| {
                let (curl_ok, curl_text) = ensure_curl();
                let (mut ok, text) = if curl_ok {
                    run(INSTALL_CMD)
                } else {
                    (false, curl_text.clone())
                };
                // Установщик может вернуть ненулевой код из-за проверки сервиса,
                // хотя пакеты установлены и демон запущен — верим фактическому
                // состоянию, а не коду возврата скрипта.
                if !ok && installed().is_some() && service_status() == "running" {
                    ok = true;
                }
                let message = if ok { "installed" } else { "install failed" };
                let full = format!("{message}\n{curl_text}{text}");
                let _ = std::fs::write(INSTALL_LOG, full);
                finished("install", ok, message.to_string());
            });
            control_ext::render_operation_response(true, "installation started")
        }
        ExtendedRequest::Zapret2Remove => {
            event(ctx.ring, now, "zapret2: remove started");
            started("remove");
            let (ok, text) = run(REMOVE_CMD);
            let message = if ok { "removed" } else { "remove failed" };
            let _ = std::fs::write(INSTALL_LOG, format!("{message}\n{text}"));
            finished("remove", ok, message.to_string());
            control_ext::render_operation_response(ok, message)
        }
        _ => control_ext::render_operation_response(false, "unsupported zapret2 operation"),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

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
    fn installed_version_parses_apk_output() {
        assert_eq!(
            installed_version("zapret2-1.0.1-r1\nluci-app-zapret2-1.0.1-r1"),
            Some("1.0.1-r1".into())
        );
        assert_eq!(installed_version("busybox-1.36"), None);
        assert_eq!(installed_version("zapret2-bad"), None);
    }

    #[test]
    fn helpers_do_not_panic() {
        assert!(run("true").0);
        let _ = installed();
        let v = status_value();
        assert!(v.get("busy").is_some());
    }
}
