//! Общая асинхронная установка/удаление компонентов Hiawan (FPTN/WARP/AWG),
//! вызываемая из LuCI через ctl и `/usr/sbin/hiawan-plugin-pkg`.

use super::*;
use std::fs;
use std::fs::OpenOptions;
use std::io::Write;
use std::sync::{Mutex, OnceLock};
use std::thread;
use std::time::{SystemTime, UNIX_EPOCH};

const PKG_BIN: &str = "/usr/sbin/hiawan-plugin-pkg";

#[derive(Clone, Copy)]
pub(crate) struct Target {
    id: &'static str,
    path: &'static str,
    log: &'static str,
}

pub(crate) const FPTN: Target = Target {
    id: "fptn",
    path: "/usr/libexec/hiawan/plugin-fptn",
    log: "/tmp/hiawan-fptn-pkg.log",
};
pub(crate) const WARP: Target = Target {
    id: "warp",
    path: "/usr/sbin/hiawan-masque",
    log: "/tmp/hiawan-warp-pkg.log",
};
pub(crate) const AWG: Target = Target {
    id: "awg",
    path: "/usr/libexec/hiawan/plugin-awg",
    log: "/tmp/hiawan-awg-pkg.log",
};

impl Target {
    fn idx(self) -> usize {
        match self.id {
            "fptn" => 0,
            "warp" => 1,
            _ => 2,
        }
    }
}

#[derive(Clone)]
struct PkgState {
    busy: bool,
    op: &'static str,
    ok: bool,
    message: String,
    finished_ms: u64,
}

fn fresh() -> PkgState {
    PkgState {
        busy: false,
        op: "none",
        ok: true,
        message: String::new(),
        finished_ms: 0,
    }
}

fn states() -> &'static Mutex<[PkgState; 3]> {
    static STATE: OnceLock<Mutex<[PkgState; 3]>> = OnceLock::new();
    STATE.get_or_init(|| Mutex::new([fresh(), fresh(), fresh()]))
}

fn now_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_millis() as u64
}

fn log_append(target: Target, line: &str) {
    if let Ok(mut f) = OpenOptions::new()
        .create(true)
        .append(true)
        .open(target.log)
    {
        let _ = writeln!(f, "{line}");
    }
}

fn run_action(target: Target, action: &'static str) -> bool {
    log_append(target, &format!("$ {PKG_BIN} {} {action}", target.id));
    let cmd = format!("( {PKG_BIN} {} {action} ) >>{} 2>&1", target.id, target.log);
    match std::process::Command::new("sh").args(["-c", &cmd]).status() {
        Ok(status) => status.success(),
        Err(e) => {
            log_append(target, &format!("spawn failed: {e}"));
            false
        }
    }
}

pub(crate) fn installed(target: Target) -> bool {
    std::path::Path::new(target.path).exists()
}

pub(crate) fn busy(target: Target) -> bool {
    states()
        .lock()
        .map(|s| s[target.idx()].busy)
        .unwrap_or(false)
}

pub(crate) fn start_action(
    target: Target,
    action: &'static str,
    pre: Option<Box<dyn FnOnce() + Send>>,
) -> bool {
    {
        let mut guard = match states().lock() {
            Ok(g) => g,
            Err(e) => e.into_inner(),
        };
        if guard[target.idx()].busy {
            return false;
        }
        guard[target.idx()] = PkgState {
            busy: true,
            op: action,
            ok: true,
            message: String::new(),
            finished_ms: 0,
        };
    }
    thread::spawn(move || {
        let started = if action == "remove" {
            "removal"
        } else {
            "installation"
        };
        let _ = fs::write(target.log, format!("{}: {started} started\n", target.id));
        if let Some(pre) = pre {
            pre();
        }
        let ok = run_action(target, action)
            && if action == "install" {
                installed(target)
            } else {
                !installed(target)
            };
        let message = match (ok, action) {
            (true, "remove") => "removed",
            (true, _) => "installed",
            (false, "remove") => "remove failed",
            (false, _) => "install failed",
        };
        log_append(target, message);
        if let Ok(mut guard) = states().lock() {
            guard[target.idx()] = PkgState {
                busy: false,
                op: action,
                ok,
                message: message.to_string(),
                finished_ms: now_ms(),
            };
        }
    });
    true
}

pub(crate) fn status_json(target: Target) -> String {
    let s = {
        let guard = match states().lock() {
            Ok(g) => g,
            Err(e) => e.into_inner(),
        };
        guard[target.idx()].clone()
    };
    let tail = fs::read_to_string(target.log)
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
        "installed": installed(target),
        "busy": s.busy,
        "operation": s.op,
        "ok": s.ok,
        "message": s.message,
        "finished_ms": s.finished_ms,
        "log_tail": tail,
    });
    format!("{{\"jsonrpc\":\"2.0\",\"id\":1,\"result\":{value}}}")
}

pub(crate) fn handle_action(
    target: Target,
    action: &'static str,
    pre: Option<Box<dyn FnOnce() + Send>>,
) -> String {
    if !start_action(target, action, pre) {
        return control_ext::render_operation_response(false, "operation already in progress");
    }
    control_ext::render_operation_response(
        true,
        if action == "remove" {
            "removal started"
        } else {
            "installation started"
        },
    )
}
