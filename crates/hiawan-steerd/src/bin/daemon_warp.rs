//! Создание приватного профиля WARP/MASQUE через реальный enroll.
//! Секреты не принимаются от клиента и не логируются — только путь из spec.json.

use super::*;
use hiawan_steerd::control_ext::ExtendedRequest;
use std::fs;
use std::fs::OpenOptions;
use std::io::Write;
use std::path::Path;
use std::process::Command;
use std::sync::{Mutex, OnceLock};
use std::thread;
use std::time::{SystemTime, UNIX_EPOCH};

const DEFAULT_PROFILE: &str = "/etc/hiawan/warp-masque.json";
const PROFILE_LOG: &str = "/tmp/hiawan-warp-profile.log";

#[derive(Clone)]
struct ProfileJob {
    busy: bool,
    ok: bool,
    message: String,
    warning: String,
    finished_ms: u64,
    applied: bool,
}

fn fresh_job() -> ProfileJob {
    ProfileJob {
        busy: false,
        ok: true,
        message: String::new(),
        warning: String::new(),
        finished_ms: 0,
        applied: true,
    }
}

fn job_state() -> &'static Mutex<ProfileJob> {
    static STATE: OnceLock<Mutex<ProfileJob>> = OnceLock::new();
    STATE.get_or_init(|| Mutex::new(fresh_job()))
}

fn job_now_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_millis() as u64
}

fn job_log(line: &str) {
    if let Ok(mut f) = OpenOptions::new()
        .create(true)
        .append(true)
        .open(PROFILE_LOG)
    {
        let _ = writeln!(f, "{line}");
    }
}

fn finish_job(ok: bool, message: String, warning: String) {
    if let Ok(mut s) = job_state().lock() {
        *s = ProfileJob {
            busy: false,
            ok,
            message,
            warning,
            finished_ms: job_now_ms(),
            applied: false,
        };
    }
}

fn profile_status_json(ctx: &mut ExtContext<'_>, now: u64) -> String {
    let (busy, ok, message, warning, finished_ms) = {
        let mut s = match job_state().lock() {
            Ok(g) => g,
            Err(e) => e.into_inner(),
        };
        if !s.busy && !s.applied {
            let text = fs::read_to_string(&ctx.scfg.spec_path).unwrap_or_default();
            let mut warp = hiawan_steerd::warp_runtime::WarpRuntime::from_spec_text(&text);
            if s.ok && s.warning.is_empty() {
                warp.mark_up(now);
                event(ctx.ring, now, "warp: профиль создан");
            } else if !s.ok {
                warp.mark_error(&s.message, now);
                event(ctx.ring, now, "warp: профиль не создан");
            }
            *ctx.warp = warp;
            s.applied = true;
        }
        (
            s.busy,
            s.ok,
            s.message.clone(),
            s.warning.clone(),
            s.finished_ms,
        )
    };
    let tail = fs::read_to_string(PROFILE_LOG)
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
        "busy": busy,
        "ok": ok,
        "message": message,
        "warning": warning,
        "finished_ms": finished_ms,
        "log_tail": tail,
    });
    format!("{{\"jsonrpc\":\"2.0\",\"id\":1,\"result\":{value}}}")
}

/// Путь профиля берётся из spec.masque.config; пустое/небезопасное → дефолт.
pub(crate) fn profile_path(spec_text: &str) -> String {
    let v: serde_json::Value = serde_json::from_str(spec_text).unwrap_or_default();
    v.get("masque")
        .and_then(|m| m.get("config"))
        .and_then(|c| c.as_str())
        .filter(|s| !s.is_empty() && s.starts_with('/') && !s.contains(".."))
        .unwrap_or(DEFAULT_PROFILE)
        .to_string()
}

fn run_logged(cmd: &str) -> (bool, String) {
    job_log(&format!("$ {cmd}"));
    match Command::new("sh").args(["-c", cmd]).output() {
        Ok(out) => {
            let mut text = String::from_utf8_lossy(&out.stdout).into_owned();
            text.push_str(&String::from_utf8_lossy(&out.stderr));
            if !text.trim().is_empty() {
                job_log(text.trim_end());
            }
            (out.status.success(), text)
        }
        Err(e) => {
            let text = format!("spawn failed: {e}");
            job_log(&text);
            (false, text)
        }
    }
}

fn spawn_create(spec_path: String, path: String) {
    thread::spawn(move || {
        let warp_profile = "/etc/hiawan/warp.json";
        let _ = fs::write(PROFILE_LOG, "warp profile: creation started\n");
        if Path::new(&path).exists() {
            let _ = fs::remove_file(&path);
        }
        let register =
            format!("/usr/bin/hiawan-ctl warp register --profile {warp_profile} --apply");
        let (ok, text) = run_logged(&register);
        if !ok {
            let detail = text.lines().last().unwrap_or("");
            job_log("warp profile: creation failed");
            finish_job(
                false,
                format!("warp register failed: {detail}"),
                String::new(),
            );
            return;
        }
        let enroll = format!("/usr/bin/hiawan-ctl warp masque register --config {path} --apply");
        let (ok, text) = run_logged(&enroll);
        if !ok {
            let detail = text.lines().last().unwrap_or("");
            job_log("warp profile: creation failed");
            finish_job(
                false,
                format!("masque enroll failed: {detail}"),
                String::new(),
            );
            return;
        }
        let spec_text = fs::read_to_string(&spec_path).unwrap_or_default();
        let next_spec = match hiawan_steerd::warp_profile_state::set_masque(&spec_text, true, &path)
        {
            Ok(t) => t,
            Err(e) => {
                job_log("warp profile: creation failed");
                finish_job(false, e, String::new());
                return;
            }
        };
        if let Err(e) = super::write_0600(&spec_path, &next_spec) {
            job_log("warp profile: creation failed");
            finish_job(false, format!("spec: {e}"), String::new());
            return;
        }
        let up = format!("/usr/bin/hiawan-ctl warp masque up --config {path} --apply");
        let _ = run_logged(&up);
        let probe =
            format!("/usr/bin/hiawan-ctl warp masque probe --config {path} --timeout 10 --apply");
        let (probe_ok, probe_text) = run_logged(&probe);
        if !probe_ok {
            let detail = probe_text
                .lines()
                .rev()
                .find(|s| !s.trim().is_empty())
                .map(str::trim)
                .unwrap_or("QUIC-рукопожатие не удалось");
            let down = format!("/usr/bin/hiawan-ctl warp masque down --config {path} --apply");
            let _ = run_logged(&down);
            let current = fs::read_to_string(&spec_path).unwrap_or_default();
            if let Ok(text) = hiawan_steerd::warp_profile_state::set_masque(&current, false, &path)
            {
                let _ = super::write_0600(&spec_path, &text);
            }
            let message = format!("профиль создан: {path}, MASQUE не подключился");
            let warning = format!(
                "{detail}. PBR снят, интернет идёт через WAN; проверьте UDP/443 и эндпоинт."
            );
            job_log(&format!("warp profile: {message}; {warning}"));
            finish_job(true, message, warning);
            return;
        }
        let message = format!("профиль создан: {path}; туннель поднят");
        job_log(&format!("warp profile: {message}"));
        finish_job(true, message, String::new());
    });
}

pub(crate) fn handle(req: ExtendedRequest, ctx: &mut ExtContext<'_>, now: u64) -> String {
    match req {
        ExtendedRequest::WarpProfileStatus => profile_status_json(ctx, now),
        ExtendedRequest::WarpProfileCreate => {
            {
                let mut s = match job_state().lock() {
                    Ok(g) => g,
                    Err(e) => e.into_inner(),
                };
                if s.busy {
                    return control_ext::render_operation_response(
                        false,
                        "operation already in progress",
                    );
                }
                *s = ProfileJob {
                    busy: true,
                    ok: true,
                    message: String::new(),
                    warning: String::new(),
                    finished_ms: 0,
                    applied: false,
                };
            }
            let spec_path = ctx.scfg.spec_path.clone();
            let spec_text = fs::read_to_string(&spec_path).unwrap_or_default();
            let path = profile_path(&spec_text);
            event(ctx.ring, now, "warp: profile creation started");
            spawn_create(spec_path, path);
            control_ext::render_operation_response(true, "profile creation started")
        }
        ExtendedRequest::WarpProfileDelete => {
            let spec_text = fs::read_to_string(&ctx.scfg.spec_path).unwrap_or_default();
            let path = profile_path(&spec_text);
            // Сначала опускаем туннель: иначе он останется `up` с мёртвым профилем.
            let _ = super::warp_command(ctx.scfg, ctx.warp, false, now);
            // Удаляем оба профиля: WARP (для enroll) и MASQUE (рабочий конфиг).
            let warp_profile = "/etc/hiawan/warp.json";
            let mut paths = vec![warp_profile.to_string()];
            if path != warp_profile {
                paths.push(path.clone());
            }
            let mut removed = Vec::new();
            let mut errors = Vec::new();
            for p in paths {
                if Path::new(&p).exists() {
                    match fs::remove_file(&p) {
                        Ok(()) => removed.push(p),
                        Err(e) => errors.push(format!("{p}: {e}")),
                    }
                }
            }
            // Выключаем masque и убираем маршруты на него: иначе следующий apply
            // поднимет туннель без профиля или оставит правило на мёртвый выход.
            match hiawan_steerd::warp_profile_state::disable_masque_routing(&spec_text, &path) {
                Ok(text) => {
                    if let Err(e) = super::write_0600(&ctx.scfg.spec_path, &text) {
                        errors.push(format!("spec: {e}"));
                    }
                }
                Err(e) => errors.push(e),
            }
            if !errors.is_empty() {
                event(ctx.ring, now, "warp: не удалось удалить профиль");
                return control_ext::render_operation_response(false, &errors.join("; "));
            }
            event(ctx.ring, now, "warp: профиль удалён");
            control_ext::render_operation_response(
                true,
                &if removed.is_empty() {
                    "профиль не найден".to_string()
                } else {
                    format!("профиль удалён: {}", removed.join(", "))
                },
            )
        }
        _ => control_ext::render_operation_response(false, "unsupported warp operation"),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn profile_path_uses_spec_or_default() {
        assert_eq!(
            profile_path(r#"{"masque":{"config":"/tmp/w.json"}}"#),
            "/tmp/w.json"
        );
        assert_eq!(profile_path(r#"{"masque":{"config":""}}"#), DEFAULT_PROFILE);
        assert_eq!(profile_path("not json"), DEFAULT_PROFILE);
        assert_eq!(
            profile_path(r#"{"masque":{"config":"../evil"}}"#),
            DEFAULT_PROFILE
        );
    }

    #[test]
    fn run_logged_reports_exit_status() {
        assert!(run_logged("true").0);
        assert!(!run_logged("false").0);
    }
}
