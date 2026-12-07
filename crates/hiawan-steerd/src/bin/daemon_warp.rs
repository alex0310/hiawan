//! Создание приватного профиля WARP/MASQUE через реальный enroll.
//! Секреты не принимаются от клиента и не логируются — только путь из spec.json.

use super::*;
use hiawan_steerd::control_ext::ExtendedRequest;
use std::fs;
use std::path::Path;
use std::process::Command;

const DEFAULT_PROFILE: &str = "/etc/hiawan/warp-masque.json";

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

pub(crate) fn handle(req: ExtendedRequest, ctx: &mut ExtContext<'_>, now: u64) -> String {
    match req {
        ExtendedRequest::WarpProfileCreate => {
            let spec_text = fs::read_to_string(&ctx.scfg.spec_path).unwrap_or_default();
            let path = profile_path(&spec_text);
            // `warp masque register` читает WARP-профиль из --profile и пишет
            // MASQUE-профиль в --config. Старый/пустой профиль мешает enroll —
            // убираем его перед созданием нового.
            let warp_profile = "/etc/hiawan/warp.json";
            if Path::new(&path).exists() {
                let _ = fs::remove_file(&path);
            }
            // 1) WARP-регистрация: генерирует ключ, получает device_id/токен/IP.
            let register =
                format!("/usr/bin/hiawan-ctl warp register --profile {warp_profile} --apply");
            let (ok, text) = run(&register);
            if !ok {
                event(ctx.ring, now, "warp: register failed");
                return control_ext::render_operation_response(
                    false,
                    &format!(
                        "warp register failed: {}",
                        text.lines().last().unwrap_or("")
                    ),
                );
            }
            // 2) MASQUE-enroll: P-256 + endpoint + daemon config, профиль 0600.
            let enroll =
                format!("/usr/bin/hiawan-ctl warp masque register --config {path} --apply");
            let (ok, text) = run(&enroll);
            if !ok {
                event(ctx.ring, now, "warp: masque enroll failed");
                return control_ext::render_operation_response(
                    false,
                    &format!(
                        "masque enroll failed: {}",
                        text.lines().last().unwrap_or("")
                    ),
                );
            }
            // Delete выключает masque в spec — включаем его обратно, иначе
            // warp_command(true) упадёт с «не включён в spec.json».
            match hiawan_steerd::warp_profile_state::set_masque(&spec_text, true, &path) {
                Ok(text) => {
                    if let Err(e) = super::write_0600(&ctx.scfg.spec_path, &text) {
                        return control_ext::render_operation_response(
                            false,
                            &format!("spec: {e}"),
                        );
                    }
                }
                Err(e) => return control_ext::render_operation_response(false, &e),
            }
            event(ctx.ring, now, &format!("warp: профиль создан {path}"));
            // Сразу поднимаем туннель, чтобы кнопка Down стала активной без
            // дополнительного apply и не оставалось ошибочное состояние.
            let _ = super::warp_command(ctx.scfg, ctx.warp, true, now);
            // `up` сообщает только об успехе команды, а не о QUIC-handshake.
            // Проба отличает рабочий туннель от «up» с нулевыми счётчиками.
            let probe = format!(
                "/usr/bin/hiawan-ctl warp masque probe --config {path} --timeout 10 --apply"
            );
            let (probe_ok, probe_text) = run(&probe);
            if !probe_ok {
                let detail = probe_text
                    .lines()
                    .last()
                    .filter(|s| !s.trim().is_empty())
                    .unwrap_or("QUIC-рукопожатие не удалось");
                // Откат: снимаем PBR и выключаем masque, иначе весь помеченный
                // трафик уходит в неработающий туннель и интернет пропадает.
                let _ = super::warp_command(ctx.scfg, ctx.warp, false, now);
                if let Ok(text) =
                    hiawan_steerd::warp_profile_state::set_masque(&spec_text, false, &path)
                {
                    let _ = super::write_0600(&ctx.scfg.spec_path, &text);
                }
                event(
                    ctx.ring,
                    now,
                    "warp: QUIC не установился, fail-open через WAN",
                );
                return format!(
                    "{{\"jsonrpc\":\"2.0\",\"id\":1,\"result\":{}}}",
                    serde_json::json!({
                        "ok": true,
                        "message": format!("профиль создан: {path}, MASQUE не подключился"),
                        "warning": format!(
                            "{detail}. PBR снят, интернет идёт через WAN; проверьте UDP/443 и эндпоинт."
                        )
                    })
                );
            }
            control_ext::render_operation_response(
                true,
                &format!("профиль создан: {path}; туннель {}", ctx.warp.state),
            )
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
            // Выключаем masque: иначе следующий apply поднимет туннель без профиля.
            match hiawan_steerd::warp_profile_state::set_masque(&spec_text, false, &path) {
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
    fn run_reports_exit_status() {
        assert!(run("true").0);
        assert!(!run("false").0);
    }
}
