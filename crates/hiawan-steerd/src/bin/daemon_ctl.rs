//! Обработка расширенных ctl-методов §6 ТЗ. Системная обвязка: файлы в tmpfs,
//! сигналы, мутация супервизора. Вся чистая логика — в `control_ext`/`explain`.

mod daemon_dns;
mod daemon_lists;
mod daemon_ops;
mod daemon_warp;
mod daemon_zapret2;
use daemon_lists::{
    bind_target, detect_targets, fetch_url, register_list, unregister_list, write_list_file,
};

use super::{
    apply_spec, log_info, log_warp_error, metrics_body, refresh_warp, status_views, warp_command,
};
use hiawan_core::engine::SteerEngine;
use hiawan_core::hostlist::{self, MAX_LIST_BYTES};
use hiawan_core::logbuf::LogRing;
use hiawan_steerd::control_ext::{
    self, snapshot_name_is_safe, DiagView, ExtendedRequest, MAX_SNAPSHOTS, SNAPSHOT_DIR,
    SNAPSHOT_PATH,
};
use hiawan_steerd::supervisor::{PluginSupervisor, SupervisorConfig};
use hiawan_steerd::warp_runtime::WarpRuntime;
use std::fs;
use std::io;
use std::os::unix::fs::PermissionsExt;
use std::path::Path;
use std::process::Command as Process;
use std::time::{SystemTime, UNIX_EPOCH};

pub struct ExtContext<'a> {
    pub ring: &'a mut LogRing,
    pub engine: &'a mut SteerEngine,
    pub supervisor: &'a mut PluginSupervisor,
    pub scfg: &'a SupervisorConfig,
    pub warp: &'a mut WarpRuntime,
    pub genl_ready: bool,
    pub ctl_denied: u64,
}

/// Запись `0600` через tmp+rename: секретная спка не появляется под именем
/// раньше времени (§13 ТЗ).
pub(crate) fn write_0600(path: &str, text: &str) -> io::Result<()> {
    let tmp = format!("{path}.tmp");
    let _ = fs::remove_file(&tmp);
    {
        use std::io::Write;
        use std::os::unix::fs::OpenOptionsExt;
        let mut f = fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(&tmp)?;
        f.write_all(text.as_bytes())?;
        f.sync_all()?; // fsync до rename: спка не потеряется при обрыве питания
    }
    fs::rename(&tmp, path)
}

/// Имя постоянной точки отката: монотонное по времени.
fn new_snapshot_name() -> String {
    let ms = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_millis();
    format!("snapshot-{ms}.json")
}

fn snapshot_entries() -> Result<Vec<String>, String> {
    let rd = fs::read_dir(SNAPSHOT_DIR).map_err(|e| format!("snapshots: {e}"))?;
    let mut names = Vec::new();
    for entry in rd.flatten() {
        let name = entry.file_name().to_string_lossy().into_owned();
        if snapshot_name_is_safe(&name) {
            names.push(name);
        }
    }
    names.sort();
    Ok(names)
}

/// Сохранить постоянный снимок и ограничить их число (§13: диск роутера).
fn write_named_snapshot(text: &str) -> Result<String, String> {
    fs::create_dir_all(SNAPSHOT_DIR).map_err(|e| format!("snapshots: {e}"))?;
    fs::set_permissions(SNAPSHOT_DIR, fs::Permissions::from_mode(0o700))
        .map_err(|e| format!("snapshots: chmod: {e}"))?;
    // Повторный снимок того же содержимого не создаём (apply делает snapshot
    // и сам, и через вызов spec.apply — иначе копии размножаются).
    if let Ok(names) = snapshot_entries() {
        if let Some(last) = names.last() {
            if fs::read_to_string(format!("{SNAPSHOT_DIR}/{last}")).unwrap_or_default() == text {
                return Ok(last.clone());
            }
        }
    }
    let name = new_snapshot_name();
    write_0600(&format!("{SNAPSHOT_DIR}/{name}"), text).map_err(|e| format!("snapshots: {e}"))?;
    let mut names = snapshot_entries()?;
    while names.len() > MAX_SNAPSHOTS {
        let oldest = names.remove(0);
        let _ = fs::remove_file(format!("{SNAPSHOT_DIR}/{oldest}"));
    }
    Ok(name)
}

fn restore_named(spec_path: &str, name: &str) -> Result<(), String> {
    if !snapshot_name_is_safe(name) {
        return Err("некорректное имя снимка".into());
    }
    let text = fs::read_to_string(format!("{SNAPSHOT_DIR}/{name}"))
        .map_err(|e| format!("снимок {name}: {e}"))?;
    write_0600(spec_path, &text).map_err(|e| format!("запись спки: {e}"))
}

/// Перед каждым apply сохраняем **последнюю применённую** спеку (из памяти
/// супервизора, а не из уже изменённого файла) — основа для rollback.
pub(crate) fn snapshot_before_apply(last_applied: &str) {
    let old = fs::read_to_string(SNAPSHOT_PATH).unwrap_or_default();
    if old != last_applied {
        let _ = write_0600(SNAPSHOT_PATH, last_applied);
    }
    let _ = write_named_snapshot(last_applied);
}

fn restore_snapshot(spec_path: &str) -> Result<(), String> {
    let text = fs::read_to_string(SNAPSHOT_PATH).map_err(|e| format!("снимок: {e}"))?;
    let current = fs::read_to_string(spec_path).unwrap_or_default();
    if current != text {
        write_0600(spec_path, &text).map_err(|e| format!("запись спки: {e}"))?;
    }
    Ok(())
}

fn event(ring: &mut LogRing, now: u64, text: &str) {
    let _ = ring.push(
        hiawan_core::logbuf::LogLevel::Info,
        now,
        format!("event:{text}").as_bytes(),
    );
}

/// Каталог rpcd/LuCI: только эти временные файлы демон удаляет после чтения.
const LUCI_TMP_PREFIX: &str = "/run/hiawan/spec.luci.";

pub(crate) fn read_spec_input(
    text: Option<String>,
    path: Option<String>,
) -> Result<String, String> {
    if let Some(t) = text {
        return Ok(t);
    }
    let Some(p) = path else {
        return Err("spec: нет текста или пути".into());
    };
    let content = fs::read_to_string(&p).map_err(|e| format!("spec: чтение {p}: {e}"))?;
    if p.starts_with(LUCI_TMP_PREFIX) {
        let _ = fs::remove_file(&p);
    }
    if content.len() > control_ext::MAX_SPEC_TEXT {
        return Err("spec: текст слишком большой".into());
    }
    Ok(content)
}

pub(crate) fn validate_spec(text: &str) -> Result<(), String> {
    hiawan_steerd::plugins::prepare_spec_text(text)
        .map(|_| ())
        .map_err(|e| e.to_string())
}

pub fn handle(req: ExtendedRequest, ctx: &mut ExtContext<'_>) -> String {
    let now = super::super::now_ms();
    match req {
        ExtendedRequest::ApplyDryRun { spec } => {
            let path = spec.as_deref().unwrap_or(&ctx.scfg.spec_path);
            let text = fs::read_to_string(path).unwrap_or_default();
            match hiawan_steerd::plugins::prepare_spec_text(&text) {
                Ok(p) => control_ext::render_dry_run_response(
                    true,
                    Some(p.generation),
                    &p.plugin_names,
                    p.plan.actions.len(),
                    &format!("dry-run: {} действий", p.plan.actions.len()),
                ),
                Err(e) => control_ext::render_dry_run_response(false, None, &[], 0, &e.to_string()),
            }
        }
        ExtendedRequest::Diag => {
            let (plugins, _f, _w, _b) = status_views(ctx.supervisor, ctx.warp);
            control_ext::render_diag_response(&DiagView {
                spec_path: &ctx.scfg.spec_path,
                spec_exists: Path::new(&ctx.scfg.spec_path).exists(),
                genl_ready: ctx.genl_ready,
                plugins_managed: plugins.len(),
                degraded: ctx.supervisor.status_degraded(),
                coexistence_conflict: ctx.engine.coexistence_conflict(),
            })
        }
        ExtendedRequest::Explain { query } => daemon_ops::spec_explain(ctx, &query),
        ExtendedRequest::PluginList => {
            let (plugins, _f, _w, _b) = status_views(ctx.supervisor, ctx.warp);
            control_ext::render_plugin_list_response(&plugins)
        }
        ExtendedRequest::PluginRemove { name } => {
            let mut sink = |m: &str| log_info(ctx.ring, now, m);
            ctx.supervisor.request_stop(&name, now, false, &mut sink);
            ctx.supervisor.plugins.remove(&name);
            hiawan_steerd::plugins::cleanup_plugin_socket(&name);
            event(ctx.ring, now, &format!("output.down: {name}"));
            control_ext::render_operation_response(true, &format!("{name}: остановлен"))
        }
        ExtendedRequest::Metrics => {
            let body = metrics_body(ctx.engine, ctx.supervisor, ctx.warp, ctx.ctl_denied);
            let v: serde_json::Value = serde_json::json!({
                "jsonrpc": "2.0", "id": 1, "result": { "text": body }
            });
            v.to_string()
        }
        ExtendedRequest::SnapshotSave => match fs::read_to_string(&ctx.scfg.spec_path) {
            Ok(text) => match write_named_snapshot(&text) {
                Ok(name) => {
                    control_ext::render_operation_response(true, &format!("снимок {name} сохранён"))
                }
                Err(e) => control_ext::render_operation_response(false, &e),
            },
            Err(e) => control_ext::render_operation_response(false, &e.to_string()),
        },
        ExtendedRequest::SnapshotList => match snapshot_entries() {
            Ok(names) => control_ext::render_snapshot_list_response(&names),
            Err(e) => control_ext::render_operation_response(false, &e),
        },
        ExtendedRequest::SnapshotRestore { name } => {
            let restored = match name {
                Some(n) => restore_named(&ctx.scfg.spec_path, &n),
                None => restore_snapshot(&ctx.scfg.spec_path),
            };
            match restored {
                Ok(()) => {
                    event(ctx.ring, now, "spec.reloaded: rollback");
                    let out = apply_spec(ctx.supervisor, ctx.scfg, ctx.ring, ctx.engine, now, None);
                    refresh_warp(ctx.scfg, ctx.warp, now);
                    log_warp_error(ctx.ring, ctx.warp, now);
                    control_ext::render_operation_response(
                        out.ok,
                        &format!("snapshot restore: {}", out.message),
                    )
                }
                Err(e) => control_ext::render_operation_response(false, &e),
            }
        }
        ExtendedRequest::Rollback => match restore_snapshot(&ctx.scfg.spec_path) {
            Ok(()) => {
                event(ctx.ring, now, "spec.reloaded: rollback");
                let out = apply_spec(ctx.supervisor, ctx.scfg, ctx.ring, ctx.engine, now, None);
                refresh_warp(ctx.scfg, ctx.warp, now);
                log_warp_error(ctx.ring, ctx.warp, now);
                control_ext::render_operation_response(
                    out.ok,
                    &format!("snapshot restore: {}", out.message),
                )
            }
            Err(e) => control_ext::render_operation_response(false, &e),
        },
        ExtendedRequest::Shutdown => {
            let rc = unsafe { libc::kill(libc::getpid(), libc::SIGTERM) };
            control_ext::render_operation_response(rc == 0, "shutdown requested")
        }
        ExtendedRequest::ListExists { name } => daemon_lists::list_exists(ctx.scfg, &name),
        ExtendedRequest::ListGet { name } => {
            let path = daemon_lists::resolve_list_file(ctx.scfg, &name);
            match fs::read_to_string(&path) {
                Ok(text) => control_ext::render_list_get_response(
                    &path,
                    &text,
                    hostlist::domain_count(&text),
                ),
                Err(_) => control_ext::render_list_get_response(&path, "", 0),
            }
        }
        ExtendedRequest::AwgParseConf { text, path } => match read_spec_input(text, path) {
            Ok(text) => daemon_ops::awg_parse(&text, "awg0"),
            Err(e) => control_ext::render_operation_response(false, &e),
        },
        ExtendedRequest::AwgImport {
            name,
            text,
            path,
            apply,
        } => match read_spec_input(text, path) {
            Ok(text) => daemon_ops::awg_import(ctx, &name, &text, apply, now),
            Err(e) => control_ext::render_operation_response(false, &e),
        },
        ExtendedRequest::ZapretAutoGet
        | ExtendedRequest::ZapretAutoSet { .. }
        | ExtendedRequest::ZapretAutoRemove { .. } => super::handle_zapret_auto(req, ctx, now),
        ExtendedRequest::DnsTest { .. } => daemon_dns::handle(req, ctx, now),
        ExtendedRequest::WarpProfileCreate => daemon_warp::handle(req, ctx, now),
        ExtendedRequest::Zapret2Status
        | ExtendedRequest::Zapret2Install
        | ExtendedRequest::Zapret2Remove
        | ExtendedRequest::Zapret2ListFiles
        | ExtendedRequest::Zapret2ListGet { .. }
        | ExtendedRequest::Zapret2ListSave { .. } => daemon_zapret2::handle(req, ctx, now),
        ExtendedRequest::TargetsList => {
            control_ext::render_targets_response(&detect_targets(ctx.scfg))
        }
        ExtendedRequest::ListDelete { name } => {
            let result = (|| -> Result<serde_json::Value, String> {
                if !hostlist::valid_list_name(&name) {
                    return Err("некорректное имя списка".into());
                }
                let file = hostlist::list_path(&name);
                // Сначала spec: если валидация не пройдёт, файл останется на месте.
                let removed = unregister_list(ctx.scfg, &name)?;
                let file_removed = fs::remove_file(&file).is_ok();
                let out = apply_spec(
                    ctx.supervisor,
                    ctx.scfg,
                    ctx.ring,
                    ctx.engine,
                    now,
                    Some(&ctx.scfg.spec_path),
                );
                refresh_warp(ctx.scfg, ctx.warp, now);
                log_warp_error(ctx.ring, ctx.warp, now);
                if !out.ok {
                    return Err(format!("apply: {}", out.message));
                }
                Ok(serde_json::json!({
                    "ok": true, "name": name,
                    "removed": removed || file_removed,
                    "generation": out.generation
                }))
            })();
            match result {
                Ok(v) => format!("{{\"jsonrpc\":\"2.0\",\"id\":1,\"result\":{v}}}"),
                Err(e) => control_ext::render_operation_response(false, &e),
            }
        }
        ExtendedRequest::ListFetchUrl { url } => match fetch_url(&url) {
            Ok(text) => control_ext::render_list_fetch_response(
                &hostlist::normalize_github_url(&url),
                &text,
                hostlist::domain_count(&text),
            ),
            Err(e) => control_ext::render_operation_response(false, &e),
        },
        ExtendedRequest::ListSave {
            name,
            content,
            path: source,
            apply,
            target_out,
        } => {
            let result = (|| -> Result<serde_json::Value, String> {
                if !hostlist::valid_list_name(&name) {
                    return Err("некорректное имя списка".into());
                }
                // Содержимое может быть ~512 КБ — передаём егоtmp-файлом,
                // чтобы не упираться в лимит argv при вызове hiawan-ctl.
                let content = read_spec_input(content, source)?;
                if content.len() > MAX_LIST_BYTES || hostlist::too_many_lines(&content) {
                    return Err("превышение лимита списка (512 КБ / 5000 строк)".into());
                }
                let path = daemon_lists::resolve_list_file(ctx.scfg, &name);
                write_list_file(&path, &content).map_err(|e| format!("list: {e}"))?;
                let registered = register_list(ctx.scfg, &name, &path)?;
                if let Some(target) = &target_out {
                    bind_target(ctx.scfg, &name, target)?;
                }
                let mut generation = ctx.supervisor.generation;
                if apply {
                    let out = apply_spec(
                        ctx.supervisor,
                        ctx.scfg,
                        ctx.ring,
                        ctx.engine,
                        now,
                        Some(&ctx.scfg.spec_path),
                    );
                    refresh_warp(ctx.scfg, ctx.warp, now);
                    log_warp_error(ctx.ring, ctx.warp, now);
                    generation = out.generation.or(generation);
                    if !out.ok {
                        return Err(format!("apply: {}", out.message));
                    }
                }
                Ok(serde_json::json!({
                    "ok": true, "name": name, "path": path,
                    "registered": registered, "generation": generation,
                    "domain_count": hostlist::domain_count(&content)
                }))
            })();
            match result {
                Ok(v) => format!("{{\"jsonrpc\":\"2.0\",\"id\":1,\"result\":{v}}}"),
                Err(e) => control_ext::render_operation_response(false, &e),
            }
        }
        ExtendedRequest::SpecGet => match fs::read_to_string(&ctx.scfg.spec_path) {
            Ok(text) => match control_ext::redact_spec(&text) {
                Ok(redacted) => {
                    control_ext::render_spec_get_response(&ctx.scfg.spec_path, &redacted)
                }
                Err(e) => control_ext::render_operation_response(false, &e),
            },
            Err(e) => control_ext::render_operation_response(false, &format!("spec: {e}")),
        },
        ExtendedRequest::SpecSchema => control_ext::render_spec_schema_response(),
        ExtendedRequest::SpecValidate { text, path } => {
            match read_spec_input(text, path).and_then(|t| validate_spec(&t)) {
                Ok(()) => control_ext::render_spec_validate_response(true, "спека валидна"),
                Err(e) => control_ext::render_spec_validate_response(false, &e),
            }
        }
        ExtendedRequest::SpecApply { text, path } => {
            let result = (|| -> Result<hiawan_steerd::supervisor::ApplyOutcome, String> {
                let incoming = read_spec_input(text, path)?;
                let current = fs::read_to_string(&ctx.scfg.spec_path).unwrap_or_default();
                let restored = control_ext::restore_secrets(&current, &incoming)?;
                let merged = daemon_ops::sync_secret_files(
                    &current,
                    &restored,
                    Path::new(&ctx.scfg.spec_path)
                        .parent()
                        .unwrap_or_else(|| Path::new("/")),
                )?;
                validate_spec(&merged)?;
                let same = serde_json::from_str::<serde_json::Value>(&current).ok()
                    == serde_json::from_str::<serde_json::Value>(&merged).ok();
                if !same {
                    snapshot_before_apply(&current);
                    write_0600(&ctx.scfg.spec_path, &merged)
                        .map_err(|e| format!("spec: запись: {e}"))?;
                }
                let out = apply_spec(
                    ctx.supervisor,
                    ctx.scfg,
                    ctx.ring,
                    ctx.engine,
                    now,
                    Some(&ctx.scfg.spec_path),
                );
                refresh_warp(ctx.scfg, ctx.warp, now);
                log_warp_error(ctx.ring, ctx.warp, now);
                Ok(out)
            })();
            match result {
                Ok(out) => hiawan_steerd::control::render_apply_response(
                    out.ok,
                    out.generation,
                    out.degraded,
                    &out.message,
                ),
                Err(e) => control_ext::render_operation_response(false, &e),
            }
        }
        ExtendedRequest::SpecSet { text, path } => {
            // true = файл действительно перезаписан, false = содержимое то же.
            let result = (|| -> Result<bool, String> {
                let incoming = read_spec_input(text, path)?;
                let current = fs::read_to_string(&ctx.scfg.spec_path).unwrap_or_default();
                let restored = control_ext::restore_secrets(&current, &incoming)?;
                let merged = daemon_ops::sync_secret_files(
                    &current,
                    &restored,
                    Path::new(&ctx.scfg.spec_path)
                        .parent()
                        .unwrap_or_else(|| Path::new("/")),
                )?;
                validate_spec(&merged)?;
                let same = serde_json::from_str::<serde_json::Value>(&current).ok()
                    == serde_json::from_str::<serde_json::Value>(&merged).ok();
                if same {
                    return Ok(false);
                }
                snapshot_before_apply(&current);
                write_0600(&ctx.scfg.spec_path, &merged)
                    .map_err(|e| format!("spec: запись: {e}"))?;
                Ok(true)
            })();
            match result {
                Ok(true) => {
                    event(ctx.ring, now, "spec.reloaded: written via LuCI");
                    control_ext::render_operation_response(true, "спека записана; вызовите apply")
                }
                Ok(false) => control_ext::render_operation_response(true, "спека не изменилась"),
                Err(e) => control_ext::render_operation_response(false, &e),
            }
        }
        ExtendedRequest::Events { limit } => {
            control_ext::render_events_response(&control_ext::ring_events(ctx.ring, limit))
        }
    }
}
