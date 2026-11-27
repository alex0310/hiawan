//! Расширенные методы control-plane по §6 ТЗ: `apply.dryRun`, `diag`, `explain`,
//! `plugin.list/remove`, `metrics`, `snapshot.*`, `rollback`, `shutdown`, `events`.
//!
//! Здесь только чистый разбор/рендеринг иbounded-данных: файлы, сигналы и
//! мутация состояния остаются в системной обвязке демона.

use crate::catalog::PLUGIN_NAMES;
use crate::control::PluginStatusView;
use hiawan_core::explain::Explanation;
use hiawan_core::logbuf::{LogLevel, LogRing};
use serde_json::{json, Value};
use std::string::{String, ToString};
use std::vec::Vec;

/// Снимок активной спеки живёт только в tmpfs (§1/§5.5 ТЗ).
pub const SNAPSHOT_PATH: &str = "/run/hiawan/spec.snapshot.json";
pub const DEFAULT_EVENT_LIMIT: usize = 32;
pub const MAX_EVENT_LIMIT: usize = 256;
pub const EVENT_PREFIX: &str = "event:";

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ExtendedRequest {
    ApplyDryRun { spec: Option<String> },
    Diag,
    Explain { query: String },
    PluginList,
    PluginRemove { name: String },
    Metrics,
    SnapshotSave,
    SnapshotRestore,
    Rollback,
    Shutdown,
    Events { limit: usize },
}

fn u64_param(v: &Value, key: &str) -> Option<u64> {
    let params = v.get("params")?;
    let value = params.get(key)?;
    value.as_u64()
}

fn str_param<'a>(v: &'a Value, key: &str) -> Option<&'a str> {
    let params = v.get("params")?;
    let value = params.get(key)?;
    value.as_str()
}

/// Путь спеки из ctl: только абсолютный и без `..` (§13 ТЗ).
pub fn spec_param(v: &Value) -> Option<String> {
    let path = str_param(v, "spec")?;
    if !path.starts_with('/') || path.contains("..") {
        return None;
    }
    Some(path.to_string())
}

/// Разбор толькоExtended-методов. Обычные методы остаются в `control`.
pub fn parse_request(v: &Value) -> Option<ExtendedRequest> {
    let method = v.get("method")?.as_str()?;
    match method {
        "apply.dryRun" => Some(ExtendedRequest::ApplyDryRun {
            spec: spec_param(v),
        }),
        "diag" => Some(ExtendedRequest::Diag),
        "explain" => {
            let query = str_param(v, "query")?.trim();
            if query.is_empty() {
                return None;
            }
            Some(ExtendedRequest::Explain {
                query: query.to_string(),
            })
        }
        "plugin.list" => Some(ExtendedRequest::PluginList),
        "plugin.remove" => {
            let name = str_param(v, "name")?;
            if !PLUGIN_NAMES.contains(&name) {
                return None;
            }
            Some(ExtendedRequest::PluginRemove {
                name: name.to_string(),
            })
        }
        "metrics" => Some(ExtendedRequest::Metrics),
        "snapshot.save" => Some(ExtendedRequest::SnapshotSave),
        "snapshot.restore" => Some(ExtendedRequest::SnapshotRestore),
        "rollback" => Some(ExtendedRequest::Rollback),
        "shutdown" => Some(ExtendedRequest::Shutdown),
        "events" => {
            let limit = u64_param(v, "limit")
                .unwrap_or(DEFAULT_EVENT_LIMIT as u64)
                .min(MAX_EVENT_LIMIT as u64) as usize;
            if limit == 0 {
                return None;
            }
            Some(ExtendedRequest::Events { limit })
        }
        _ => None,
    }
}

/// Диагностика работает без сети и без обращения к плагинам (§6 ТЗ).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DiagView<'a> {
    pub spec_path: &'a str,
    pub spec_exists: bool,
    pub genl_ready: bool,
    pub plugins_managed: usize,
    pub degraded: bool,
}

pub fn render_diag_response(v: &DiagView<'_>) -> String {
    json!({
        "jsonrpc": "2.0",
        "id": 1,
        "result": {
            "version": env!("CARGO_PKG_VERSION"),
            "spec_path": v.spec_path,
            "spec_exists": v.spec_exists,
            "genl_ready": v.genl_ready,
            "plugins_managed": v.plugins_managed,
            "degraded": v.degraded,
        }
    })
    .to_string()
}

pub fn render_explain_response(e: &Explanation) -> String {
    json!({
        "jsonrpc": "2.0",
        "id": 1,
        "result": {
            "rule": e.rule,
            "output": e.output,
            "reason": e.reason,
        }
    })
    .to_string()
}

pub fn render_plugin_list_response(plugins: &[PluginStatusView]) -> String {
    let items: Vec<Value> = plugins
        .iter()
        .map(|p| {
            json!({
                "name": p.name,
                "state": p.state,
                "pid": p.pid,
                "generation": p.generation,
                "failures": p.failures,
                "ready": p.ready,
            })
        })
        .collect();
    json!({"jsonrpc":"2.0","id":1,"result":{"plugins":items}}).to_string()
}

/// Универсальный ответ для операций с побочным эффектом.
pub fn render_operation_response(ok: bool, message: &str) -> String {
    json!({"jsonrpc":"2.0","id":1,"result":{"ok":ok,"message":message}}).to_string()
}

/// `apply.dryRun`: план не применяется, все поля — из prepared-спеки.
pub fn render_dry_run_response(
    ok: bool,
    generation: Option<u32>,
    plugins: &[String],
    rules: usize,
    message: &str,
) -> String {
    json!({
        "jsonrpc":"2.0","id":1,
        "result":{"ok":ok,"generation":generation,"plugins":plugins,"rules":rules,"message":message}
    })
    .to_string()
}

/// События — это те же записи ring-журнала с префиксом `event:`; Network/диск
/// не используются.
pub fn render_events_response(events: &[String]) -> String {
    json!({"jsonrpc":"2.0","id":1,"result":{"events":events}}).to_string()
}

pub fn ring_events(ring: &LogRing, limit: usize) -> Vec<String> {
    ring.get_logs(LogLevel::Debug, limit)
        .into_iter()
        .filter(|e| e.message.starts_with(EVENT_PREFIX))
        .map(|e| e.message)
        .collect()
}

/// Идентификатор события из текста журнала (для метрик/логов).
pub fn event_kind(message: &str) -> Option<&'static str> {
    for kind in [
        "plugin.unavail",
        "apply.failed",
        "output.down",
        "spec.reloaded",
    ] {
        if message.starts_with(&format!("{EVENT_PREFIX}{kind}")) {
            return Some(kind);
        }
    }
    None
}

/// Путь файла списка из спеки: только относительный, без `..` (§13 ТЗ).
pub fn list_path_is_safe(path: &str) -> bool {
    if path.is_empty() || std::path::Path::new(path).is_absolute() {
        return false;
    }
    !std::path::Path::new(path).components().any(|c| {
        matches!(
            c,
            std::path::Component::ParentDir | std::path::Component::RootDir
        )
    })
}

pub fn snapshot_path() -> &'static str {
    SNAPSHOT_PATH
}

#[cfg(test)]
#[path = "control_ext/tests.rs"]
mod tests;
