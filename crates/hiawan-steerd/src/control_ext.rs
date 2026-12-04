//! Расширенные методы control-plane по §6 ТЗ: `apply.dryRun`, `diag`, `explain`,
//! `plugin.list/remove`, `metrics`, `snapshot.*`, `rollback`, `shutdown`, `events`.
//!
//! Здесь только чистый разбор/рендеринг иbounded-данных: файлы, сигналы и
//! мутация состояния остаются в системной обвязке демона.
mod parse_ops;
mod render_lists;
mod render_ops;
use crate::catalog::PLUGIN_NAMES;
use crate::control::PluginStatusView;
use hiawan_core::hostlist::{self, MAX_LIST_BYTES};
use hiawan_core::logbuf::{LogLevel, LogRing};
pub use parse_ops::*;
pub use render_lists::*;
pub use render_ops::*;
use serde_json::{json, Value};
use std::string::{String, ToString};
use std::vec::Vec;
/// Снимок активной спеки живёт только в tmpfs (§1/§5.5 ТЗ).
pub const SNAPSHOT_PATH: &str = "/run/hiawan/spec.snapshot.json";
pub const DEFAULT_EVENT_LIMIT: usize = 32;
pub const MAX_EVENT_LIMIT: usize = 256;
pub const EVENT_PREFIX: &str = "event:";
/// Максимальный объём текста спки в кадре (§13: защита от злоупотреблений).
pub const MAX_SPEC_TEXT: usize = 1024 * 1024;
/// Маркер, которым `spec.get` закрывает чувствительные поля. `spec.set`
/// восстанавливает исходное значение, если видит его на том же месте.
pub const REDACTED: &str = "***REDACTED***";
/// Старый маркер принимается на запись для совместимости с уже открытыми UI.
pub const LEGACY_REDACTED: &str = "<redacted>";
/// Постоянные точки отката спеки (в дополнение к tmpfs-снимку).
pub const SNAPSHOT_DIR: &str = "/etc/hiawan/snapshots";
pub const MAX_SNAPSHOTS: usize = 5;
/// Ключи, значения которых не покидают ctl-сокет в открытом виде.
const SENSITIVE_KEYS: &[&str] = &[
    "access_token",
    "private_key",
    "peer_public_key",
    "preshared_key",
    "credential",
    "password",
    "license",
    "license_key",
    "secret",
    "token",
    "profile_json",
];
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ExtendedRequest {
    ApplyDryRun {
        spec: Option<String>,
    },
    Diag,
    Explain {
        query: String,
    },
    PluginList,
    PluginRemove {
        name: String,
    },
    Metrics,
    SnapshotSave,
    SnapshotRestore {
        name: Option<String>,
    },
    SnapshotList,
    Rollback,
    Shutdown,
    Events {
        limit: usize,
    },
    /// Чтение/валидация/запись спки и её схема — контракт для LuCI (JSON-only).
    SpecGet,
    SpecValidate {
        text: Option<String>,
        path: Option<String>,
    },
    SpecSet {
        text: Option<String>,
        path: Option<String>,
    },
    SpecApply {
        text: Option<String>,
        path: Option<String>,
    },
    SpecSchema,
    ListGet {
        name: String,
    },
    ListSave {
        name: String,
        content: Option<String>,
        path: Option<String>,
        apply: bool,
        target_out: Option<String>,
    },
    ListDelete {
        name: String,
    },
    TargetsList,
    ListFetchUrl {
        url: String,
    },
    AwgParseConf {
        text: Option<String>,
        path: Option<String>,
    },
    AwgImport {
        name: String,
        text: Option<String>,
        path: Option<String>,
        apply: bool,
    },
    Zapret2Install,
    Zapret2Remove,
    Zapret2Status,
    WarpProfileCreate,
    DnsTest {
        index: usize,
        address: Option<String>,
    },
    Zapret2ListFiles,
    Zapret2ListGet {
        name: String,
    },
    Zapret2ListSave {
        name: String,
        text: String,
    },
}
fn u64_param(v: &Value, key: &str) -> Option<u64> {
    let params = v.get("params")?;
    let value = params.get(key)?;
    value.as_u64()
}
fn bool_param(v: &Value, key: &str) -> bool {
    v.get("params")
        .and_then(|p| p.get(key))
        .and_then(|x| x.as_bool())
        .unwrap_or(false)
}
fn str_param<'a>(v: &'a Value, key: &str) -> Option<&'a str> {
    let params = v.get("params")?;
    let value = params.get(key)?;
    value.as_str()
}
pub(crate) fn text_param_key(v: &Value, key: &str) -> Option<String> {
    let text = str_param(v, key)?;
    if text.is_empty() || text.len() > MAX_SPEC_TEXT {
        return None;
    }
    Some(text.to_string())
}
fn spec_input(v: &Value) -> Option<(Option<String>, Option<String>)> {
    let text = text_param_key(v, "text");
    let path = spec_param(v);
    if text.is_none() && path.is_none() {
        return None;
    }
    Some((text, path))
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
    if let Some(req) = parse_ops::parse_zapret2_request(method, v) {
        return Some(req);
    }
    if let Some(req) = parse_ops::parse_dns_request(method, v) {
        return Some(req);
    }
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
        "snapshot.restore" => Some(ExtendedRequest::SnapshotRestore {
            name: str_param(v, "name").map(ToString::to_string),
        }),
        "snapshot.list" => Some(ExtendedRequest::SnapshotList),
        "rollback" => Some(ExtendedRequest::Rollback),
        "shutdown" => Some(ExtendedRequest::Shutdown),
        "list.get" => {
            let name = str_param(v, "name")?;
            hostlist::valid_list_name(name).then(|| ExtendedRequest::ListGet {
                name: name.to_string(),
            })
        }
        "list.save" => {
            let name = str_param(v, "name")?;
            if !hostlist::valid_list_name(name) {
                return None;
            }
            let content = str_param(v, "content")
                .filter(|s| !s.is_empty() && s.len() <= MAX_LIST_BYTES)
                .map(ToString::to_string);
            // Большой список передаём по пути к tmp-файлу: argv ограничен.
            let path = spec_param(v);
            if content.is_none() && path.is_none() {
                return None;
            }
            Some(ExtendedRequest::ListSave {
                name: name.to_string(),
                content,
                path,
                apply: bool_param(v, "apply"),
                target_out: str_param(v, "target_out")
                    .filter(|t| ["direct", "warp", "masque", "fptn", "zapret2"].contains(t))
                    .map(ToString::to_string),
            })
        }
        "list.delete" => {
            let name = str_param(v, "name")?;
            hostlist::valid_list_name(name).then(|| ExtendedRequest::ListDelete {
                name: name.to_string(),
            })
        }
        "targets.list" => Some(ExtendedRequest::TargetsList),
        "awg.parse_conf" => {
            let (text, path) = awg_input(v)?;
            Some(ExtendedRequest::AwgParseConf { text, path })
        }
        "awg.import" => {
            let (text, path) = awg_input(v)?;
            let name = str_param(v, "name").unwrap_or("awg0").to_string();
            if !hiawan_core::spec::valid_iface_name(&name) {
                return None;
            }
            Some(ExtendedRequest::AwgImport {
                name,
                text,
                path,
                apply: bool_param(v, "apply"),
            })
        }
        "list.fetch_url" => {
            let url = str_param(v, "url")?;
            if url.is_empty() || url.len() > 2048 || !url.starts_with("http") {
                return None;
            }
            Some(ExtendedRequest::ListFetchUrl {
                url: url.to_string(),
            })
        }
        "spec.get" => Some(ExtendedRequest::SpecGet),
        "spec.schema" => Some(ExtendedRequest::SpecSchema),
        "spec.validate" => {
            spec_input(v).map(|(text, path)| ExtendedRequest::SpecValidate { text, path })
        }
        "spec.set" => spec_input(v).map(|(text, path)| ExtendedRequest::SpecSet { text, path }),
        "spec.apply" => spec_input(v).map(|(text, path)| ExtendedRequest::SpecApply { text, path }),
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
    pub coexistence_conflict: bool,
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
            "coexistence_conflict": v.coexistence_conflict,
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
    if path.is_empty() {
        return false;
    }
    let p = std::path::Path::new(path);
    if p.is_absolute() {
        // Спека использует абсолютные пути внутри каталога списков; это
        // единственные абсолютные пути, которые мы читаем для explain/list.
        let text = p.to_string_lossy();
        return text.starts_with("/etc/hiawan/lists/") && !text.contains("..");
    }
    !p.components().any(|c| {
        matches!(
            c,
            std::path::Component::ParentDir | std::path::Component::RootDir
        )
    })
}
pub fn snapshot_path() -> &'static str {
    SNAPSHOT_PATH
}
/// Оба маркера означают «оставить текущий секрет».
pub fn is_redacted(s: &str) -> bool {
    s == REDACTED || s == LEGACY_REDACTED
}
/// Имя снапшота: только безопасные символы, без `..` и разделителей пути.
pub fn snapshot_name_is_safe(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= 64
        && !name.contains("..")
        && name
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || c == '_' || c == '-' || c == '.')
}
/// Рекурсивно заменяет значения чувствительных ключей маркером.
fn redact_value(v: &mut Value) {
    match v {
        Value::Object(map) => {
            for (k, val) in map.iter_mut() {
                if SENSITIVE_KEYS.contains(&k.as_str()) && val.is_string() {
                    *val = Value::String(REDACTED.to_string());
                } else {
                    redact_value(val);
                }
            }
        }
        Value::Array(items) => {
            for val in items.iter_mut() {
                redact_value(val);
            }
        }
        _ => {}
    }
}
pub fn redact_spec(text: &str) -> Result<String, String> {
    let mut v: Value = match serde_json::from_str(text) {
        Ok(v) => v,
        Err(e) => return Err(format!("bad json: {e}")),
    };
    redact_value(&mut v);
    match serde_json::to_string(&v) {
        Ok(s) => Ok(s),
        Err(e) => Err(format!("render: {e}")),
    }
}
/// Восстановить секреты из старой спки там, где клиент оставил `<redacted>`.
fn restore_secrets_in(old: &Value, new: &mut Value) {
    match (old, new) {
        (Value::Object(om), Value::Object(nm)) => {
            for (k, nv) in nm.iter_mut() {
                let Some(ov) = om.get(k) else { continue };
                if SENSITIVE_KEYS.contains(&k.as_str())
                    && matches!(nv, Value::String(s) if is_redacted(s))
                    && ov.is_string()
                {
                    *nv = ov.clone();
                } else {
                    restore_secrets_in(ov, nv);
                }
            }
        }
        (Value::Array(oa), Value::Array(na)) => {
            for (i, nv) in na.iter_mut().enumerate() {
                if let Some(ov) = oa.get(i) {
                    restore_secrets_in(ov, nv);
                }
            }
        }
        _ => {}
    }
}
pub fn restore_secrets(old: &str, new: &str) -> Result<String, String> {
    let ov: Value = serde_json::from_str(old).unwrap_or(Value::Null);
    let mut nv: Value = match serde_json::from_str(new) {
        Ok(v) => v,
        Err(e) => return Err(format!("bad json: {e}")),
    };
    restore_secrets_in(&ov, &mut nv);
    match serde_json::to_string(&nv) {
        Ok(s) => Ok(s),
        Err(e) => Err(format!("render: {e}")),
    }
}
pub fn render_spec_schema_response() -> String {
    json!({
        "jsonrpc":"2.0","id":1,
        "result":{"ok":true,"schema":serde_json::from_str::<Value>(hiawan_core::spec::schema::schema()).unwrap_or(Value::Null)}
    })
    .to_string()
}
#[cfg(test)]
#[path = "control_ext/tests.rs"]
mod tests;
#[cfg(test)]
#[path = "control_ext/tests_ext.rs"]
mod tests_ext;
