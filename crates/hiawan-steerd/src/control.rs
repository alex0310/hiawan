//! Control-plane демона (§26): минимальный JSON-RPC 2.0 поверх UDS
//! `/run/hiawan/ctl.sock`. Методы: `get_logs` (кольцевой буфер в памяти) и
//! `status`. Парсер/рендерер чистые — всё системное остаётся в `main.rs`.
//! Никакого HTTP/TLS, никакого парсера «на все случаи»: один кадр = одна строка.

use crate::catalog::PLUGIN_NAMES;
use crate::control_ext::ExtendedRequest;
use hiawan_core::logbuf::{LogLevel, LogRing};
use serde_json::{json, Value};
use std::fmt;
use std::io::Read;
use std::string::String;
use std::vec::Vec;

/// 64 КБ: spec.json с длинным AmneziaWG I1 (до 4096 hex-байт на параметр,
/// до пяти параметров) иначе не проходит через `spec.set` текстом.
pub const MAX_CONTROL_FRAME: usize = 64 * 1024;
pub const DEFAULT_MIN_LEVEL: u8 = 2;
pub const DEFAULT_LOG_LIMIT: usize = 100;
pub const MAX_LOG_LIMIT: usize = 1000;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ControlRequest {
    GetLogs {
        min_level: u8,
        limit: usize,
    },
    Status,
    Apply {
        spec: Option<String>,
    },
    /// Обязательная проверка подписанного плагина при установке (§8 ТЗ).
    /// Пакет уже распакован менеджером пакетов: метод проверяет именно
    /// установленные файлы и не принимает путей от клиента.
    PluginInstall {
        name: String,
    },
    /// Поднять/опустить WARP-туннель через демона (без секретов в RPC).
    WarpUp,
    WarpDown,
    /// Методы §6 ТЗ, реализованные и покрытые в `control_ext`.
    Extended(ExtendedRequest),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ControlError {
    TooLong(usize),
    BadJson,
    BadMethod,
    BadParams,
}

impl fmt::Display for ControlError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            ControlError::TooLong(n) => write!(f, "кадр управления слишком большой: {n} байт"),
            ControlError::BadJson => write!(f, "некорректный JSON-RPC"),
            ControlError::BadMethod => write!(f, "неизвестный или отсутствующий метод"),
            ControlError::BadParams => write!(f, "некорректные параметры метода"),
        }
    }
}

impl std::error::Error for ControlError {}

fn u64_field(v: &Value, key: &str) -> Option<u64> {
    v.get("params")?.get(key)?.as_u64()
}

fn str_field<'a>(v: &'a Value, key: &str) -> Option<&'a str> {
    v.get("params")?.get(key)?.as_str()
}

/// Прочитать одну строку, не дочитывая тело сверх `limit` байт (§6/§13 ТЗ).
/// При превышении лимита сокет не читается дальше: вызывающий обязан закрыть
/// соединение. Символ перевода строки в длину кадра не входит.
pub fn read_bounded_line<R: Read>(
    reader: &mut R,
    limit: usize,
) -> Result<Option<String>, ControlError> {
    let mut buf = Vec::with_capacity(limit.min(128));
    let mut byte = [0u8; 1];
    loop {
        let left = limit.saturating_add(1).saturating_sub(buf.len());
        if left == 0 {
            return Err(ControlError::TooLong(buf.len()));
        }
        let n = reader.read(&mut byte).map_err(|_| ControlError::BadJson)?;
        if n == 0 {
            if buf.is_empty() {
                return Ok(None);
            }
            return String::from_utf8(buf)
                .map(Some)
                .map_err(|_| ControlError::BadJson);
        }
        if byte[0] == b'\n' {
            return String::from_utf8(buf)
                .map(Some)
                .map_err(|_| ControlError::BadJson);
        }
        buf.push(byte[0]);
        if buf.len() > limit {
            return Err(ControlError::TooLong(buf.len()));
        }
    }
}

/// Разбор одного кадра. Пустой/слишком длинный кадр — ошибка, не «OK».
pub fn parse_request(line: &str) -> Result<ControlRequest, ControlError> {
    if line.len() > MAX_CONTROL_FRAME {
        return Err(ControlError::TooLong(line.len()));
    }
    let v: Value = serde_json::from_str(line).map_err(|_| ControlError::BadJson)?;
    let method = v
        .get("method")
        .and_then(Value::as_str)
        .ok_or(ControlError::BadMethod)?;
    match method {
        "get_logs" => {
            let min_level = u64_field(&v, "min_level").unwrap_or(DEFAULT_MIN_LEVEL as u64);
            let limit = u64_field(&v, "limit").unwrap_or(DEFAULT_LOG_LIMIT as u64);
            if min_level > 3 || limit == 0 || limit > MAX_LOG_LIMIT as u64 {
                return Err(ControlError::BadParams);
            }
            Ok(ControlRequest::GetLogs {
                min_level: min_level as u8,
                limit: limit as usize,
            })
        }
        "status" => Ok(ControlRequest::Status),
        "apply" => Ok(ControlRequest::Apply {
            spec: crate::control_ext::spec_param(&v),
        }),
        "plugin.install" => {
            let name = str_field(&v, "name").ok_or(ControlError::BadParams)?;
            if !PLUGIN_NAMES.contains(&name) {
                return Err(ControlError::BadParams);
            }
            Ok(ControlRequest::PluginInstall {
                name: name.to_string(),
            })
        }
        "warp.up" => Ok(ControlRequest::WarpUp),
        "warp.down" => Ok(ControlRequest::WarpDown),
        _ => match crate::control_ext::parse_request(&v) {
            Some(req) => Ok(ControlRequest::Extended(req)),
            None => Err(ControlError::BadMethod),
        },
    }
}

/// Смещение между CLOCK_REALTIME и CLOCK_MONOTONIC: ring хранит uptime,
/// а UI/LuCI показывает `new Date(ts_ms)` (Unix epoch), отсюда 1970-01-*.
pub fn log_epoch_offset_ms() -> i64 {
    let mut rt: libc::timespec = unsafe { std::mem::zeroed() };
    let mut mt: libc::timespec = unsafe { std::mem::zeroed() };
    unsafe {
        libc::clock_gettime(libc::CLOCK_REALTIME, &mut rt);
        libc::clock_gettime(libc::CLOCK_MONOTONIC, &mut mt);
    }
    // time_t — i32 на 32-bit (mipsel_24kc), i64 на 64-bit: считаем в i128,
    // чтобы не ловить ни переполнение, ни useless_conversion на разных arch.
    ((i128::from(rt.tv_sec) - i128::from(mt.tv_sec)) * 1000
        + i128::from(rt.tv_nsec - mt.tv_nsec) / 1_000_000) as i64
}

/// Монотонные мс ring → Unix epoch мс для отображения.
pub fn wall_ts(mono_ms: u64, offset_ms: i64) -> u64 {
    i64::try_from(mono_ms)
        .unwrap_or(i64::MAX)
        .saturating_add(offset_ms)
        .max(0) as u64
}

pub fn render_logs_response(ring: &LogRing, min_level: u8, limit: usize) -> String {
    render_logs_response_wall(ring, min_level, limit, 0)
}

pub fn render_logs_response_wall(
    ring: &LogRing,
    min_level: u8,
    limit: usize,
    offset_ms: i64,
) -> String {
    let level = LogLevel::from_u8(min_level).unwrap_or(LogLevel::Info);
    let entries: Vec<Value> = ring
        .get_logs(level, limit)
        .iter()
        .map(|e: &hiawan_core::logbuf::LogEntry| {
            json!({
                "level": e.level.as_str(),
                "ts_ms": wall_ts(e.now_ms, offset_ms),
                "message": e.message,
            })
        })
        .collect();
    json!({
        "jsonrpc": "2.0",
        "id": 1,
        "result": {
            "entries": entries,
            "dropped": ring.dropped(),
            "buffered": ring.len(),
        }
    })
    .to_string()
}

/// Наблюдаемое состояние одного резидентного плагина.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PluginStatusView {
    pub name: String,
    pub state: String,
    pub pid: Option<i32>,
    pub generation: u32,
    pub failures: u32,
    pub rss_kb: Option<u64>,
    pub ready: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct FptnStatusView {
    pub phase: String,
    pub tun: Option<String>,
    /// Детали FPTN пока не приходят по JSON-RPC из плагина; значения 0 — cheстно.
    pub active_tunnels: u64,
    pub reconnects: u64,
    pub rtt_ms: u64,
    pub probe_rtt_ms: u64,
    pub keepalive_pings: u64,
    pub bytes_rx: u64,
    pub bytes_tx: u64,
    pub yaff_errors: u64,
    pub pool_slots: u64,
    pub tunnel_lifetime_seconds: u64,
}

#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct WarpStatusView {
    pub enabled: bool,
    pub transport: String,
    pub config: String,
    pub state: String,
    pub error: String,
    pub updated_ms: u64,
}

fn render_plugin_views(plugins: &[PluginStatusView]) -> Vec<Value> {
    plugins
        .iter()
        .map(|p| {
            json!({
                "name": p.name,
                "state": p.state,
                "pid": p.pid,
                "generation": p.generation,
                "failures": p.failures,
                "rss_kb": p.rss_kb,
                "ready": p.ready,
            })
        })
        .collect()
}

/// Все данные для `status` в одном значении: не разрастаем сигнатуру
/// `render_status_response` (clippy::too_many_arguments без подавления).
#[derive(Debug, Clone)]
pub struct StatusView<'a> {
    pub genl_ready: bool,
    pub dns_cache_len: usize,
    pub metrics_listen: &'a str,
    pub log_dropped: u64,
    pub generation: Option<u32>,
    pub degraded: bool,
    pub plugins: &'a [PluginStatusView],
    pub fptn: &'a FptnStatusView,
    pub warp: &'a WarpStatusView,
}

pub fn render_status_response(v: &StatusView<'_>) -> String {
    json!({
        "jsonrpc": "2.0",
        "id": 1,
        "result": {
            "version": env!("CARGO_PKG_VERSION"),
            "genl_ready": v.genl_ready,
            "dns_cache_entries": v.dns_cache_len,
            "metrics_listen": v.metrics_listen,
            "logs_dropped": v.log_dropped,
            "generation": v.generation,
            "degraded": v.degraded,
            "plugins": render_plugin_views(v.plugins),
            "fptn": { "phase": v.fptn.phase, "tun": v.fptn.tun },
            "warp": {
                "enabled": v.warp.enabled,
                "transport": v.warp.transport,
                "config": v.warp.config,
                "state": v.warp.state,
                "error": v.warp.error,
                "updated_ms": v.warp.updated_ms,
            },
        }
    })
    .to_string()
}

/// Метрики состояния управляемых процессов. В метрики не попадают ключи,
/// токены и пути профилей — только имя плагина из `plugins.allow`.
pub fn render_runtime_metrics(
    plugins: &[PluginStatusView],
    fptn: &FptnStatusView,
    warp: &WarpStatusView,
    budget: &RssBudgetView,
    signature_failures: u64,
) -> String {
    fn label(s: &str) -> String {
        s.chars()
            .map(|c| {
                if c.is_ascii_alphanumeric() || c == '_' || c == '-' || c == '.' {
                    c
                } else {
                    '_'
                }
            })
            .take(64)
            .collect()
    }
    let mut out = String::from(
        "# TYPE hiawan_plugin_running gauge\n# TYPE hiawan_plugin_ready gauge\n# TYPE hiawan_plugin_failures gauge\n",
    );
    for p in plugins {
        let name = label(&p.name);
        let running = if p.state == "running" { 1 } else { 0 };
        let ready = if p.ready { 1 } else { 0 };
        out.push_str(&format!(
            "hiawan_plugin_running{{name=\"{name}\"}} {running}\n"
        ));
        out.push_str(&format!("hiawan_plugin_ready{{name=\"{name}\"}} {ready}\n"));
        out.push_str(&format!(
            "hiawan_plugin_failures{{name=\"{name}\"}} {}\n",
            p.failures
        ));
    }
    let fptn_running = if fptn.phase == "running" { 1 } else { 0 };
    out.push_str(&format!(
        "# TYPE hiawan_fptn_running gauge\nhiawan_fptn_running {fptn_running}\n"
    ));
    let warp_enabled = if warp.enabled { 1 } else { 0 };
    let warp_up = if warp.state == "up" { 1 } else { 0 };
    out.push_str(&format!(
        "# TYPE hiawan_warp_enabled gauge\nhiawan_warp_enabled {warp_enabled}\n# TYPE hiawan_warp_up gauge\nhiawan_warp_up {warp_up}\n"
    ));
    out.push_str(&format!(
        "# TYPE hiawan_total_rss_bytes gauge\nhiawan_total_rss_bytes {}\n\
         # TYPE hiawan_rss_budget_bytes gauge\nhiawan_rss_budget_bytes {}\n\
         # TYPE hiawan_rss_budget_rejections_total counter\nhiawan_rss_budget_rejections_total {}\n",
        budget.total_bytes, budget.limit_bytes, budget.rejections
    ));
    out.push_str(&format!(
        "# TYPE hiawan_signature_failures_total counter\nhiawan_signature_failures_total {signature_failures}\n"
    ));
    out
}

/// Значения общего RSS-бюджета для метрик (§1/§9 ТЗ).
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct RssBudgetView {
    pub total_bytes: u64,
    pub limit_bytes: u64,
    pub rejections: u64,
}

/// Ответ на `warp.up`/`warp.down`.
pub fn render_warp_response(ok: bool, state: &str, message: &str) -> String {
    json!({
        "jsonrpc": "2.0",
        "id": 1,
        "result": { "ok": ok, "state": state, "message": message }
    })
    .to_string()
}

/// Результат применения спеки/плана (JSON-RPC `apply`).
/// `ok=false` означает отказ валидации/компиляции или отсутствие спеки;
/// деградация плагинов отражается в `degraded`/`message`, но `ok` остаётся true
/// если план принят и состояние не откатывалось.
pub fn render_apply_response(
    ok: bool,
    generation: Option<u32>,
    degraded: bool,
    message: &str,
) -> String {
    json!({
        "jsonrpc": "2.0",
        "id": 1,
        "result": {
            "ok": ok,
            "generation": generation,
            "degraded": degraded,
            "message": message,
        }
    })
    .to_string()
}

/// Ответ `plugin.install`: тот же контракт, что `apply`, но без generation.
pub fn render_plugin_install_response(ok: bool, message: &str) -> String {
    json!({
        "jsonrpc": "2.0",
        "id": 1,
        "result": {
            "ok": ok,
            "message": message,
        }
    })
    .to_string()
}

pub fn render_error(err: ControlError) -> String {
    json!({
        "jsonrpc": "2.0",
        "id": 1,
        "error": { "code": -32600, "message": err.to_string() }
    })
    .to_string()
}

#[cfg(test)]
mod tests;
