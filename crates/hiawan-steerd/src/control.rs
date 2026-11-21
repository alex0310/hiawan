//! Control-plane демона (§26): минимальный JSON-RPC 2.0 поверх UDS
//! `/run/hiawan/ctl.sock`. Методы: `get_logs` (кольцевой буфер в памяти) и
//! `status`. Парсер/рендерер чистые — всё системное остаётся в `main.rs`.
//! Никакого HTTP/TLS, никакого парсера «на все случаи»: один кадр = одна строка.

use hiawan_core::logbuf::{LogLevel, LogRing};
use serde_json::{json, Value};
use std::fmt;
use std::string::String;
use std::vec::Vec;

pub const MAX_CONTROL_FRAME: usize = 4096;
pub const DEFAULT_MIN_LEVEL: u8 = 2;
pub const DEFAULT_LOG_LIMIT: usize = 100;
pub const MAX_LOG_LIMIT: usize = 1000;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ControlRequest {
    GetLogs { min_level: u8, limit: usize },
    Status,
    Apply,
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
        "apply" => Ok(ControlRequest::Apply),
        _ => Err(ControlError::BadMethod),
    }
}

pub fn render_logs_response(ring: &LogRing, min_level: u8, limit: usize) -> String {
    let level = LogLevel::from_u8(min_level).unwrap_or(LogLevel::Info);
    let entries: Vec<Value> = ring
        .get_logs(level, limit)
        .iter()
        .map(|e: &hiawan_core::logbuf::LogEntry| {
            json!({
                "level": e.level.as_str(),
                "ts_ms": e.now_ms,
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

pub fn render_status_response(
    genl_ready: bool,
    dns_cache_len: usize,
    metrics_listen: &str,
    log_dropped: u64,
) -> String {
    json!({
        "jsonrpc": "2.0",
        "id": 1,
        "result": {
            "version": env!("CARGO_PKG_VERSION"),
            "genl_ready": genl_ready,
            "dns_cache_entries": dns_cache_len,
            "metrics_listen": metrics_listen,
            "logs_dropped": log_dropped,
        }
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
