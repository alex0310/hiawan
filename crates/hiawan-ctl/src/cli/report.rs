//! Чистые форматтеры отчётов и разбор EMU-лога (вынесены из `cli.rs`).

use super::{CliError, UART_LOG};
use alloc::string::String;
use alloc::string::ToString;
#[cfg(any(test, feature = "std-io"))]
use alloc::vec::Vec;

/// Команды снятия туннеля WARP: делегируем в `warp::render_warp_down_commands`,
/// чтобы не дублировать логику очистки nft/ip rule/ключа.
#[cfg(any(test, feature = "std-io"))]
pub fn render_warp_down_commands() -> Vec<String> {
    crate::warp::render_warp_down_commands(None)
}

/// Имя профиля из имени файла `emu/profiles/<id>.json`.
pub fn profile_id_from_filename(name: &str) -> Option<String> {
    let stem = name.strip_suffix(".json")?;
    if stem.is_empty() || stem.contains('/') {
        return None;
    }
    Some(stem.to_string())
}

pub fn render_emu_list(profiles: &[String], json: bool) -> String {
    if json {
        serde_json::to_string(profiles).unwrap_or_default()
    } else {
        profiles.join("\n")
    }
}

pub fn render_emu_trace(text: &str, json: bool) -> String {
    if json {
        serde_json::json!({ "uart_log": UART_LOG, "text": text }).to_string()
    } else {
        text.to_string()
    }
}

/// Последняя JSON-строка в выводе `tools/emu-check.sh` (§26): structured report
/// в stdout, всё остальное — UART/console лог в stderr.
pub fn emu_report_line(output: &str) -> Option<&str> {
    output
        .lines()
        .rev()
        .find(|line| line.trim_start().starts_with('{') && line.contains("\"profile\""))
}

/// exit-code для CI из отчёта: 0 только при `ok == true` (запрет «skipped/OK»).
pub fn emu_exit_code(report_line: &str) -> Result<i32, CliError> {
    let v: serde_json::Value =
        serde_json::from_str(report_line).map_err(|_| CliError::EmuBadReport)?;
    let ok = v
        .get("ok")
        .and_then(serde_json::Value::as_bool)
        .ok_or(CliError::EmuBadReport)?;
    Ok(if ok { 0 } else { 1 })
}
