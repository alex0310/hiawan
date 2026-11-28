//! Sans-I/O-часть импорта профиля WireGuard/AmneziaWG в `spec.json`.
//!
//! Вся работа с файлами остаётся в `bin/glue.rs`; здесь только проверка прав,
//! сборка секции `outputs.<name>` и безопасное для логов резюме (без ключей).

use alloc::format;
use alloc::string::String;
use alloc::string::ToString;
use alloc::vec::Vec;
use hiawan_core::awg_conf::{parse, render, AwgConf, ConfError};
use hiawan_core::spec::valid_iface_name;
use serde_json::{json, Value};

pub const DEFAULT_IFACE: &str = "awg0";

/// `.conf` и `spec.json` содержат приватный ключ: доступны только владельцу.
pub fn require_private_mode(mode: u32) -> Result<(), String> {
    if mode & 0o077 != 0 {
        return Err(format!(
            "файл с ключом слишком открыт: {:04o} (ожидается 0600 или строже)",
            mode & 0o7777
        ));
    }
    Ok(())
}

fn json_error(e: serde_json::Error) -> String {
    format!("не удалось собрать секцию: {e}")
}

/// Готовая секция `outputs.<name>` из текста `.conf`.
pub fn section(text: &str, iface: &str) -> Result<Value, String> {
    let conf: AwgConf = parse(text).map_err(|e| e.to_string())?;
    let rendered = render(&conf, iface).map_err(|e: ConfError| e.to_string())?;
    serde_json::from_str(&rendered).map_err(json_error)
}

/// Вставляет секцию в spec, не допуская второго awg-output.
pub fn merge(spec: &mut Value, name: &str, section: &Value) -> Result<(), String> {
    if !valid_iface_name(name) {
        return Err(format!("некорректное имя output '{name}'"));
    }
    let root = spec
        .as_object_mut()
        .ok_or_else(|| "spec.json: корень должен быть объектом".to_string())?;
    let outputs = root
        .entry("outputs")
        .or_insert_with(|| json!({}))
        .as_object_mut()
        .ok_or_else(|| "spec.json: outputs должен быть объектом".to_string())?;
    for (existing_name, output) in outputs.iter() {
        let is_awg = output.get("plugin").and_then(Value::as_str) == Some("awg");
        if is_awg && existing_name != name {
            return Err(format!(
                "в spec.json уже есть awg-output '{existing_name}'; удалите его перед импортом"
            ));
        }
    }
    if let Some(previous) = outputs.get(name) {
        if previous.get("plugin").and_then(Value::as_str) != Some("awg") {
            return Err(format!(
                "output '{name}' уже существует и не является awg; выберите другое имя"
            ));
        }
    }
    outputs.insert(name.to_string(), section.clone());
    Ok(())
}

/// Резюме без секретов: в логи/терминал попадают только имена и счётчики.
pub fn summary(name: &str, section: &Value) -> String {
    let driver = section
        .get("driver")
        .and_then(Value::as_str)
        .unwrap_or("unknown");
    let count = |key: &str| {
        section
            .get(key)
            .and_then(Value::as_array)
            .map_or(0, Vec::len)
    };
    format!(
        "импортирован output '{name}': driver={driver}, address={}, dns={} (ключи не выводятся)",
        count("address"),
        count("dns")
    )
}

#[cfg(test)]
#[path = "awg_import/tests.rs"]
mod tests;
