//! Строгий разбор спеки: синтаксис (serde_json) + семантика (ссылки, имена,
//! допустимость полей). Одна ответственность — превратить текст в валидный `Spec`.

use crate::model::{Name, Output, OutputKind, Spec, AWG_FIELDS};
use alloc::format;
use alloc::string::{String, ToString};
use alloc::vec::Vec;
use core::fmt;

/// Отказ всегда несёт позицию `файл:строка:столбец` и текст на русском.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SpecError {
    pub line: usize,
    pub column: usize,
    pub message: String,
}

impl SpecError {
    pub fn new(line: usize, column: usize, message: impl Into<String>) -> Self {
        SpecError {
            line,
            column,
            message: message.into(),
        }
    }
}

impl fmt::Display for SpecError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "spec:{}:{}: {}", self.line, self.column, self.message)
    }
}

/// Позиция первого вхождения `"key"` в исходном тексте (для семантических
/// отказов, у которых serde не отдаёт line/column).
pub fn position_of(input: &str, key: &str) -> (usize, usize) {
    let needle = format!("\"{}\"", key);
    let at = input.find(&needle).unwrap_or(0);
    let before = &input[..at];
    let line = before.bytes().filter(|b| *b == b'\n').count() + 1;
    let column = before
        .rsplit('\n')
        .next()
        .map(|s| s.chars().count() + 1)
        .unwrap_or(1);
    (line, column)
}

/// Имя: латиница/цифры/`_ - .`, ≤31 байта, не начинается с `-`, не `.`/`..`.
pub fn valid_name(name: &str) -> bool {
    if name.is_empty() || name.len() > 31 {
        return false;
    }
    if name.starts_with('-') || name == "." || name == ".." {
        return false;
    }
    name.bytes()
        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-' | b'.'))
}

pub fn parse_spec(input: &str) -> Result<Spec, SpecError> {
    let spec: Spec = serde_json::from_str(input).map_err(|e| SpecError {
        line: e.line(),
        column: e.column(),
        message: e.to_string(),
    })?;
    validate_shape(input, &spec)?;
    Ok(spec)
}

fn semantic(input: &str, key: &str, message: impl Into<String>) -> SpecError {
    let (line, column) = position_of(input, key);
    SpecError::new(line, column, message)
}

fn validate_shape(input: &str, spec: &Spec) -> Result<(), SpecError> {
    if spec.version != 2 {
        return Err(semantic(
            input,
            "version",
            format!("ожидается version: 2, получено {}", spec.version),
        ));
    }
    if spec.lan.devices.is_empty() {
        return Err(semantic(input, "lan", "lan.devices не может быть пустым"));
    }
    for name in spec.clients.keys() {
        check_name(input, name, "clients")?;
    }
    for name in spec.lists.keys() {
        check_name(input, name, "lists")?;
    }
    for name in spec.outputs.keys() {
        check_name(input, name, "outputs")?;
    }
    for (name, output) in &spec.outputs {
        check_output(input, name, output, spec)?;
    }
    let mut fptn_outputs = spec
        .outputs
        .iter()
        .filter(|(_, o)| o.kind == OutputKind::Plugin && o.plugin.as_deref() == Some("fptn"));
    let first_fptn = fptn_outputs.next();
    if let Some((second_name, _)) = fptn_outputs.next() {
        let first_name = first_fptn.map(|(n, _)| n.as_str()).unwrap_or("");
        return Err(semantic(
            input,
            "plugin",
            format!("поддерживается только один fptn-output: '{first_name}' и '{second_name}'"),
        ));
    }
    let mut awg_outputs = spec
        .outputs
        .iter()
        .filter(|(_, o)| o.kind == OutputKind::Plugin && o.plugin.as_deref() == Some("awg"));
    let first_awg = awg_outputs.next();
    if let Some((second_name, _)) = awg_outputs.next() {
        let first_name = first_awg.map(|(n, _)| n.as_str()).unwrap_or("");
        return Err(semantic(
            input,
            "plugin",
            format!("поддерживается только один awg-output: '{first_name}' и '{second_name}'"),
        ));
    }
    if let Some(masque) = &spec.masque {
        if let Some(config) = &masque.config {
            if config.is_empty() || config.contains('\0') {
                return Err(semantic(
                    input,
                    "config",
                    "masque.config: путь к профилю не может быть пустым",
                ));
            }
        }
    }
    for (index, rule) in spec.rules.iter().enumerate() {
        check_name(input, &rule.name, "rules")?;
        if !spec.outputs.contains_key(&rule.out) {
            return Err(semantic(
                input,
                "out",
                format!("rule #{}: выход '{}' не существует", index + 1, rule.out),
            ));
        }
        if let Some(client) = &rule.client {
            if !client.is_empty() && !spec.clients.contains_key(client) {
                return Err(semantic(
                    input,
                    "for",
                    format!("rule #{}: клиент '{}' не существует", index + 1, client),
                ));
            }
        }
        if let Some(to) = &rule.to {
            for item in to.items() {
                if !spec.lists.contains_key(item) && item != "all" {
                    return Err(semantic(
                        input,
                        "to",
                        format!("rule #{}: список '{}' не существует", index + 1, item),
                    ));
                }
            }
        }
    }
    Ok(())
}

fn check_name(input: &str, name: &str, section: &str) -> Result<(), SpecError> {
    if !valid_name(name) {
        return Err(semantic(
            input,
            name,
            format!("{}: недопустимое имя '{}'", section, name),
        ));
    }
    Ok(())
}

/// Ключ WireGuard: 32 байта standard base64 (44 символа, `=` в конце).
pub fn valid_wg_key(key: &str) -> bool {
    let b = key.as_bytes();
    if b.len() != 44 || b[43] != b'=' {
        return false;
    }
    let alphabet = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    if !b[..43].iter().all(|c| alphabet.contains(c)) {
        return false;
    }
    // 43-й символ кодирует младшие 2 бита 32-го байта: мусорные биты дают
    // неканоничный ключ, который отвергнет и `plugins/awg`.
    let last = alphabet.iter().position(|c| *c == b[42]).unwrap_or(64);
    last % 4 == 0
}

/// Имя сетевого интерфейса ядра: ≤15 символов, без пробелов и спецсимволов.
pub fn valid_iface_name(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= 15
        && name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'.' | b'-'))
}

fn check_awg_output(input: &str, name: &Name, output: &Output) -> Result<(), SpecError> {
    for (key, present) in [
        ("iface", output.iface.is_some()),
        ("driver", output.driver.is_some()),
        ("private_key", output.private_key.is_some()),
        ("peer_public_key", output.peer_public_key.is_some()),
        ("endpoint", output.endpoint.is_some()),
        ("mtu", output.mtu.is_some()),
    ] {
        if !present {
            return Err(semantic(
                input,
                key,
                format!("output '{name}': awg требует '{key}'"),
            ));
        }
    }
    for (key, list) in [
        ("address", &output.address),
        ("allowed_ips", &output.allowed_ips),
        ("dns", &output.dns),
    ] {
        if list.is_empty() {
            return Err(semantic(
                input,
                key,
                format!("output '{name}': awg требует непустой '{key}'"),
            ));
        }
    }
    let driver = output.driver.as_deref().unwrap_or("");
    if driver != "amneziawg" && driver != "wireguard" {
        return Err(semantic(
            input,
            "driver",
            format!("output '{name}': awg driver должен быть amneziawg или wireguard"),
        ));
    }
    let iface = output.iface.as_deref().unwrap_or("");
    if !valid_iface_name(iface) {
        return Err(semantic(
            input,
            "iface",
            format!("output '{name}': некорректное имя интерфейса '{iface}'"),
        ));
    }
    for (key, value) in [
        ("private_key", output.private_key.as_deref()),
        ("peer_public_key", output.peer_public_key.as_deref()),
    ] {
        if !value.is_some_and(valid_wg_key) {
            return Err(semantic(
                input,
                key,
                format!("output '{name}': '{key}' должен быть 32-байтовым base64-ключом"),
            ));
        }
    }
    if output.endpoint.as_deref().unwrap_or("").is_empty() {
        return Err(semantic(
            input,
            "endpoint",
            format!("output '{name}': endpoint не может быть пустым"),
        ));
    }
    let mtu = output.mtu.unwrap_or(0);
    if !(1280..=1500).contains(&mtu) {
        return Err(semantic(
            input,
            "mtu",
            format!("output '{name}': awg mtu должен быть 1280..1500"),
        ));
    }
    for (key, value) in [
        ("listen_port", output.listen_port),
        ("persistent_keepalive", output.persistent_keepalive),
    ] {
        if value.is_some_and(|v| v == 0 && key == "listen_port") {
            return Err(semantic(
                input,
                key,
                format!("output '{name}': '{key}' должен быть 1..65535"),
            ));
        }
    }
    for (key, value) in [
        ("jc", output.jc),
        ("jmin", output.jmin),
        ("jmax", output.jmax),
        ("s1", output.s1),
        ("s2", output.s2),
    ] {
        if value.is_some_and(|v| v > 65535) {
            return Err(semantic(
                input,
                key,
                format!("output '{name}': '{key}' должен быть 0..65535"),
            ));
        }
    }
    if driver == "wireguard" {
        for field in AWG_FIELDS {
            if matches!(
                *field,
                "jc" | "jmin" | "jmax" | "s1" | "s2" | "h1" | "h2" | "h3" | "h4"
            ) && output.awg_field_present(field)
            {
                return Err(semantic(
                    input,
                    "driver",
                    format!("output '{name}': wireguard не поддерживает обфускацию ({field})"),
                ));
            }
        }
    }
    Ok(())
}

fn check_output(input: &str, name: &Name, output: &Output, spec: &Spec) -> Result<(), SpecError> {
    if let Some(field) = output.unexpected_fields().into_iter().next() {
        return Err(semantic(
            input,
            field,
            format!(
                "output '{}': ключ '{}' не допустим для kind='{:?}'",
                name, field, output.kind
            ),
        ));
    }
    match output.kind {
        OutputKind::Interface => {
            if output.device.is_none() {
                return Err(semantic(
                    input,
                    "kind",
                    format!("output '{}': interface требует device", name),
                ));
            }
        }
        OutputKind::Plugin => {
            let plugin = output.plugin.as_deref().ok_or_else(|| {
                semantic(
                    input,
                    "kind",
                    format!("output '{}': plugin требует plugin", name),
                )
            })?;
            if let Some(allowed) = &spec.plugins {
                if !allowed.allow.iter().any(|p| p == plugin) {
                    return Err(semantic(
                        input,
                        "plugin",
                        format!("output '{}': плагин '{}' не в plugins.allow", name, plugin),
                    ));
                }
            }
            if plugin == "fptn" && output.access_token.is_none() {
                return Err(semantic(
                    input,
                    "plugin",
                    format!("output '{}': FPTN требует access_token", name),
                ));
            }
            if plugin == "awg" {
                check_awg_output(input, name, output)?;
            } else if let Some(field) = output.awg_fields_present().into_iter().next() {
                return Err(semantic(
                    input,
                    field,
                    format!(
                        "output '{}': ключ '{field}' предназначен только для plugin=awg",
                        name
                    ),
                ));
            }
        }
        OutputKind::Group => {
            if output.pick.is_none() {
                return Err(semantic(
                    input,
                    "kind",
                    format!("output '{}': group требует pick", name),
                ));
            }
            if output.members.is_empty() {
                return Err(semantic(
                    input,
                    "kind",
                    format!("output '{}': group требует непустые members", name),
                ));
            }
            for member in &output.members {
                if !spec.outputs.contains_key(member) {
                    return Err(semantic(
                        input,
                        "members",
                        format!("output '{}': участник '{}' не существует", name, member),
                    ));
                }
            }
            if let Some(default) = &output.default {
                if !output.members.contains(default) {
                    return Err(semantic(
                        input,
                        "default",
                        format!("output '{}': default нет в members", name),
                    ));
                }
            }
        }
        OutputKind::Direct => {}
    }
    if let Some(over) = &output.over {
        if !spec.outputs.contains_key(over) {
            return Err(semantic(
                input,
                "over",
                format!("output '{}': over '{}' не существует", name, over),
            ));
        }
    }
    Ok(())
}

/// Список имён, на которые ссылается выход (нужен `compile.rs` для проверки
/// циклов). Отдельная функция, чтобы её можно было покрыть тестом.
pub fn referenced_outputs(output: &Output) -> Vec<&str> {
    let mut result: Vec<&str> = output.members.iter().map(|s| s.as_str()).collect();
    if let Some(over) = &output.over {
        result.push(over.as_str());
    }
    result
}

pub mod schema;

#[cfg(test)]
mod tests;
