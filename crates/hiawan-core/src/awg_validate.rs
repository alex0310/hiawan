//! Семантическая валидация awg-output (`kind=plugin, plugin=awg`).
//!
//! Вынесена из `spec.rs`, чтобы файл оставался меньше лимита в 500 строк и
//! чтобы все AWG 3.0/3.1-ограничения жили в одном месте. Никаких syscall'ов.

use crate::awg_range;
use crate::model::{Name, Output, AWG_FIELDS};
use crate::spec::{semantic, valid_iface_name, valid_wg_key, SpecError};
use alloc::format;

/// Поля, одинаково допустимые для `wireguard` и `amneziawg`.
const SHARED_FIELDS: &[&str] = &[
    "iface",
    "driver",
    "address",
    "allowed_ips",
    "dns",
    "mtu",
    "listen_port",
    "fwmark",
    "table",
    "persistent_keepalive",
];

/// upstream `validateAwgBoolean`: `on`/`off` (без учёта регистра) или число.
fn valid_bool(s: &str) -> bool {
    let lower = s.to_ascii_lowercase();
    lower == "on"
        || lower == "off"
        || (!lower.is_empty() && lower.bytes().all(|b| b.is_ascii_digit()))
}

pub fn check_awg_output(input: &str, name: &Name, output: &Output) -> Result<(), SpecError> {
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
        (
            "header_protection_key",
            output.header_protection_key.as_deref(),
        ),
    ] {
        if value.is_some_and(|v| !valid_wg_key(v)) {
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
    if output.listen_port == Some(0) {
        return Err(semantic(
            input,
            "listen_port",
            format!("output '{name}': listen_port должен быть 1..65535"),
        ));
    }
    for (key, value) in [
        ("jc", output.jc),
        ("jmin", output.jmin),
        ("jmax", output.jmax),
        ("s1", output.s1),
        ("s2", output.s2),
        ("s3", output.s3),
        ("s4", output.s4),
    ] {
        if value.is_some_and(|v| v > 65535) {
            return Err(semantic(
                input,
                key,
                format!("output '{name}': '{key}' должен быть 0..65535"),
            ));
        }
    }
    if let (Some(lo), Some(hi)) = (output.jmin, output.jmax) {
        if lo > hi {
            return Err(semantic(
                input,
                "jmin",
                format!("output '{name}': jmin не должен превышать jmax"),
            ));
        }
    }
    if let Some(value) = output.persistent_keepalive.as_deref() {
        if !awg_range::valid_keepalive(value, 65535) {
            return Err(semantic(
                input,
                "persistent_keepalive",
                format!("output '{name}': 'persistent_keepalive' должен быть числом, range 0..65535 или 'off'"),
            ));
        }
    }
    // Все 16-битные/range-поля AWG 3.x и H1..H4 (32-битные range).
    for (key, value, max) in [
        ("h1", output.h1.as_deref(), u64::from(u32::MAX)),
        ("h2", output.h2.as_deref(), u64::from(u32::MAX)),
        ("h3", output.h3.as_deref(), u64::from(u32::MAX)),
        ("h4", output.h4.as_deref(), u64::from(u32::MAX)),
        (
            "content_padding_addition",
            output.content_padding_addition.as_deref(),
            65535,
        ),
        (
            "rekey_after_time",
            output.rekey_after_time.as_deref(),
            65535,
        ),
        ("rekey_timeout", output.rekey_timeout.as_deref(), 65535),
        (
            "reject_after_time",
            output.reject_after_time.as_deref(),
            65535,
        ),
        (
            "keepalive_timeout",
            output.keepalive_timeout.as_deref(),
            65535,
        ),
        (
            "max_handshake_attempts",
            output.max_handshake_attempts.as_deref(),
            65535,
        ),
    ] {
        if let Some(value) = value {
            if !awg_range::valid(value, max) {
                return Err(semantic(
                    input,
                    key,
                    format!("output '{name}': '{key}' должен быть числом или range 0..{max}"),
                ));
            }
        }
    }
    for (key, value) in [
        ("random_trailers", output.random_trailers.as_deref()),
        ("disable_cookies", output.disable_cookies.as_deref()),
    ] {
        if value.is_some_and(|v| !valid_bool(v)) {
            return Err(semantic(
                input,
                key,
                format!("output '{name}': '{key}' должен быть 'on' или 'off'"),
            ));
        }
    }
    for (key, value) in [
        ("i1", output.i1.as_deref()),
        ("i2", output.i2.as_deref()),
        ("i3", output.i3.as_deref()),
        ("i4", output.i4.as_deref()),
        ("i5", output.i5.as_deref()),
    ] {
        if let Some(value) = value {
            let padding = value
                .strip_prefix("<b 0x")
                .and_then(|v| v.strip_suffix('>'));
            let ok = value.len() <= 4096
                && match padding {
                    Some(hex) => !hex.is_empty() && hex.bytes().all(|b| b.is_ascii_hexdigit()),
                    None => false,
                };
            if !ok {
                return Err(semantic(
                    input,
                    key,
                    format!("output '{name}': '{key}' должен быть '<b 0x…>' до 4096 байт"),
                ));
            }
        }
    }
    // H1..H4 не должны пересекаться; отсутствующие значения равны стандартным
    // 1, 2, 3, 4 — иначе неявный range перекроет явный.
    let headers = [
        output.h1.as_deref(),
        output.h2.as_deref(),
        output.h3.as_deref(),
        output.h4.as_deref(),
    ];
    let defaults = ["1", "2", "3", "4"];
    let names = ["H1", "H2", "H3", "H4"];
    for i in 0..headers.len() {
        for j in (i + 1)..headers.len() {
            let a = headers[i].unwrap_or(defaults[i]);
            let b = headers[j].unwrap_or(defaults[j]);
            if awg_range::overlaps(a, b) {
                return Err(semantic(
                    input,
                    names[i],
                    format!(
                        "output '{name}': диапазоны {} и {} пересекаются",
                        names[i], names[j]
                    ),
                ));
            }
        }
    }
    if output.header_protection_key.is_some() {
        for (key, value) in [
            ("S1", output.s1),
            ("S2", output.s2),
            ("S3", output.s3),
            ("S4", output.s4),
        ] {
            if !value.is_some_and(|v| v >= 12) {
                return Err(semantic(
                    input,
                    key,
                    format!("output '{name}': HeaderProtectionKey требует '{key}' ≥ 12"),
                ));
            }
        }
    }
    if driver == "wireguard" {
        for field in AWG_FIELDS {
            if SHARED_FIELDS.contains(field) {
                continue;
            }
            if output.awg_field_present(field) {
                return Err(semantic(
                    input,
                    "driver",
                    format!("output '{name}': wireguard не поддерживает обфускацию ({field})"),
                ));
            }
        }
        if output
            .persistent_keepalive
            .as_deref()
            .is_some_and(|v| v.contains('-'))
        {
            return Err(semantic(
                input,
                "persistent_keepalive",
                format!("output '{name}': wireguard не поддерживает range keepalive"),
            ));
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests;
