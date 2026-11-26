//! Поля и связи AWG 3.1 при разборе `.conf`.
//!
//! Здесь только чистые проверки: импортер не должен пропустить некорректный
//! range, несовместимый с `awg setconf`, или HeaderProtectionKey без S1..S4 ≥ 12.

use super::{AwgConf, ConfError};
use crate::awg_range;
use crate::spec::valid_wg_key;
use alloc::string::{String, ToString};

pub fn set_range(
    slot: &mut Option<String>,
    key: &'static str,
    value: &str,
    max: u64,
) -> Result<(), ConfError> {
    if slot.is_some() {
        return Err(ConfError::DuplicateKey(key.to_string()));
    }
    if !awg_range::valid(value, max) {
        return Err(ConfError::BadValue(key));
    }
    *slot = Some(value.to_string());
    Ok(())
}

/// `PersistentKeepalive`: число/диапазон либо `off` (выключено).
pub fn set_keepalive(
    slot: &mut Option<String>,
    key: &'static str,
    value: &str,
) -> Result<(), ConfError> {
    if slot.is_some() {
        return Err(ConfError::DuplicateKey(key.to_string()));
    }
    if !awg_range::valid_keepalive(value, 65535) {
        return Err(ConfError::BadValue(key));
    }
    let normalized = if value.eq_ignore_ascii_case("off") {
        "off"
    } else {
        value
    };
    *slot = Some(normalized.to_string());
    Ok(())
}

/// upstream AWG: `on`/`off` и любое неотрицательное число (0 = off).
pub fn set_bool(
    slot: &mut Option<String>,
    key: &'static str,
    value: &str,
) -> Result<(), ConfError> {
    if slot.is_some() {
        return Err(ConfError::DuplicateKey(key.to_string()));
    }
    let lower = value.to_ascii_lowercase();
    let normalized = if lower == "on" || lower.parse::<u64>().is_ok_and(|v| v > 0) {
        "on"
    } else if lower == "off" || lower == "0" {
        "off"
    } else {
        return Err(ConfError::BadValue(key));
    };
    *slot = Some(normalized.to_string());
    Ok(())
}

pub fn set_key(slot: &mut Option<String>, key: &'static str, value: &str) -> Result<(), ConfError> {
    if slot.is_some() {
        return Err(ConfError::DuplicateKey(key.to_string()));
    }
    if !valid_wg_key(value) {
        return Err(ConfError::BadValue(key));
    }
    *slot = Some(value.to_string());
    Ok(())
}

/// Связи между полями, которые не проверяются по отдельности.
pub fn check(conf: &AwgConf) -> Result<(), ConfError> {
    if let (Some(lo), Some(hi)) = (conf.jmin, conf.jmax) {
        if lo > hi {
            return Err(ConfError::BadValue("Jmin"));
        }
    }
    let headers = [
        conf.h1.as_deref(),
        conf.h2.as_deref(),
        conf.h3.as_deref(),
        conf.h4.as_deref(),
    ];
    let defaults = ["1", "2", "3", "4"];
    let names = ["H1", "H2", "H3", "H4"];
    for i in 0..headers.len() {
        for j in (i + 1)..headers.len() {
            if awg_range::overlaps(
                headers[i].unwrap_or(defaults[i]),
                headers[j].unwrap_or(defaults[j]),
            ) {
                return Err(ConfError::BadValue(names[i]));
            }
        }
    }
    if conf.header_protection_key.is_some() {
        for (key, value) in [
            ("S1", conf.s1),
            ("S2", conf.s2),
            ("S3", conf.s3),
            ("S4", conf.s4),
        ] {
            if !value.is_some_and(|v| v >= 12) {
                return Err(ConfError::BadValue(key));
            }
        }
    }
    Ok(())
}
