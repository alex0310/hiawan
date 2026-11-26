//! AWG 3.x-поля конфигуратора: разбор, связи и рендер `awg setconf`.
//!
//! Отдельный модуль, чтобы `config.rs` оставался меньше 500 строк. Никаких
//! syscall'ов и файлов: только типы и строки.

use crate::config::{valid_key, AwgConfig, ConfigError, Driver};
use hiawan_plugin_sdk::json::JVal;
use std::fmt::Write as _;
use std::string::{String, ToString};

pub const KEYS: &[&str] = &[
    "header_protection_key",
    "content_padding_addition",
    "rekey_after_time",
    "rekey_timeout",
    "reject_after_time",
    "keepalive_timeout",
    "max_handshake_attempts",
    "random_trailers",
    "disable_cookies",
];

/// `I1..I5`: только `<b 0x…>`, иначе в `setconf` уйдёт произвольный текст.
pub fn valid_padding(s: &str) -> bool {
    if s.len() > 4096 {
        return false;
    }
    match s.strip_prefix("<b 0x").and_then(|v| v.strip_suffix('>')) {
        Some(hex) => !hex.is_empty() && hex.bytes().all(|b| b.is_ascii_hexdigit()),
        None => false,
    }
}

pub fn opt_str(v: &JVal, key: &'static str) -> Result<Option<String>, ConfigError> {
    match v.get(key) {
        None | Some(JVal::Null) => Ok(None),
        Some(JVal::Str(s)) => Ok(Some(s.clone())),
        Some(_) => Err(ConfigError::Type(key)),
    }
}

pub fn valid_range(s: &str, max: u64) -> bool {
    let (lo, hi) = match s.split_once('-') {
        Some((lo, hi)) => (lo, hi),
        None => (s, s),
    };
    if lo.is_empty()
        || hi.is_empty()
        || !lo.bytes().all(|b| b.is_ascii_digit())
        || !hi.bytes().all(|b| b.is_ascii_digit())
    {
        return false;
    }
    match (lo.parse::<u64>(), hi.parse::<u64>()) {
        (Ok(lo), Ok(hi)) => lo <= hi && hi <= max,
        _ => false,
    }
}

/// Число или range: число приводим к строке, чтобы рендер был однообразным.
pub fn opt_range(v: &JVal, key: &'static str, max: u64) -> Result<Option<String>, ConfigError> {
    let text = match v.get(key) {
        None | Some(JVal::Null) => return Ok(None),
        Some(JVal::Num(n)) if *n >= 0 => n.to_string(),
        Some(JVal::Str(s)) => s.clone(),
        Some(_) => return Err(ConfigError::Type(key)),
    };
    if !valid_range(&text, max) {
        return Err(ConfigError::BadValue(key));
    }
    Ok(Some(text))
}

/// `PersistentKeepalive`: число/диапазон либо `off` (выключено).
pub fn opt_keepalive(v: &JVal, key: &'static str) -> Result<Option<String>, ConfigError> {
    let value = match v.get(key) {
        None | Some(JVal::Null) => return Ok(None),
        Some(JVal::Num(n)) if *n >= 0 => n.to_string(),
        Some(JVal::Str(s)) if s.eq_ignore_ascii_case("off") => "off".to_string(),
        Some(JVal::Str(s)) => s.clone(),
        Some(_) => return Err(ConfigError::Type(key)),
    };
    if !valid_range(&value, 65535) && value != "off" {
        return Err(ConfigError::BadValue(key));
    }
    Ok(Some(value))
}

pub fn opt_bool(v: &JVal, key: &'static str) -> Result<Option<String>, ConfigError> {
    let value = match v.get(key) {
        None | Some(JVal::Null) => return Ok(None),
        Some(JVal::Str(s)) => s.clone(),
        Some(JVal::Num(n)) if *n >= 0 => n.to_string(),
        Some(_) => return Err(ConfigError::Type(key)),
    };
    let lower = value.to_ascii_lowercase();
    if lower == "on" || lower.parse::<u64>().is_ok_and(|n| n > 0) {
        Ok(Some("on".to_string()))
    } else if lower == "off" || lower == "0" {
        Ok(Some("off".to_string()))
    } else {
        Err(ConfigError::BadValue(key))
    }
}

fn overlaps(a: &str, b: &str) -> bool {
    let bounds = |s: &str| {
        let (lo, hi) = s.split_once('-').unwrap_or((s, s));
        match (lo.parse::<u64>(), hi.parse::<u64>()) {
            (Ok(lo), Ok(hi)) => Some((lo, hi)),
            _ => None,
        }
    };
    match (bounds(a), bounds(b)) {
        (Some((lo_a, hi_a)), Some((lo_b, hi_b))) => lo_a <= hi_b && lo_b <= hi_a,
        _ => false,
    }
}

/// Связи полей, которые нельзя проверить по отдельности.
pub fn check(c: &AwgConfig) -> Result<(), ConfigError> {
    if let (Some(lo), Some(hi)) = (c.jmin, c.jmax) {
        if lo > hi {
            return Err(ConfigError::BadValue("jmin"));
        }
    }
    let headers = [
        c.h1.as_deref(),
        c.h2.as_deref(),
        c.h3.as_deref(),
        c.h4.as_deref(),
    ];
    let defaults = ["1", "2", "3", "4"];
    let names = ["h1", "h2", "h3", "h4"];
    for i in 0..headers.len() {
        for j in (i + 1)..headers.len() {
            if overlaps(
                headers[i].unwrap_or(defaults[i]),
                headers[j].unwrap_or(defaults[j]),
            ) {
                return Err(ConfigError::BadValue(names[i]));
            }
        }
    }
    if let Some(key) = c.header_protection_key.as_deref() {
        if !valid_key(key) {
            return Err(ConfigError::BadValue("header_protection_key"));
        }
        for (name, value) in [("s1", c.s1), ("s2", c.s2), ("s3", c.s3), ("s4", c.s4)] {
            if !value.is_some_and(|v| v >= 12) {
                return Err(ConfigError::BadValue(name));
            }
        }
    }
    if c.driver == Driver::WireGuard {
        let awg_only = [
            c.jc.is_some(),
            c.jmin.is_some(),
            c.jmax.is_some(),
            c.s1.is_some(),
            c.s2.is_some(),
            c.s3.is_some(),
            c.s4.is_some(),
            c.h1.is_some(),
            c.h2.is_some(),
            c.h3.is_some(),
            c.h4.is_some(),
            c.i1.is_some(),
            c.i2.is_some(),
            c.i3.is_some(),
            c.i4.is_some(),
            c.i5.is_some(),
            c.header_protection_key.is_some(),
            c.content_padding_addition.is_some(),
            c.rekey_after_time.is_some(),
            c.rekey_timeout.is_some(),
            c.reject_after_time.is_some(),
            c.keepalive_timeout.is_some(),
            c.max_handshake_attempts.is_some(),
            c.random_trailers.is_some(),
            c.disable_cookies.is_some(),
            c.persistent_keepalive
                .as_deref()
                .is_some_and(|v| v.contains('-')),
        ];
        if awg_only.iter().any(|v| *v) {
            return Err(ConfigError::BadValue("driver"));
        }
    }
    Ok(())
}

/// Формат, понятный `awg setconf`/`wg setconf`; range пишется как есть.
pub fn render_config(c: &AwgConfig) -> String {
    let mut out = String::new();
    let _ = writeln!(out, "[Interface]");
    let _ = writeln!(out, "PrivateKey = {}", c.private_key);
    let _ = writeln!(out, "Address = {}", c.address.join(", "));
    let _ = writeln!(out, "DNS = {}", c.dns.join(", "));
    let _ = writeln!(out, "MTU = {}", c.mtu);
    if let Some(p) = c.listen_port {
        let _ = writeln!(out, "ListenPort = {p}");
    }
    if let Some(m) = c.fwmark {
        let _ = writeln!(out, "FwMark = {m}");
    }
    if let Some(t) = c.table {
        let _ = writeln!(out, "Table = {t}");
    }
    if c.driver == Driver::AmneziaWG {
        for (name, value) in [
            ("Jc", c.jc),
            ("Jmin", c.jmin),
            ("Jmax", c.jmax),
            ("S1", c.s1),
            ("S2", c.s2),
            ("S3", c.s3),
            ("S4", c.s4),
        ] {
            if let Some(n) = value {
                let _ = writeln!(out, "{name} = {n}");
            }
        }
        for (name, value) in [
            ("I1", &c.i1),
            ("I2", &c.i2),
            ("I3", &c.i3),
            ("I4", &c.i4),
            ("I5", &c.i5),
        ] {
            if let Some(value) = value {
                let _ = writeln!(out, "{name} = {value}");
            }
        }
        // H1..H4 — interface-level в upstream LuCI/awg setconf.
        for (name, value) in [("H1", &c.h1), ("H2", &c.h2), ("H3", &c.h3), ("H4", &c.h4)] {
            if let Some(value) = value {
                let _ = writeln!(out, "{name} = {value}");
            }
        }
        for (name, value) in [
            ("HeaderProtectionKey", &c.header_protection_key),
            ("ContentPaddingAddition", &c.content_padding_addition),
            ("RekeyAfterTime", &c.rekey_after_time),
            ("RekeyTimeout", &c.rekey_timeout),
            ("RejectAfterTime", &c.reject_after_time),
            ("KeepaliveTimeout", &c.keepalive_timeout),
            ("MaxHandshakeAttempts", &c.max_handshake_attempts),
            ("RandomTrailers", &c.random_trailers),
            ("DisableCookies", &c.disable_cookies),
        ] {
            if let Some(value) = value {
                let _ = writeln!(out, "{name} = {value}");
            }
        }
    }
    let _ = writeln!(out, "\n[Peer]");
    let _ = writeln!(out, "PublicKey = {}", c.peer_public_key);
    let _ = writeln!(out, "Endpoint = {}", c.endpoint);
    let _ = writeln!(out, "AllowedIPs = {}", c.allowed_ips.join(", "));
    if let Some(k) = &c.persistent_keepalive {
        let _ = writeln!(out, "PersistentKeepalive = {k}");
    }
    out
}
