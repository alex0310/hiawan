//! Sans-I/O-разбор профиля WireGuard/AmneziaWG `.conf` в секцию `spec.json`.
//!
//! Никаких syscalls и секретов в argv: на входе — уже прочитанный текст,
//! на выходе — готовый JSON-объект для `outputs.<name>`. Неизвестные ключи,
//! повторы и неканоничные адреса отклоняются, чтобы опечатка не попала в
//! конфигуратор `plugin-awg`.

use crate::dns_cache::parse_ip;
use crate::spec::valid_wg_key;
use alloc::format;
use alloc::string::{String, ToString};
use alloc::vec::Vec;
use core::fmt;
use serde_json::{json, Map, Value};

mod v31;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ConfError {
    BadSection(usize),
    BadLine(usize),
    UnknownKey(String),
    DuplicateKey(String),
    MissingKey(&'static str),
    BadValue(&'static str),
    MultiplePeers,
}

impl fmt::Display for ConfError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            ConfError::BadSection(n) => write!(f, "строка {n}: неизвестная секция"),
            ConfError::BadLine(n) => write!(f, "строка {n}: ожидается 'Ключ = значение'"),
            ConfError::UnknownKey(k) => write!(f, "неизвестный ключ '{k}'"),
            ConfError::DuplicateKey(k) => write!(f, "повтор ключа '{k}'"),
            ConfError::MissingKey(k) => write!(f, "отсутствует обязательный ключ '{k}'"),
            ConfError::BadValue(k) => write!(f, "некорректное значение '{k}'"),
            ConfError::MultiplePeers => write!(f, "поддерживается ровно один [Peer]"),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct AwgConf {
    pub private_key: Option<String>,
    pub peer_public_key: Option<String>,
    pub endpoint: Option<String>,
    pub address: Vec<String>,
    pub allowed_ips: Vec<String>,
    pub dns: Vec<String>,
    pub mtu: Option<u16>,
    pub listen_port: Option<u16>,
    pub fwmark: Option<u32>,
    pub table: Option<u32>,
    pub persistent_keepalive: Option<String>,
    pub jc: Option<u32>,
    pub jmin: Option<u32>,
    pub jmax: Option<u32>,
    pub s1: Option<u32>,
    pub s2: Option<u32>,
    pub h1: Option<String>,
    pub h2: Option<String>,
    pub h3: Option<String>,
    pub h4: Option<String>,
    /// AmneziaWG 3.1: S3/S4 и long-padding I1..I5 (строка вида `<b 0x...>`).
    pub s3: Option<u32>,
    pub s4: Option<u32>,
    pub i1: Option<String>,
    pub i2: Option<String>,
    pub i3: Option<String>,
    pub i4: Option<String>,
    pub i5: Option<String>,
    /// AWG 3.1: header protection, padding, тайминги и булевы флаги.
    pub header_protection_key: Option<String>,
    pub content_padding_addition: Option<String>,
    pub rekey_after_time: Option<String>,
    pub rekey_timeout: Option<String>,
    pub reject_after_time: Option<String>,
    pub keepalive_timeout: Option<String>,
    pub max_handshake_attempts: Option<String>,
    pub random_trailers: Option<String>,
    pub disable_cookies: Option<String>,
}

impl AwgConf {
    pub fn has_obfuscation(&self) -> bool {
        [
            self.jc, self.jmin, self.jmax, self.s1, self.s2, self.s3, self.s4,
        ]
        .iter()
        .any(Option::is_some)
            || [
                &self.i1,
                &self.i2,
                &self.i3,
                &self.i4,
                &self.i5,
                &self.h1,
                &self.h2,
                &self.h3,
                &self.h4,
                &self.header_protection_key,
                &self.content_padding_addition,
                &self.rekey_after_time,
                &self.rekey_timeout,
                &self.reject_after_time,
                &self.keepalive_timeout,
                &self.max_handshake_attempts,
                &self.random_trailers,
                &self.disable_cookies,
            ]
            .iter()
            .any(|v| v.is_some())
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Section {
    None,
    Interface,
    Peer,
}

fn set_once(slot: &mut Option<String>, key: &str, value: &str) -> Result<(), ConfError> {
    if slot.is_some() {
        return Err(ConfError::DuplicateKey(key.to_string()));
    }
    *slot = Some(value.to_string());
    Ok(())
}

/// Long-padding AWG (`I1`..`I5`): `<b 0x…>` с hex-байтами.
///
/// Значение не секретное, но попадает в spec.json и в `awg setconf`, поэтому
/// принимаем только строгий синтаксис и ограничиваем длину.
fn valid_padding(s: &str) -> bool {
    if s.len() > 4096 {
        return false;
    }
    match s.strip_prefix("<b 0x").and_then(|v| v.strip_suffix('>')) {
        Some(hex) => !hex.is_empty() && hex.bytes().all(|b| b.is_ascii_hexdigit()),
        None => false,
    }
}

fn set_text(slot: &mut Option<String>, key: &'static str, value: &str) -> Result<(), ConfError> {
    if slot.is_some() {
        return Err(ConfError::DuplicateKey(key.to_string()));
    }
    if !valid_padding(value) {
        return Err(ConfError::BadValue(key));
    }
    *slot = Some(value.to_string());
    Ok(())
}

fn set_num<T: core::str::FromStr>(
    slot: &mut Option<T>,
    key: &'static str,
    value: &str,
) -> Result<(), ConfError> {
    if slot.is_some() {
        return Err(ConfError::DuplicateKey(key.to_string()));
    }
    *slot = Some(value.parse::<T>().map_err(|_| ConfError::BadValue(key))?);
    Ok(())
}

fn split_list(slot: &mut Vec<String>, key: &'static str, value: &str) -> Result<(), ConfError> {
    if !slot.is_empty() {
        return Err(ConfError::DuplicateKey(key.to_string()));
    }
    let items: Vec<String> = value.split(',').map(|s| s.trim().to_string()).collect();
    if items.iter().any(String::is_empty) {
        return Err(ConfError::BadValue(key));
    }
    *slot = items;
    Ok(())
}

/// Адрес вида `10.0.0.2/32` или `fd00::2/64`; префикс обязателен.
fn valid_cidr(s: &str) -> bool {
    let Some((ip, prefix)) = s.split_once('/') else {
        return false;
    };
    let Ok(bits) = prefix.parse::<u8>() else {
        return false;
    };
    match parse_ip(ip) {
        Some(crate::dns_cache::IpAddr::V4(_)) => bits <= 32,
        Some(crate::dns_cache::IpAddr::V6(_)) => bits <= 128,
        None => false,
    }
}

/// WG-конфиги часто пишут адрес без префикса; спецификация требует CIDR.
fn normalize_cidr(s: &str) -> Option<String> {
    if valid_cidr(s) {
        return Some(s.to_string());
    }
    match parse_ip(s) {
        Some(crate::dns_cache::IpAddr::V4(_)) => Some(format!("{s}/32")),
        Some(crate::dns_cache::IpAddr::V6(_)) => Some(format!("{s}/128")),
        None => None,
    }
}

fn valid_endpoint(s: &str) -> bool {
    let Some((host, port)) = s.rsplit_once(':') else {
        return false;
    };
    let port_ok = port.parse::<u16>().is_ok_and(|p| p > 0);
    let host = host.trim_start_matches('[').trim_end_matches(']');
    port_ok
        && !host.is_empty()
        && host
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-' | b'_' | b':'))
}

/// Строгий разбор `.conf`. Ключи чувствительны к регистру, как в WireGuard.
pub fn parse(text: &str) -> Result<AwgConf, ConfError> {
    let mut out = AwgConf::default();
    let mut section = Section::None;
    for (idx, raw) in text.lines().enumerate() {
        let line = raw.trim();
        if line.is_empty() || line.starts_with('#') || line.starts_with(';') {
            continue;
        }
        if line.starts_with('[') && line.ends_with(']') {
            section = match line {
                "[Interface]" if section == Section::None => Section::Interface,
                "[Peer]" if section == Section::Peer => return Err(ConfError::MultiplePeers),
                "[Peer]" if section == Section::Interface => Section::Peer,
                _ => return Err(ConfError::BadSection(idx + 1)),
            };
            continue;
        }
        let (key, value) = line.split_once('=').ok_or(ConfError::BadLine(idx + 1))?;
        let (key, value) = (key.trim(), value.trim());
        match section {
            Section::None => return Err(ConfError::BadLine(idx + 1)),
            Section::Interface => match key {
                "PrivateKey" => set_once(&mut out.private_key, key, value)?,
                "Address" => split_list(&mut out.address, "Address", value)?,
                "DNS" => split_list(&mut out.dns, "DNS", value)?,
                "MTU" => set_num(&mut out.mtu, "MTU", value)?,
                "ListenPort" => set_num(&mut out.listen_port, "ListenPort", value)?,
                "FwMark" => set_num(&mut out.fwmark, "FwMark", value)?,
                "Table" => set_num(&mut out.table, "Table", value)?,
                "Jc" => set_num(&mut out.jc, "Jc", value)?,
                "Jmin" => set_num(&mut out.jmin, "Jmin", value)?,
                "Jmax" => set_num(&mut out.jmax, "Jmax", value)?,
                "S1" => set_num(&mut out.s1, "S1", value)?,
                "S2" => set_num(&mut out.s2, "S2", value)?,
                "S3" => set_num(&mut out.s3, "S3", value)?,
                "S4" => set_num(&mut out.s4, "S4", value)?,
                "I1" => set_text(&mut out.i1, "I1", value)?,
                "I2" => set_text(&mut out.i2, "I2", value)?,
                "I3" => set_text(&mut out.i3, "I3", value)?,
                "I4" => set_text(&mut out.i4, "I4", value)?,
                "I5" => set_text(&mut out.i5, "I5", value)?,
                "H1" => v31::set_range(&mut out.h1, "H1", value, u64::from(u32::MAX))?,
                "H2" => v31::set_range(&mut out.h2, "H2", value, u64::from(u32::MAX))?,
                "H3" => v31::set_range(&mut out.h3, "H3", value, u64::from(u32::MAX))?,
                "H4" => v31::set_range(&mut out.h4, "H4", value, u64::from(u32::MAX))?,
                "HeaderProtectionKey" => {
                    v31::set_key(&mut out.header_protection_key, "HeaderProtectionKey", value)?
                }
                "ContentPaddingAddition" => v31::set_range(
                    &mut out.content_padding_addition,
                    "ContentPaddingAddition",
                    value,
                    65535,
                )?,
                "RekeyAfterTime" => {
                    v31::set_range(&mut out.rekey_after_time, "RekeyAfterTime", value, 65535)?
                }
                "RekeyTimeout" => {
                    v31::set_range(&mut out.rekey_timeout, "RekeyTimeout", value, 65535)?
                }
                "RejectAfterTime" => {
                    v31::set_range(&mut out.reject_after_time, "RejectAfterTime", value, 65535)?
                }
                "KeepaliveTimeout" => {
                    v31::set_range(&mut out.keepalive_timeout, "KeepaliveTimeout", value, 65535)?
                }
                "MaxHandshakeAttempts" => v31::set_range(
                    &mut out.max_handshake_attempts,
                    "MaxHandshakeAttempts",
                    value,
                    65535,
                )?,
                "RandomTrailers" => {
                    v31::set_bool(&mut out.random_trailers, "RandomTrailers", value)?
                }
                "DisableCookies" => {
                    v31::set_bool(&mut out.disable_cookies, "DisableCookies", value)?
                }
                other => return Err(ConfError::UnknownKey(other.to_string())),
            },
            Section::Peer => match key {
                "PublicKey" => set_once(&mut out.peer_public_key, key, value)?,
                "Endpoint" => set_once(&mut out.endpoint, key, value)?,
                "AllowedIPs" => split_list(&mut out.allowed_ips, "AllowedIPs", value)?,
                "PersistentKeepalive" => {
                    v31::set_keepalive(&mut out.persistent_keepalive, "PersistentKeepalive", value)?
                }
                other => return Err(ConfError::UnknownKey(other.to_string())),
            },
        }
    }
    let key = out
        .private_key
        .as_deref()
        .ok_or(ConfError::MissingKey("PrivateKey"))?;
    if !valid_wg_key(key) {
        return Err(ConfError::BadValue("PrivateKey"));
    }
    let peer = out
        .peer_public_key
        .as_deref()
        .ok_or(ConfError::MissingKey("PublicKey"))?;
    if !valid_wg_key(peer) {
        return Err(ConfError::BadValue("PublicKey"));
    }
    let endpoint = out
        .endpoint
        .as_deref()
        .ok_or(ConfError::MissingKey("Endpoint"))?;
    if !valid_endpoint(endpoint) {
        return Err(ConfError::BadValue("Endpoint"));
    }
    if out.address.is_empty() {
        return Err(ConfError::BadValue("Address"));
    }
    out.address = out
        .address
        .iter()
        .map(|s| normalize_cidr(s).ok_or(ConfError::BadValue("Address")))
        .collect::<Result<Vec<_>, _>>()?;
    if out.allowed_ips.is_empty() {
        return Err(ConfError::BadValue("AllowedIPs"));
    }
    out.allowed_ips = out
        .allowed_ips
        .iter()
        .map(|s| normalize_cidr(s).ok_or(ConfError::BadValue("AllowedIPs")))
        .collect::<Result<Vec<_>, _>>()?;
    if out.dns.is_empty() || out.dns.iter().any(|s| parse_ip(s).is_none()) {
        return Err(ConfError::BadValue("DNS"));
    }
    if out.mtu.is_some_and(|v| !(1280..=1500).contains(&v)) {
        return Err(ConfError::BadValue("MTU"));
    }
    if out.listen_port == Some(0) {
        return Err(ConfError::BadValue("ListenPort"));
    }
    for (key, value) in [
        ("Jc", out.jc),
        ("Jmin", out.jmin),
        ("Jmax", out.jmax),
        ("S1", out.s1),
        ("S2", out.s2),
        ("S3", out.s3),
        ("S4", out.s4),
    ] {
        if value.is_some_and(|v| v > 65535) {
            return Err(ConfError::BadValue(key));
        }
    }
    v31::check(&out)?;
    Ok(out)
}

/// Готовый JSON-объект для `outputs.<name>` спецификации (ключи отсортированы).
/// Общая точка для CLI `awg-spec` и RPC `awg.import` — без дублирования полей.
pub fn output_section(conf: &AwgConf, iface: &str) -> Result<Value, ConfError> {
    if iface.is_empty() || !crate::spec::valid_iface_name(iface) {
        return Err(ConfError::BadValue("iface"));
    }
    if conf.private_key.is_none() || conf.peer_public_key.is_none() || conf.endpoint.is_none() {
        return Err(ConfError::BadValue("render"));
    }
    let driver = if conf.has_obfuscation() {
        "amneziawg"
    } else {
        "wireguard"
    };
    let mut out = Map::new();
    out.insert("kind".into(), json!("plugin"));
    out.insert("plugin".into(), json!("awg"));
    out.insert("iface".into(), json!(iface));
    out.insert("driver".into(), json!(driver));
    out.insert("private_key".into(), json!(conf.private_key));
    out.insert("peer_public_key".into(), json!(conf.peer_public_key));
    out.insert("endpoint".into(), json!(conf.endpoint));
    out.insert("address".into(), json!(conf.address));
    out.insert("allowed_ips".into(), json!(conf.allowed_ips));
    out.insert("dns".into(), json!(conf.dns));
    // Спека требует mtu; в `.conf` он необязателен. 1280 — минимальный
    // безопасный MTU для WireGuard/AmneziaWG, совместимый с IPv6.
    let mtu = Some(conf.mtu.unwrap_or(1280) as u32);
    for (key, value) in [
        ("mtu", mtu),
        ("listen_port", conf.listen_port.map(|v| v as u32)),
        ("fwmark", conf.fwmark),
        ("table", conf.table),
        ("jc", conf.jc),
        ("jmin", conf.jmin),
        ("jmax", conf.jmax),
        ("s1", conf.s1),
        ("s2", conf.s2),
        ("s3", conf.s3),
        ("s4", conf.s4),
    ] {
        if let Some(value) = value {
            out.insert(key.into(), Value::from(value));
        }
    }
    for (key, value) in [
        ("i1", &conf.i1),
        ("i2", &conf.i2),
        ("i3", &conf.i3),
        ("i4", &conf.i4),
        ("i5", &conf.i5),
        ("persistent_keepalive", &conf.persistent_keepalive),
        ("h1", &conf.h1),
        ("h2", &conf.h2),
        ("h3", &conf.h3),
        ("h4", &conf.h4),
        ("header_protection_key", &conf.header_protection_key),
        ("content_padding_addition", &conf.content_padding_addition),
        ("rekey_after_time", &conf.rekey_after_time),
        ("rekey_timeout", &conf.rekey_timeout),
        ("reject_after_time", &conf.reject_after_time),
        ("keepalive_timeout", &conf.keepalive_timeout),
        ("max_handshake_attempts", &conf.max_handshake_attempts),
        ("random_trailers", &conf.random_trailers),
        ("disable_cookies", &conf.disable_cookies),
    ] {
        if let Some(value) = value {
            out.insert(key.into(), Value::String(value.clone()));
        }
    }
    Ok(Value::Object(out))
}

/// Текстовый вариант для CLI; RPC использует `output_section` напрямую.
pub fn render(conf: &AwgConf, iface: &str) -> Result<String, ConfError> {
    serde_json::to_string(&output_section(conf, iface)?).map_err(|_| ConfError::BadValue("render"))
}

#[cfg(test)]
#[path = "awg_conf/tests.rs"]
mod tests;
