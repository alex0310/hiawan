//! Строгий разбор конфигурации AWG/WG и рендеринг формата `awg setconf`.
//!
//! Секреты никогда не попадают в argv: ключи идут только в файл с режимом 0600.

use hiawan_plugin_sdk::json::JVal;
use std::fmt;
use std::net::IpAddr;
use std::string::{String, ToString};
use std::vec::Vec;

use crate::config31;
pub(crate) use crate::config31::{opt_str, render_config, valid_padding};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Driver {
    AmneziaWG,
    WireGuard,
}

impl Driver {
    pub fn module(self) -> &'static str {
        match self {
            Driver::AmneziaWG => "amneziawg",
            Driver::WireGuard => "wireguard",
        }
    }

    pub fn tool(self) -> &'static str {
        match self {
            Driver::AmneziaWG => "awg",
            Driver::WireGuard => "wg",
        }
    }

    fn parse(s: &str) -> Result<Self, ConfigError> {
        match s {
            "amneziawg" => Ok(Self::AmneziaWG),
            "wireguard" => Ok(Self::WireGuard),
            _ => Err(ConfigError::BadValue("driver")),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AwgConfig {
    pub iface: String,
    pub driver: Driver,
    pub private_key: String,
    pub peer_public_key: String,
    pub endpoint: String,
    pub address: Vec<String>,
    pub allowed_ips: Vec<String>,
    pub dns: Vec<String>,
    pub mtu: u16,
    pub listen_port: Option<u16>,
    pub fwmark: Option<u32>,
    pub table: Option<u32>,
    pub persistent_keepalive: Option<String>,
    pub jc: Option<i64>,
    pub jmin: Option<i64>,
    pub jmax: Option<i64>,
    pub s1: Option<i64>,
    pub s2: Option<i64>,
    pub h1: Option<String>,
    pub h2: Option<String>,
    pub h3: Option<String>,
    pub h4: Option<String>,
    pub s3: Option<i64>,
    pub s4: Option<i64>,
    pub i1: Option<String>,
    pub i2: Option<String>,
    pub i3: Option<String>,
    pub i4: Option<String>,
    pub i5: Option<String>,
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

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ConfigError {
    Type(&'static str),
    Missing(&'static str),
    BadValue(&'static str),
    UnknownKey(String),
}

impl fmt::Display for ConfigError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            ConfigError::Type(k) => write!(f, "config type: {k}"),
            ConfigError::Missing(k) => write!(f, "config missing: {k}"),
            ConfigError::BadValue(k) => write!(f, "config bad value: {k}"),
            ConfigError::UnknownKey(k) => write!(f, "config unknown key: {k}"),
        }
    }
}

impl std::error::Error for ConfigError {}

const ROOT_KEYS: &[&str] = &[
    "iface",
    "driver",
    "private_key",
    "peer_public_key",
    "endpoint",
    "address",
    "allowed_ips",
    "dns",
    "mtu",
    "listen_port",
    "fwmark",
    "table",
    "persistent_keepalive",
    "jc",
    "jmin",
    "jmax",
    "s1",
    "s2",
    "h1",
    "h2",
    "h3",
    "h4",
    "s3",
    "s4",
    "i1",
    "i2",
    "i3",
    "i4",
    "i5",
];

const ROOT_KEYS_31: &[&str] = crate::config31::KEYS;

fn req_str(v: &JVal, key: &'static str) -> Result<String, ConfigError> {
    v.get(key)
        .and_then(|x| x.as_str())
        .map(ToString::to_string)
        .ok_or(ConfigError::Missing(key))
}

fn opt_u64(v: &JVal, key: &'static str) -> Result<Option<u64>, ConfigError> {
    match v.get(key) {
        None | Some(JVal::Null) => Ok(None),
        Some(x) => x.as_u64().map(Some).ok_or(ConfigError::Type(key)),
    }
}

fn opt_i64(v: &JVal, key: &'static str) -> Result<Option<i64>, ConfigError> {
    match v.get(key) {
        None | Some(JVal::Null) => Ok(None),
        Some(JVal::Num(n)) => Ok(Some(*n)),
        Some(_) => Err(ConfigError::Type(key)),
    }
}

fn str_list(v: &JVal, key: &'static str) -> Result<Vec<String>, ConfigError> {
    let arr = v
        .get(key)
        .and_then(|x| x.as_arr())
        .ok_or(ConfigError::Type(key))?;
    arr.iter()
        .map(|x| {
            x.as_str()
                .map(ToString::to_string)
                .ok_or(ConfigError::Type(key))
        })
        .collect()
}

fn valid_iface(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= 15
        && s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'.' || b == b'-')
}

/// WG-ключ: ровно 32 байт в standard base64 (44 символа, один `=` в конце).
pub(crate) fn valid_key(s: &str) -> bool {
    let b = s.as_bytes();
    if b.len() != 44 || b[43] != b'=' {
        return false;
    }
    let alphabet = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    if !b[..43].iter().all(|c| alphabet.contains(c)) {
        return false;
    }
    // 43-й символ кодирует младшие 2 бита 32-го байта;мусорные биты =
    // неканоничный ключ, который ядро всё равно отвергнет.
    let last = alphabet.iter().position(|c| *c == b[42]).unwrap_or(64);
    last % 4 == 0
}

fn valid_cidr(s: &str) -> bool {
    let Some((addr, prefix)) = s.split_once('/') else {
        return false;
    };
    let Ok(ip) = addr.parse::<IpAddr>() else {
        return false;
    };
    let Ok(bits) = prefix.parse::<u8>() else {
        return false;
    };
    let max = match ip {
        IpAddr::V4(_) => 32,
        IpAddr::V6(_) => 128,
    };
    bits <= max
}

fn valid_endpoint(s: &str) -> bool {
    let (host, port) = match s.strip_prefix('[') {
        Some(rest) => {
            let Some((addr, rest)) = rest.split_once(']') else {
                return false;
            };
            if addr.parse::<IpAddr>().is_err() || !rest.starts_with(':') {
                return false;
            }
            (addr, &rest[1..])
        }
        None => match s.rsplit_once(':') {
            Some(p) => p,
            None => return false,
        },
    };
    if host.is_empty() || host.bytes().any(|b| b.is_ascii_whitespace()) {
        return false;
    }
    let Ok(port) = port.parse::<u16>() else {
        return false;
    };
    port > 0
}

fn opt_u16_in(v: &JVal, key: &'static str, min: u16, max: u16) -> Result<Option<u16>, ConfigError> {
    match opt_u64(v, key)? {
        None => Ok(None),
        Some(n) => match u16::try_from(n) {
            Ok(x) if (min..=max).contains(&x) => Ok(Some(x)),
            _ => Err(ConfigError::BadValue(key)),
        },
    }
}

fn opt_u32(v: &JVal, key: &'static str) -> Result<Option<u32>, ConfigError> {
    match opt_u64(v, key)? {
        None => Ok(None),
        Some(n) => u32::try_from(n)
            .map(Some)
            .map_err(|_| ConfigError::BadValue(key)),
    }
}

pub fn parse_config(v: &JVal) -> Result<AwgConfig, ConfigError> {
    if !matches!(v, JVal::Obj(_)) {
        return Err(ConfigError::Type("root"));
    }
    if let JVal::Obj(items) = v {
        for (key, _) in items {
            if !ROOT_KEYS.contains(&key.as_str()) && !ROOT_KEYS_31.contains(&key.as_str()) {
                return Err(ConfigError::UnknownKey(key.clone()));
            }
        }
    }

    let iface = req_str(v, "iface")?;
    if !valid_iface(&iface) {
        return Err(ConfigError::BadValue("iface"));
    }
    let driver = Driver::parse(&req_str(v, "driver")?)?;
    let private_key = req_str(v, "private_key")?;
    if !valid_key(&private_key) {
        return Err(ConfigError::BadValue("private_key"));
    }
    let peer_public_key = req_str(v, "peer_public_key")?;
    if !valid_key(&peer_public_key) {
        return Err(ConfigError::BadValue("peer_public_key"));
    }
    let endpoint = req_str(v, "endpoint")?;
    if !valid_endpoint(&endpoint) {
        return Err(ConfigError::BadValue("endpoint"));
    }

    let address = str_list(v, "address")?;
    let allowed_ips = str_list(v, "allowed_ips")?;
    let dns = str_list(v, "dns")?;
    if address.is_empty() || allowed_ips.is_empty() {
        return Err(ConfigError::BadValue("address"));
    }
    if !address.iter().chain(&allowed_ips).all(|s| valid_cidr(s)) {
        return Err(ConfigError::BadValue("address"));
    }
    if !dns.iter().all(|s| s.parse::<IpAddr>().is_ok()) {
        return Err(ConfigError::BadValue("dns"));
    }

    let mtu = opt_u16_in(v, "mtu", 1280, 1500)?.ok_or(ConfigError::Missing("mtu"))?;
    let listen_port = opt_u16_in(v, "listen_port", 1, 65535)?;
    let fwmark = opt_u32(v, "fwmark")?;
    let table = opt_u32(v, "table")?;
    let persistent_keepalive = config31::opt_keepalive(v, "persistent_keepalive")?;

    let jc = opt_i64(v, "jc")?;
    let jmin = opt_i64(v, "jmin")?;
    let jmax = opt_i64(v, "jmax")?;
    let s1 = opt_i64(v, "s1")?;
    let s2 = opt_i64(v, "s2")?;
    let hmax = u64::from(u32::MAX);
    let h1 = config31::opt_range(v, "h1", hmax)?;
    let h2 = config31::opt_range(v, "h2", hmax)?;
    let h3 = config31::opt_range(v, "h3", hmax)?;
    let h4 = config31::opt_range(v, "h4", hmax)?;
    let s3 = opt_i64(v, "s3")?;
    let s4 = opt_i64(v, "s4")?;
    let i1 = opt_str(v, "i1")?;
    let i2 = opt_str(v, "i2")?;
    let i3 = opt_str(v, "i3")?;
    let i4 = opt_str(v, "i4")?;
    let i5 = opt_str(v, "i5")?;
    let header_protection_key = opt_str(v, "header_protection_key")?;
    let content_padding_addition = config31::opt_range(v, "content_padding_addition", 65535)?;
    let rekey_after_time = config31::opt_range(v, "rekey_after_time", 65535)?;
    let rekey_timeout = config31::opt_range(v, "rekey_timeout", 65535)?;
    let reject_after_time = config31::opt_range(v, "reject_after_time", 65535)?;
    let keepalive_timeout = config31::opt_range(v, "keepalive_timeout", 65535)?;
    let max_handshake_attempts = config31::opt_range(v, "max_handshake_attempts", 65535)?;
    let random_trailers = config31::opt_bool(v, "random_trailers")?;
    let disable_cookies = config31::opt_bool(v, "disable_cookies")?;
    for (key, value) in [
        ("jc", jc),
        ("jmin", jmin),
        ("jmax", jmax),
        ("s1", s1),
        ("s2", s2),
        ("s3", s3),
        ("s4", s4),
    ] {
        if let Some(n) = value {
            if !(0..=65535).contains(&n) {
                return Err(ConfigError::BadValue(key));
            }
        }
    }
    for (key, value) in [
        ("i1", i1.as_deref()),
        ("i2", i2.as_deref()),
        ("i3", i3.as_deref()),
        ("i4", i4.as_deref()),
        ("i5", i5.as_deref()),
    ] {
        if let Some(value) = value {
            if !valid_padding(value) {
                return Err(ConfigError::BadValue(key));
            }
        }
    }
    let cfg = AwgConfig {
        iface,
        driver,
        private_key,
        peer_public_key,
        endpoint,
        address,
        allowed_ips,
        dns,
        mtu,
        listen_port,
        fwmark,
        table,
        persistent_keepalive,
        jc,
        jmin,
        jmax,
        s1,
        s2,
        h1,
        h2,
        h3,
        h4,
        s3,
        s4,
        i1,
        i2,
        i3,
        i4,
        i5,
        header_protection_key,
        content_padding_addition,
        rekey_after_time,
        rekey_timeout,
        reject_after_time,
        keepalive_timeout,
        max_handshake_attempts,
        random_trailers,
        disable_cookies,
    };
    config31::check(&cfg)?;
    Ok(cfg)
}

#[cfg(test)]
#[path = "config_tests.rs"]
pub(crate) mod config_tests;
