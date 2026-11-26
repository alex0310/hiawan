//! Строгий разбор конфигурации AWG/WG и рендеринг формата `awg setconf`.
//!
//! Секреты никогда не попадают в argv: ключи идут только в файл с режимом 0600.

use hiawan_plugin_sdk::json::JVal;
use std::fmt;
use std::net::IpAddr;
use std::string::{String, ToString};
use std::vec::Vec;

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
    pub persistent_keepalive: Option<u16>,
    pub jc: Option<i64>,
    pub jmin: Option<i64>,
    pub jmax: Option<i64>,
    pub s1: Option<i64>,
    pub s2: Option<i64>,
    pub h1: Option<i64>,
    pub h2: Option<i64>,
    pub h3: Option<i64>,
    pub h4: Option<i64>,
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
];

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
fn valid_key(s: &str) -> bool {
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
            if !ROOT_KEYS.contains(&key.as_str()) {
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
    let persistent_keepalive = opt_u16_in(v, "persistent_keepalive", 0, 65535)?;

    let jc = opt_i64(v, "jc")?;
    let jmin = opt_i64(v, "jmin")?;
    let jmax = opt_i64(v, "jmax")?;
    let s1 = opt_i64(v, "s1")?;
    let s2 = opt_i64(v, "s2")?;
    let h1 = opt_i64(v, "h1")?;
    let h2 = opt_i64(v, "h2")?;
    let h3 = opt_i64(v, "h3")?;
    let h4 = opt_i64(v, "h4")?;
    for (key, value) in [
        ("jc", jc),
        ("jmin", jmin),
        ("jmax", jmax),
        ("s1", s1),
        ("s2", s2),
    ] {
        if let Some(n) = value {
            if !(0..=65535).contains(&n) {
                return Err(ConfigError::BadValue(key));
            }
        }
    }
    // H1..H4 в AmneziaWG — 32-битные хеш-константы, а не uint16.
    for (key, value) in [("h1", h1), ("h2", h2), ("h3", h3), ("h4", h4)] {
        if let Some(n) = value {
            if !(0..=u32::MAX as i64).contains(&n) {
                return Err(ConfigError::BadValue(key));
            }
        }
    }
    if driver == Driver::WireGuard
        && [jc, jmin, jmax, s1, s2, h1, h2, h3, h4]
            .iter()
            .any(|x| x.is_some())
    {
        return Err(ConfigError::BadValue("driver"));
    }

    Ok(AwgConfig {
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
    })
}

/// Формат, понятный `awg setconf`/`wg setconf`; H1..H4 — peer-level.
pub fn render_config(c: &AwgConfig) -> String {
    use std::fmt::Write as _;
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
        ] {
            if let Some(n) = value {
                let _ = writeln!(out, "{name} = {n}");
            }
        }
    }
    let _ = writeln!(out, "\n[Peer]");
    let _ = writeln!(out, "PublicKey = {}", c.peer_public_key);
    let _ = writeln!(out, "Endpoint = {}", c.endpoint);
    let _ = writeln!(out, "AllowedIPs = {}", c.allowed_ips.join(", "));
    if let Some(k) = c.persistent_keepalive {
        let _ = writeln!(out, "PersistentKeepalive = {k}");
    }
    if c.driver == Driver::AmneziaWG {
        for (name, value) in [("H1", c.h1), ("H2", c.h2), ("H3", c.h3), ("H4", c.h4)] {
            if let Some(n) = value {
                let _ = writeln!(out, "{name} = {n}");
            }
        }
    }
    out
}

#[cfg(test)]
#[path = "config_tests.rs"]
pub(crate) mod config_tests;
