//! Строгая проверка `plugin.json` без внешних зависимостей.
//!
//! ТЗ §7: манифест обязателен для каждого плагина-процесса. Все неизвестные
//! ключи отклоняются с путём до поля; лимит RSS не может превышать 5 МБ.

use crate::json::{self, JVal};
use std::fmt;
use std::string::String;
use std::vec::Vec;

pub const SUPPORTED_CAPS: &[&str] = &[
    "device", "mark", "ctmark", "over", "ipv6", "dns", "flow-udp", "tun", "wss", "split",
];
pub const SUPPORTED_ARCH: &[&str] = &[
    "aarch64_cortex-a53",
    "aarch64_cortex-a72",
    "aarch64_cortex-a76",
    "aarch64_generic",
    "arm_cortex-a7",
    "arm_cortex-a7_neon-vfpv4",
    "arm_cortex-a9",
    "arm_cortex-a9_vfpv3-d16",
    "arm_cortex-a15_neon-vfpv4",
    "armv6",
    "mips_24kc",
    "mipsel_24kc",
    "mipsel_74kc",
    "x86_64",
    "i386_pentium4",
    "riscv64",
    "riscv64_generic",
];
pub const MAX_RSS_MB: u32 = 5;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PluginClass {
    Resident,
    Configurator,
}

impl PluginClass {
    fn parse(s: &str) -> Result<Self, ManifestError> {
        match s {
            "resident" => Ok(Self::Resident),
            "configurator" => Ok(Self::Configurator),
            _ => Err(ManifestError::BadValue("class".into())),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Manifest {
    pub id: String,
    pub version: String,
    pub hiawan_api: String,
    pub kinds: Vec<String>,
    pub caps: Vec<String>,
    pub class: PluginClass,
    pub helper_prog: String,
    pub health_mode: String,
    pub health_probe: Option<String>,
    pub health_timeout_ms: Option<u64>,
    pub max_rss_mb: u32,
    pub license: String,
    pub arch: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ManifestError {
    Json(String),
    Type(String),
    Missing(String),
    UnknownKey(String),
    BadValue(String),
}

impl fmt::Display for ManifestError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            ManifestError::Json(e) => write!(f, "manifest json: {e}"),
            ManifestError::Type(p) => write!(f, "manifest type: {p}"),
            ManifestError::Missing(p) => write!(f, "manifest missing: {p}"),
            ManifestError::UnknownKey(p) => write!(f, "manifest unknown key: {p}"),
            ManifestError::BadValue(p) => write!(f, "manifest bad value: {p}"),
        }
    }
}

impl std::error::Error for ManifestError {}

fn obj<'a>(v: &'a JVal, path: &str) -> Result<&'a JVal, ManifestError> {
    if matches!(v, JVal::Obj(_)) {
        Ok(v)
    } else {
        Err(ManifestError::Type(path.into()))
    }
}

fn str_field(v: &JVal, key: &str, path: &str) -> Result<String, ManifestError> {
    v.get(key)
        .and_then(|x| x.as_str())
        .map(str::to_string)
        .ok_or_else(|| ManifestError::Missing(format!("{path}.{key}")))
}

fn u64_field(v: &JVal, key: &str, path: &str) -> Result<u64, ManifestError> {
    v.get(key)
        .and_then(|x| x.as_u64())
        .ok_or_else(|| ManifestError::Missing(format!("{path}.{key}")))
}

fn string_list(v: &JVal, key: &str, path: &str) -> Result<Vec<String>, ManifestError> {
    let arr = v
        .get(key)
        .and_then(|x| x.as_arr())
        .ok_or_else(|| ManifestError::Type(format!("{path}.{key}")))?;
    if arr.is_empty() {
        return Err(ManifestError::BadValue(format!("{path}.{key}")));
    }
    arr.iter()
        .map(|x| {
            x.as_str()
                .map(str::to_string)
                .ok_or_else(|| ManifestError::Type(format!("{path}.{key}[]")))
        })
        .collect()
}

fn reject_unknown(v: &JVal, allowed: &[&str], path: &str) -> Result<(), ManifestError> {
    if let JVal::Obj(items) = v {
        for (key, _) in items {
            if !allowed.iter().any(|a| a == key) {
                return Err(ManifestError::UnknownKey(format!("{path}.{key}")));
            }
        }
    }
    Ok(())
}

fn valid_id(s: &str) -> bool {
    s.len() >= 2
        && s.len() <= 32
        && s.bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
}

fn valid_compat(s: &str) -> bool {
    let rest = match s.strip_prefix("^1.") {
        Some(r) => r,
        None => return false,
    };
    !rest.is_empty() && rest.bytes().all(|b| b.is_ascii_digit() || b == b'.')
}

fn valid_health_mode(s: &str) -> bool {
    matches!(s, "udp" | "tcp" | "ready" | "one-shot" | "none")
}

pub fn parse_manifest(text: &str) -> Result<Manifest, ManifestError> {
    let root = json::parse(text).map_err(|e| ManifestError::Json(format!("{e:?}")))?;
    let root = obj(&root, "root")?;
    reject_unknown(
        root,
        &[
            "id", "version", "compat", "provides", "caps", "class", "helper", "health", "limits",
            "license", "arch",
        ],
        "root",
    )?;

    let id = str_field(root, "id", "root")?;
    if !valid_id(&id) {
        return Err(ManifestError::BadValue("root.id".into()));
    }
    let version = str_field(root, "version", "root")?;
    if version.is_empty() {
        return Err(ManifestError::BadValue("root.version".into()));
    }
    let license = str_field(root, "license", "root")?;
    if license != "GPL-3.0-only" {
        return Err(ManifestError::BadValue("root.license".into()));
    }

    let compat = obj(
        root.get("compat")
            .ok_or_else(|| ManifestError::Missing("root.compat".into()))?,
        "root.compat",
    )?;
    reject_unknown(compat, &["hiawan-api"], "root.compat")?;
    let hiawan_api = str_field(compat, "hiawan-api", "root.compat")?;
    if !valid_compat(&hiawan_api) {
        return Err(ManifestError::BadValue("root.compat.hiawan-api".into()));
    }

    let provides = obj(
        root.get("provides")
            .ok_or_else(|| ManifestError::Missing("root.provides".into()))?,
        "root.provides",
    )?;
    reject_unknown(provides, &["kinds"], "root.provides")?;
    let kinds = string_list(provides, "kinds", "root.provides")?;
    if !kinds.iter().all(|k| valid_id(k)) {
        return Err(ManifestError::BadValue("root.provides.kinds".into()));
    }

    let caps = string_list(root, "caps", "root")?;
    if !caps.iter().all(|c| SUPPORTED_CAPS.contains(&c.as_str())) {
        return Err(ManifestError::BadValue("root.caps".into()));
    }

    let class = str_field(root, "class", "root")?;
    let class = PluginClass::parse(&class)?;

    let helper = obj(
        root.get("helper")
            .ok_or_else(|| ManifestError::Missing("root.helper".into()))?,
        "root.helper",
    )?;
    reject_unknown(helper, &["prog"], "root.helper")?;
    let helper_prog = str_field(helper, "prog", "root.helper")?;
    if !helper_prog.starts_with('/') {
        return Err(ManifestError::BadValue("root.helper.prog".into()));
    }

    let health = obj(
        root.get("health")
            .ok_or_else(|| ManifestError::Missing("root.health".into()))?,
        "root.health",
    )?;
    reject_unknown(health, &["mode", "probe", "timeout_ms"], "root.health")?;
    let health_mode = str_field(health, "mode", "root.health")?;
    if !valid_health_mode(&health_mode) {
        return Err(ManifestError::BadValue("root.health.mode".into()));
    }
    let health_probe = health
        .get("probe")
        .map(|p| {
            p.as_str()
                .map(str::to_string)
                .ok_or_else(|| ManifestError::Type("root.health.probe".into()))
        })
        .transpose()?;
    let health_timeout_ms = health
        .get("timeout_ms")
        .map(|_| u64_field(health, "timeout_ms", "root.health"))
        .transpose()?;

    let limits = obj(
        root.get("limits")
            .ok_or_else(|| ManifestError::Missing("root.limits".into()))?,
        "root.limits",
    )?;
    reject_unknown(limits, &["max_rss_mb"], "root.limits")?;
    let max_rss_mb = u64_field(limits, "max_rss_mb", "root.limits")?;
    if max_rss_mb == 0 || max_rss_mb > MAX_RSS_MB as u64 {
        return Err(ManifestError::BadValue("root.limits.max_rss_mb".into()));
    }

    let arch = string_list(root, "arch", "root")?;
    if !arch.iter().all(|a| SUPPORTED_ARCH.contains(&a.as_str())) {
        return Err(ManifestError::BadValue("root.arch".into()));
    }

    Ok(Manifest {
        id,
        version,
        hiawan_api,
        kinds,
        caps,
        class,
        helper_prog,
        health_mode,
        health_probe,
        health_timeout_ms,
        max_rss_mb: max_rss_mb as u32,
        license,
        arch,
    })
}

#[cfg(test)]
mod tests;
