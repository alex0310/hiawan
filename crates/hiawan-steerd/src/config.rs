//! Конфигурация демона (§22/§26). Чистый парсер UCI-подобного файла
//! `/etc/config/hiawan`: никаких syscalls и зависимостей от `uci`.
//! Неизвестные/opaque строки игнорируются — сохраняется совместимость с
//! будущими версиями конфига и чужими секциями.

use crate::catalog::{DEFAULT_INDEX_PATH, DEFAULT_INDEX_SIG_PATH};
use crate::dns_ipc::DNS_SOCKET_PATH;
use crate::plugin_isolation::{DEFAULT_DNSD_GID, DEFAULT_DNSD_UID};
use std::fmt;
use std::string::String;

pub const DEFAULT_CTL_SOCKET: &str = "/run/hiawan/ctl.sock";
pub const DEFAULT_METRICS_LISTEN: &str = "127.0.0.1:9842";
pub const DEFAULT_GENL_FAMILY: &str = "HIAWAN_GENL";
pub const DEFAULT_LOG_LEVEL: &str = "warn";
pub const DEFAULT_LOG_BUFFER_KB: usize = 64;
/// Минимум ~64 слота по 256 Б: хватает на последние ~150 записей коротких строк.
pub const MIN_LOG_BUFFER_KB: usize = 16;
/// Жёсткий потолок (~5% от бюджета steerd при 4,9 МБ ядра), защита от OOM через конфиг.
pub const MAX_LOG_BUFFER_KB: usize = 256;
pub const DEFAULT_MAX_CACHE_ENTRIES: usize = 4096;
pub const DEFAULT_MIN_TTL: u64 = 60;
pub const DEFAULT_MAX_INSPECT_PACKETS: u8 = 5;
pub const DEFAULT_SPEC_PATH: &str = "/etc/hiawan/spec.json";
pub const MAX_CONFIG_BYTES: usize = 64 * 1024;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ConfigError {
    TooLarge(usize),
    BadValue { key: &'static str, value: String },
}

impl fmt::Display for ConfigError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            ConfigError::TooLarge(n) => write!(f, "конфиг слишком большой: {n} байт"),
            ConfigError::BadValue { key, value } => {
                write!(f, "некорректное значение {key}: '{value}'")
            }
        }
    }
}

impl std::error::Error for ConfigError {}

/// Уровень лога как число для JSON-RPC `get_logs`: 0=ERROR..3=DEBUG.
pub fn parse_log_level(s: &str) -> Option<u8> {
    match s.trim().to_ascii_lowercase().as_str() {
        "error" | "err" => Some(0),
        "warn" | "warning" => Some(1),
        "info" => Some(2),
        "debug" | "trace" => Some(3),
        _ => None,
    }
}

fn parse_bool(s: &str) -> Option<bool> {
    match s.trim() {
        "1" | "true" | "on" | "yes" => Some(true),
        "0" | "false" | "off" | "no" => Some(false),
        _ => None,
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DaemonConfig {
    pub enabled: bool,
    pub log_level: u8,
    pub log_buffer_kb: usize,
    pub metrics_listen: String,
    pub dns_socket: String,
    pub ctl_socket: String,
    pub genl_family: String,
    pub spec_path: String,
    pub allow_unsigned_plugins: bool,
    /// Требовать корректный `plugin.json` перед запуском плагина-процесса.
    pub require_manifests: bool,
    /// Требовать `.minisig` у `plugin-<id>.json` (подпись типа manifest).
    pub require_manifest_signatures: bool,
    /// Требовать подписанный `index.json` и совпадение SHA256 файлов плагинов.
    pub require_index_signatures: bool,
    /// Путь каталога плагинов и его подписи (только локальные файлы).
    pub index_path: String,
    pub index_sig_path: String,
    /// Дополнительные uid/gid, которым разрешены ctl и DNS UDS (root — всегда).
    pub allowed_uids: Vec<u32>,
    pub allowed_gids: Vec<u32>,
    /// seccomp для всех плагинов + сброс uid/gid для dnsd (по умолчанию выключено).
    pub plugin_isolation: bool,
    /// Не-privileged uid/gid для dnsd при `plugin_isolation=1`.
    pub dnsd_uid: u32,
    pub dnsd_gid: u32,
    pub max_cache_entries: usize,
    pub min_ttl: u64,
    pub max_inspect_packets: u8,
}

impl Default for DaemonConfig {
    fn default() -> DaemonConfig {
        DaemonConfig {
            enabled: true,
            log_level: 1,
            log_buffer_kb: DEFAULT_LOG_BUFFER_KB,
            metrics_listen: String::from(DEFAULT_METRICS_LISTEN),
            dns_socket: String::from(DNS_SOCKET_PATH),
            ctl_socket: String::from(DEFAULT_CTL_SOCKET),
            genl_family: String::from(DEFAULT_GENL_FAMILY),
            spec_path: String::from(DEFAULT_SPEC_PATH),
            allow_unsigned_plugins: false,
            require_manifests: true,
            require_manifest_signatures: false,
            require_index_signatures: false,
            index_path: String::from(DEFAULT_INDEX_PATH),
            index_sig_path: String::from(DEFAULT_INDEX_SIG_PATH),
            allowed_uids: vec![0],
            allowed_gids: vec![0],
            plugin_isolation: false,
            dnsd_uid: DEFAULT_DNSD_UID,
            dnsd_gid: DEFAULT_DNSD_GID,
            max_cache_entries: DEFAULT_MAX_CACHE_ENTRIES,
            min_ttl: DEFAULT_MIN_TTL,
            max_inspect_packets: DEFAULT_MAX_INSPECT_PACKETS,
        }
    }
}

fn unquote(s: &str) -> &str {
    let s = s.trim();
    if s.len() >= 2
        && ((s.starts_with('\'') && s.ends_with('\'')) || (s.starts_with('"') && s.ends_with('"')))
    {
        &s[1..s.len() - 1]
    } else {
        s
    }
}

/// Список uid/gid через запятую (`0, 1000`); пустое значение = пустой список.
fn parse_id_list(value: &str) -> Option<Vec<u32>> {
    if value.is_empty() {
        return Some(Vec::new());
    }
    value
        .split(',')
        .map(|s| s.trim().parse::<u32>().ok())
        .collect()
}

/// Разбор содержимого `/etc/config/hiawan`. Пустой текст = значения по умолчанию.
pub fn parse_config(text: &str) -> Result<DaemonConfig, ConfigError> {
    if text.len() > MAX_CONFIG_BYTES {
        return Err(ConfigError::TooLarge(text.len()));
    }
    let mut cfg = DaemonConfig::default();
    for raw in text.lines() {
        let line = raw.split('#').next().unwrap_or("").trim();
        let mut words = line.split_whitespace();
        if words.next() != Some("option") {
            continue; // config/list/пустые строки — не наши ключи
        }
        let (Some(key), Some(value)) = (words.next(), words.next()) else {
            continue;
        };
        let value = unquote(value);
        match key {
            "enabled" => {
                cfg.enabled = parse_bool(value).ok_or_else(|| ConfigError::BadValue {
                    key: "enabled",
                    value: value.into(),
                })?;
            }
            "log_level" => {
                cfg.log_level = parse_log_level(value).ok_or_else(|| ConfigError::BadValue {
                    key: "log_level",
                    value: value.into(),
                })?;
            }
            "log_buffer_kb" => {
                let kb: usize = value.parse().map_err(|_| ConfigError::BadValue {
                    key: "log_buffer_kb",
                    value: value.into(),
                })?;
                // Строгая валидация: диапазон + степень двойки, чтобы ring-buffer
                // мог использовать маску & (slots-1) без медленного % на MIPS32.
                if !(MIN_LOG_BUFFER_KB..=MAX_LOG_BUFFER_KB).contains(&kb) || !kb.is_power_of_two() {
                    return Err(ConfigError::BadValue {
                        key: "log_buffer_kb",
                        value: value.into(),
                    });
                }
                cfg.log_buffer_kb = kb;
            }
            "metrics_listen" => cfg.metrics_listen = value.into(),
            "dns_socket" => cfg.dns_socket = value.into(),
            "ctl_socket" => cfg.ctl_socket = value.into(),
            "genl_family" => cfg.genl_family = value.into(),
            "spec_path" => cfg.spec_path = value.into(),
            "allow_unsigned_plugins" => {
                cfg.allow_unsigned_plugins =
                    parse_bool(value).ok_or_else(|| ConfigError::BadValue {
                        key: "allow_unsigned_plugins",
                        value: value.into(),
                    })?;
            }
            "require_manifests" => {
                cfg.require_manifests = parse_bool(value).ok_or_else(|| ConfigError::BadValue {
                    key: "require_manifests",
                    value: value.into(),
                })?;
            }
            "require_manifest_signatures" => {
                cfg.require_manifest_signatures =
                    parse_bool(value).ok_or_else(|| ConfigError::BadValue {
                        key: "require_manifest_signatures",
                        value: value.into(),
                    })?;
            }
            "require_index_signatures" => {
                cfg.require_index_signatures =
                    parse_bool(value).ok_or_else(|| ConfigError::BadValue {
                        key: "require_index_signatures",
                        value: value.into(),
                    })?;
            }
            "index_path" => cfg.index_path = value.into(),
            "index_sig_path" => cfg.index_sig_path = value.into(),
            "allowed_uids" => {
                cfg.allowed_uids = parse_id_list(value).ok_or_else(|| ConfigError::BadValue {
                    key: "allowed_uids",
                    value: value.into(),
                })?;
            }
            "allowed_gids" => {
                cfg.allowed_gids = parse_id_list(value).ok_or_else(|| ConfigError::BadValue {
                    key: "allowed_gids",
                    value: value.into(),
                })?;
            }
            "plugin_isolation" => {
                cfg.plugin_isolation = parse_bool(value).ok_or_else(|| ConfigError::BadValue {
                    key: "plugin_isolation",
                    value: value.into(),
                })?;
            }
            "dnsd_uid" => {
                let id: u32 = value.parse().map_err(|_| ConfigError::BadValue {
                    key: "dnsd_uid",
                    value: value.into(),
                })?;
                if id == 0 {
                    return Err(ConfigError::BadValue {
                        key: "dnsd_uid",
                        value: value.into(),
                    });
                }
                cfg.dnsd_uid = id;
            }
            "dnsd_gid" => {
                let id: u32 = value.parse().map_err(|_| ConfigError::BadValue {
                    key: "dnsd_gid",
                    value: value.into(),
                })?;
                if id == 0 {
                    return Err(ConfigError::BadValue {
                        key: "dnsd_gid",
                        value: value.into(),
                    });
                }
                cfg.dnsd_gid = id;
            }
            "max_cache_entries" => {
                cfg.max_cache_entries = value.parse().map_err(|_| ConfigError::BadValue {
                    key: "max_cache_entries",
                    value: value.into(),
                })?;
            }
            "min_ttl" => {
                cfg.min_ttl = value.parse().map_err(|_| ConfigError::BadValue {
                    key: "min_ttl",
                    value: value.into(),
                })?;
            }
            "max_inspect_packets" => {
                cfg.max_inspect_packets = value.parse().map_err(|_| ConfigError::BadValue {
                    key: "max_inspect_packets",
                    value: value.into(),
                })?;
            }
            _ => {} // forward-совместимость
        }
    }
    Ok(cfg)
}

#[cfg(test)]
mod tests;
