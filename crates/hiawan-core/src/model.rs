//! Модель JSON-спеки. Одна ответственность: типы данных и их десериализация.
//! Валидация ссылок, циклов и допустимости полей живёт в `spec.rs` и `compile.rs`.

use alloc::collections::BTreeMap;
use alloc::string::String;
use alloc::vec::Vec;
use serde::Deserialize;

pub type Name = String;

/// Корень спеки. `deny_unknown_fields` на каждом уровне даёт строгий отказ
/// на неизвестный ключ с позицией от `serde_json`.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Spec {
    pub version: u8,
    pub lan: Lan,
    #[serde(default)]
    pub clients: BTreeMap<Name, Client>,
    #[serde(default)]
    pub lists: BTreeMap<Name, List>,
    pub outputs: BTreeMap<Name, Output>,
    #[serde(default)]
    pub rules: Vec<Rule>,
    #[serde(default)]
    pub dns: Option<Dns>,
    #[serde(default)]
    pub metrics: Option<Metrics>,
    #[serde(default)]
    pub plugins: Option<Plugins>,
    #[serde(default)]
    pub external: Option<External>,
    /// Управляемый демоном MASQUE-транспорт. Секреты здесь не хранятся:
    /// `config` — путь к приватному профилю с правами 0600.
    #[serde(default)]
    pub masque: Option<Masque>,
}

#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Lan {
    pub devices: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Deserialize, Default)]
#[serde(deny_unknown_fields)]
pub struct Client {
    #[serde(default)]
    pub mac: Vec<String>,
    #[serde(default)]
    pub addr: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Deserialize, Default)]
#[serde(deny_unknown_fields)]
pub struct List {
    #[serde(default)]
    pub prefixes_file: Option<String>,
    #[serde(default)]
    pub domains_file: Option<String>,
    #[serde(default)]
    pub proto: Option<String>,
    #[serde(default)]
    pub ports: Option<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum OutputKind {
    Direct,
    Interface,
    Plugin,
    Group,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Pick {
    Order,
    Latency,
    Manual,
    Balance,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum OnFail {
    Drop,
    Direct,
    Fallback,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
pub enum Family {
    #[serde(rename = "4")]
    V4,
    #[serde(rename = "6")]
    V6,
    #[serde(rename = "both")]
    Both,
}

/// Одно значение или список — по контракту спеки §4.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(untagged)]
pub enum OneOrMany {
    One(String),
    Many(Vec<String>),
}

impl OneOrMany {
    pub fn as_slice(&self) -> &[String] {
        match self {
            OneOrMany::Many(v) => v,
            OneOrMany::One(s) => core::slice::from_ref(s),
        }
    }

    pub fn items(&self) -> Vec<&str> {
        match self {
            OneOrMany::One(s) => alloc::vec![s.as_str()],
            OneOrMany::Many(v) => v.iter().map(|s| s.as_str()).collect(),
        }
    }
}

/// Все виды выхода описаны одной структурой: это позволяет `deny_unknown_fields`
/// отсечь опечатку, а `unexpected_fields()` — ключ чужого вида (§4).
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Output {
    pub kind: OutputKind,
    #[serde(default)]
    pub device: Option<String>,
    #[serde(default)]
    pub on_fail: Option<OnFail>,
    #[serde(default)]
    pub plugin: Option<String>,
    #[serde(default)]
    pub over: Option<String>,
    #[serde(default)]
    pub nodes: Vec<u32>,
    #[serde(default)]
    pub pick: Option<Pick>,
    #[serde(default)]
    pub members: Vec<String>,
    #[serde(default)]
    pub tolerance: Option<u32>,
    #[serde(default)]
    pub default: Option<String>,
    #[serde(default)]
    pub access_token: Option<String>,
    #[serde(default)]
    pub preferred_server: Option<String>,
    #[serde(default)]
    pub sni: Option<String>,
    #[serde(default)]
    pub bypass_method: Option<String>,
    #[serde(default)]
    pub connection_strategy: Option<String>,
    #[serde(default)]
    pub tun_interface_name: Option<String>,
    #[serde(default)]
    pub mtu_size: Option<u32>,
    #[serde(default)]
    pub tunnel_lifetime: Option<String>,
    #[serde(default)]
    pub keepalive_idle: Option<u32>,
    #[serde(default)]
    pub enable_split_tunnel: Option<bool>,
    #[serde(default)]
    pub split_tunnel_mode: Option<String>,
    #[serde(default)]
    pub split_tunnel_domains_file: Option<String>,
    #[serde(default)]
    pub exclude_tunnel_networks: Vec<String>,
    #[serde(default)]
    pub vpn_dns: Option<String>,
    #[serde(default)]
    pub private_key: Option<String>,
    #[serde(default)]
    pub peer_public_key: Option<String>,
    #[serde(default)]
    pub endpoint: Option<String>,
    #[serde(default)]
    pub reserved: Option<String>,
}

/// Поля, допустимые для каждого вида выхода. Возвращает имена чужих ключей,
/// найденных в структуре (используется `spec.rs` для отказа с позицией).
impl Output {
    pub fn unexpected_fields(&self) -> Vec<&'static str> {
        let per_kind: &[(&str, bool)] = match self.kind {
            OutputKind::Direct => &[
                ("device", self.device.is_some()),
                ("plugin", self.plugin.is_some()),
                ("nodes", !self.nodes.is_empty()),
                ("pick", self.pick.is_some()),
                ("members", !self.members.is_empty()),
                ("tolerance", self.tolerance.is_some()),
                ("default", self.default.is_some()),
                ("private_key", self.private_key.is_some()),
                ("endpoint", self.endpoint.is_some()),
            ],
            OutputKind::Interface => &[
                ("plugin", self.plugin.is_some()),
                ("nodes", !self.nodes.is_empty()),
                ("pick", self.pick.is_some()),
                ("members", !self.members.is_empty()),
                ("tolerance", self.tolerance.is_some()),
                ("default", self.default.is_some()),
                ("access_token", self.access_token.is_some()),
            ],
            OutputKind::Plugin => &[
                ("device", self.device.is_some()),
                ("pick", self.pick.is_some()),
                ("members", !self.members.is_empty()),
                ("tolerance", self.tolerance.is_some()),
                ("default", self.default.is_some()),
            ],
            OutputKind::Group => &[
                ("device", self.device.is_some()),
                ("plugin", self.plugin.is_some()),
                ("nodes", !self.nodes.is_empty()),
                ("access_token", self.access_token.is_some()),
                ("private_key", self.private_key.is_some()),
                ("endpoint", self.endpoint.is_some()),
            ],
        };
        let mut out = Vec::new();
        for (name, present) in per_kind.iter() {
            if *present {
                out.push(*name);
            }
        }
        out
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Rule {
    pub name: String,
    #[serde(rename = "for", default)]
    pub client: Option<String>,
    #[serde(default)]
    pub to: Option<OneOrMany>,
    pub out: String,
    #[serde(default)]
    pub family: Option<Family>,
}

#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Dns {
    pub fakeip: String,
    pub servers: Vec<DnsServer>,
    #[serde(default)]
    pub cache: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DnsServer {
    pub address: String,
    #[serde(default)]
    pub protocol: Option<String>,
    #[serde(default)]
    pub port: Option<u16>,
    #[serde(default)]
    pub sni: Option<String>,
    #[serde(default)]
    pub path: Option<String>,
    #[serde(default)]
    pub detour: Option<String>,
    #[serde(default)]
    pub origin_url: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Metrics {
    pub listen: String,
    pub path: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Plugins {
    pub allow: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Deserialize, Default)]
#[serde(deny_unknown_fields)]
pub struct External {
    #[serde(default)]
    pub desync_marks: Vec<String>,
}

/// Раздел `masque`: демон поднимает/опускает transports только по этой секции.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize, Default)]
#[serde(deny_unknown_fields)]
pub struct Masque {
    #[serde(default)]
    pub enabled: bool,
    /// Путь к профилю с токеном/ключом. `None` — значение по умолчанию CLI.
    #[serde(default)]
    pub config: Option<String>,
}

#[cfg(test)]
mod tests;
