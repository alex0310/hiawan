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
    // AWG/WG: конфигуратор `plugin-awg` (короткоживущий, только kmod).
    #[serde(default)]
    pub iface: Option<String>,
    #[serde(default)]
    pub driver: Option<String>,
    #[serde(default)]
    pub address: Vec<String>,
    #[serde(default)]
    pub allowed_ips: Vec<String>,
    #[serde(default)]
    pub dns: Vec<String>,
    #[serde(default)]
    pub mtu: Option<u16>,
    #[serde(default)]
    pub listen_port: Option<u16>,
    #[serde(default)]
    pub fwmark: Option<u32>,
    #[serde(default)]
    pub table: Option<u32>,
    #[serde(default, deserialize_with = "crate::awg_range::de_opt")]
    pub persistent_keepalive: Option<String>,
    #[serde(default)]
    pub jc: Option<u32>,
    #[serde(default)]
    pub jmin: Option<u32>,
    #[serde(default)]
    pub jmax: Option<u32>,
    #[serde(default)]
    pub s1: Option<u32>,
    #[serde(default)]
    pub s2: Option<u32>,
    // AWG 3.x: одиночное число или range `lower-upper` (десериализатор
    // приводит число к строке, сохраняя совместимость со старыми спеками).
    #[serde(default, deserialize_with = "crate::awg_range::de_opt")]
    pub h1: Option<String>,
    #[serde(default, deserialize_with = "crate::awg_range::de_opt")]
    pub h2: Option<String>,
    #[serde(default, deserialize_with = "crate::awg_range::de_opt")]
    pub h3: Option<String>,
    #[serde(default, deserialize_with = "crate::awg_range::de_opt")]
    pub h4: Option<String>,
    #[serde(default)]
    pub s3: Option<u32>,
    #[serde(default)]
    pub s4: Option<u32>,
    #[serde(default)]
    pub i1: Option<String>,
    #[serde(default)]
    pub i2: Option<String>,
    #[serde(default)]
    pub i3: Option<String>,
    #[serde(default)]
    pub i4: Option<String>,
    #[serde(default)]
    pub i5: Option<String>,
    // AWG 3.1: заголовки/тайминги/булевы флаги (значения — строкой, как в
    // `awg setconf`; range допустимы для всех числовых полей).
    #[serde(default)]
    pub header_protection_key: Option<String>,
    #[serde(default, deserialize_with = "crate::awg_range::de_opt")]
    pub content_padding_addition: Option<String>,
    #[serde(default, deserialize_with = "crate::awg_range::de_opt")]
    pub rekey_after_time: Option<String>,
    #[serde(default, deserialize_with = "crate::awg_range::de_opt")]
    pub rekey_timeout: Option<String>,
    #[serde(default, deserialize_with = "crate::awg_range::de_opt")]
    pub reject_after_time: Option<String>,
    #[serde(default, deserialize_with = "crate::awg_range::de_opt")]
    pub keepalive_timeout: Option<String>,
    #[serde(default, deserialize_with = "crate::awg_range::de_opt")]
    pub max_handshake_attempts: Option<String>,
    #[serde(default, deserialize_with = "crate::awg_range::de_opt")]
    pub random_trailers: Option<String>,
    #[serde(default, deserialize_with = "crate::awg_range::de_opt")]
    pub disable_cookies: Option<String>,
}

/// Ключи конфигуратора AWG: допустимы только для `kind=plugin, plugin=awg`.
pub const AWG_FIELDS: &[&str] = &[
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

/// Поля, допустимые для каждого вида выхода. Возвращает имена чужих ключей,
/// найденных в структуре (используется `spec.rs` для отказа с позицией).
impl Output {
    pub fn awg_field_present(&self, name: &str) -> bool {
        match name {
            "iface" => self.iface.is_some(),
            "driver" => self.driver.is_some(),
            "address" => !self.address.is_empty(),
            "allowed_ips" => !self.allowed_ips.is_empty(),
            "dns" => !self.dns.is_empty(),
            "mtu" => self.mtu.is_some(),
            "listen_port" => self.listen_port.is_some(),
            "fwmark" => self.fwmark.is_some(),
            "table" => self.table.is_some(),
            "persistent_keepalive" => self.persistent_keepalive.is_some(),
            "jc" => self.jc.is_some(),
            "jmin" => self.jmin.is_some(),
            "jmax" => self.jmax.is_some(),
            "s1" => self.s1.is_some(),
            "s2" => self.s2.is_some(),
            "h1" => self.h1.is_some(),
            "h2" => self.h2.is_some(),
            "h3" => self.h3.is_some(),
            "h4" => self.h4.is_some(),
            "s3" => self.s3.is_some(),
            "s4" => self.s4.is_some(),
            "i1" => self.i1.is_some(),
            "i2" => self.i2.is_some(),
            "i3" => self.i3.is_some(),
            "i4" => self.i4.is_some(),
            "i5" => self.i5.is_some(),
            "header_protection_key" => self.header_protection_key.is_some(),
            "content_padding_addition" => self.content_padding_addition.is_some(),
            "rekey_after_time" => self.rekey_after_time.is_some(),
            "rekey_timeout" => self.rekey_timeout.is_some(),
            "reject_after_time" => self.reject_after_time.is_some(),
            "keepalive_timeout" => self.keepalive_timeout.is_some(),
            "max_handshake_attempts" => self.max_handshake_attempts.is_some(),
            "random_trailers" => self.random_trailers.is_some(),
            "disable_cookies" => self.disable_cookies.is_some(),
            _ => false,
        }
    }

    /// Присутствующие AWG-ключи (для запрета чужих plugin-ов и родов вывода).
    pub fn awg_fields_present(&self) -> Vec<&'static str> {
        AWG_FIELDS
            .iter()
            .copied()
            .filter(|name| self.awg_field_present(name))
            .collect()
    }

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
        if self.kind != OutputKind::Plugin {
            out.extend(self.awg_fields_present());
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
