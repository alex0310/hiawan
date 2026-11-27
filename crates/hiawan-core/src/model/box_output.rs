//! Конфигурация `plugin-box` в JSON-спеке (§10.1 ТЗ).
//! Вынесена из `model.rs` по лимиту 500 строк на файл.

use alloc::string::{String, ToString};
use serde::Deserialize;

/// `credential` — секрет: в `0600`, маскируется в логах/снимках.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct BoxOutput {
    #[serde(default = "default_box_engine")]
    pub engine: String,
    #[serde(default = "default_box_outbound")]
    pub outbound_kind: String,
    pub server: String,
    pub port: u16,
    pub credential: String,
    #[serde(default)]
    pub listen: Option<String>,
    #[serde(default)]
    pub external_bin: Option<String>,
    #[serde(default)]
    pub external_format: Option<String>,
    /// Внешний список доменов для hostname-split в лёгком срезе.
    #[serde(default)]
    pub domains_file: Option<String>,
}

fn default_box_engine() -> String {
    "light".to_string()
}

fn default_box_outbound() -> String {
    "socks5".to_string()
}
