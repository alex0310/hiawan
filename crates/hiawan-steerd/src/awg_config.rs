//! Конфиг короткоживущего конфигуратора `plugin-awg`.
//!
//! Вынесен из `plugins.rs`: все поля AWG 3.x должны дойти до
//! `/run/hiawan/plugins/awg/config.json` (0600) без потерь — иначе importer
//! сохранит `I1`/`HeaderProtectionKey` в спеке, но плагин их не увидит.

use alloc::string::String;
use alloc::vec::Vec;
use hiawan_core::model::{Output, OutputKind, Spec};
use serde::Serialize;

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct AwgPluginConfig {
    #[serde(skip_serializing)]
    pub output_name: String,
    pub iface: String,
    pub driver: String,
    pub private_key: String,
    pub peer_public_key: String,
    pub endpoint: String,
    pub address: Vec<String>,
    pub allowed_ips: Vec<String>,
    pub dns: Vec<String>,
    pub mtu: u16,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub listen_port: Option<u16>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub fwmark: Option<u32>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub table: Option<u32>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub persistent_keepalive: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub jc: Option<u32>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub jmin: Option<u32>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub jmax: Option<u32>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub s1: Option<u32>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub s2: Option<u32>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub s3: Option<u32>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub s4: Option<u32>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub h1: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub h2: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub h3: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub h4: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub i1: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub i2: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub i3: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub i4: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub i5: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub header_protection_key: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub content_padding_addition: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub rekey_after_time: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub rekey_timeout: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub reject_after_time: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub keepalive_timeout: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub max_handshake_attempts: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub random_trailers: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub disable_cookies: Option<String>,
}

fn is_awg(output: &Output) -> bool {
    output.kind == OutputKind::Plugin && output.plugin.as_deref() == Some("awg")
}

/// Извлечь единственный awg-output в конфиг конфигуратора.
pub fn extract_awg_config(spec: &Spec) -> Option<AwgPluginConfig> {
    let (name, output) = spec.outputs.iter().find(|(_, o)| is_awg(o))?;
    Some(AwgPluginConfig {
        output_name: name.clone(),
        iface: output.iface.clone().unwrap_or_default(),
        driver: output.driver.clone().unwrap_or_default(),
        private_key: output.private_key.clone().unwrap_or_default(),
        peer_public_key: output.peer_public_key.clone().unwrap_or_default(),
        endpoint: output.endpoint.clone().unwrap_or_default(),
        address: output.address.clone(),
        allowed_ips: output.allowed_ips.clone(),
        dns: output.dns.clone(),
        mtu: output.mtu.unwrap_or(1280),
        listen_port: output.listen_port,
        fwmark: output.fwmark,
        table: output.table,
        persistent_keepalive: output.persistent_keepalive.clone(),
        jc: output.jc,
        jmin: output.jmin,
        jmax: output.jmax,
        s1: output.s1,
        s2: output.s2,
        s3: output.s3,
        s4: output.s4,
        h1: output.h1.clone(),
        h2: output.h2.clone(),
        h3: output.h3.clone(),
        h4: output.h4.clone(),
        i1: output.i1.clone(),
        i2: output.i2.clone(),
        i3: output.i3.clone(),
        i4: output.i4.clone(),
        i5: output.i5.clone(),
        header_protection_key: output.header_protection_key.clone(),
        content_padding_addition: output.content_padding_addition.clone(),
        rekey_after_time: output.rekey_after_time.clone(),
        rekey_timeout: output.rekey_timeout.clone(),
        reject_after_time: output.reject_after_time.clone(),
        keepalive_timeout: output.keepalive_timeout.clone(),
        max_handshake_attempts: output.max_handshake_attempts.clone(),
        random_trailers: output.random_trailers.clone(),
        disable_cookies: output.disable_cookies.clone(),
    })
}
