//! Конфиг `plugin-box`, вынесенный из `plugins.rs` по лимиту строк.

use std::string::String;
use std::vec::Vec;

/// Конфиг резидентного `plugin-box`: готовый JSON для его `config.json`.
#[derive(Clone, PartialEq, Eq)]
pub struct BoxPluginConfig {
    pub output_name: String,
    pub profile_json: String,
    pub route_id: u8,
}

impl std::fmt::Debug for BoxPluginConfig {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("BoxPluginConfig")
            .field("output_name", &self.output_name)
            .field("profile_json", &"<redacted>")
            .field("route_id", &self.route_id)
            .finish()
    }
}

/// Извлечь конфиги `plugin-box`. `route_id` продолжает нумерацию туннелей,
/// чтобы `fwmark`/таблица не коллизировали с fptn.
pub fn extract_box_configs(
    spec: &hiawan_core::model::Spec,
    first_route_id: u8,
) -> Vec<BoxPluginConfig> {
    let mut out = Vec::new();
    let mut next = first_route_id;
    for (name, output) in &spec.outputs {
        if output.kind != hiawan_core::model::OutputKind::Plugin
            || output.plugin.as_deref() != Some("box")
        {
            continue;
        }
        let Some(b) = &output.box_config else {
            continue;
        };
        let profile = serde_json::json!({
            "engine": b.engine,
            "outbound_kind": b.outbound_kind,
            "server": b.server,
            "port": b.port,
            "credential": b.credential,
            "listen": b.listen,
            "external_bin": b.external_bin,
            "external_format": b.external_format,
            "domains_file": b.domains_file,
            "fwmark": ((next as u32) << 16),
        })
        .to_string();
        out.push(BoxPluginConfig {
            output_name: name.clone(),
            profile_json: profile,
            route_id: next,
        });
        next = next.saturating_add(1);
    }
    out
}
