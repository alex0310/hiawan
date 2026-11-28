//! Тесты извлечения конфигов `plugin-box` (вынесено по лимиту 500 строк).

use super::*;

#[test]
fn box_configs_are_extracted_with_route_ids_and_full_profile() {
    let text = r#"{
  "version": 2,
  "lan": { "devices": ["br-lan"] },
  "outputs": {
    "direct": { "kind": "direct" },
    "f": { "kind": "plugin", "plugin": "fptn", "access_token": "t" },
    "b1": { "kind": "plugin", "plugin": "box", "box": {
      "engine": "light", "outbound_kind": "socks5", "server": "127.0.0.1",
      "port": 1080, "credential": "SECRET", "listen": "127.0.0.1:1081",
      "domains_file": "split.txt" } },
    "b2": { "kind": "plugin", "plugin": "box", "box": {
      "engine": "external", "outbound_kind": "vless", "server": "example.org",
      "port": 443, "credential": "SECRET2", "external_bin": "/usr/bin/xray",
      "external_format": "sing-box" } }
  },
  "rules": [ { "name": "all", "out": "direct" } ],
  "plugins": { "allow": ["fptn", "box"] }
}"#;
    let spec = hiawan_core::spec::parse_spec(text).unwrap();
    let configs = extract_box_configs(&spec, 2);
    assert_eq!(configs.len(), 2);
    assert_eq!(configs[0].output_name, "b1");
    assert_eq!(configs[0].route_id, 2);
    let profile: serde_json::Value = serde_json::from_str(&configs[0].profile_json).unwrap();
    assert_eq!(profile["fwmark"], 2u64 << 16);
    assert_eq!(profile["server"], "127.0.0.1");
    assert_eq!(profile["credential"], "SECRET");
    assert_eq!(profile["domains_file"], "split.txt");
    assert_eq!(profile["outbound_kind"], "socks5");
    assert_eq!(configs[1].output_name, "b2");
    assert_eq!(configs[1].route_id, 3);
    let external: serde_json::Value = serde_json::from_str(&configs[1].profile_json).unwrap();
    assert_eq!(external["engine"], "external");
    assert_eq!(external["outbound_kind"], "vless");
    assert_eq!(external["fwmark"], 3u64 << 16);
}
