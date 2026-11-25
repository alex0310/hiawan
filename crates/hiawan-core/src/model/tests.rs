//! Unit-тесты модели: десериализация каждого типа и `unexpected_fields()`.

use super::*;
use alloc::string::ToString;
use alloc::vec;

fn minimal_spec_json() -> &'static str {
    r#"{
      "version": 2,
      "lan": { "devices": ["br-lan"] },
      "outputs": { "direct": { "kind": "direct" } },
      "rules": [ { "name": "all", "out": "direct" } ]
    }"#
}

#[test]
fn parses_minimal_spec() {
    let s: Spec = serde_json::from_str(minimal_spec_json()).unwrap();
    assert_eq!(s.version, 2);
    assert_eq!(s.lan.devices, vec!["br-lan".to_string()]);
    assert!(s.clients.is_empty());
    assert!(s.lists.is_empty());
    assert_eq!(s.outputs.len(), 1);
    assert_eq!(s.outputs["direct"].kind, OutputKind::Direct);
    assert_eq!(s.rules.len(), 1);
    assert_eq!(s.rules[0].out, "direct");
    assert!(s.dns.is_none());
    assert!(s.metrics.is_none());
    assert!(s.plugins.is_none());
    assert!(s.external.is_none());
    assert!(s.masque.is_none());
}

#[test]
fn parses_masque_section() {
    let json = minimal_spec_json().replace(
        "\"rules\"",
        "\"masque\":{\"enabled\":true,\"config\":\"/etc/hiawan/mq.json\"},\"rules\"",
    );
    let s: Spec = serde_json::from_str(&json).unwrap();
    let m = s.masque.unwrap();
    assert!(m.enabled);
    assert_eq!(m.config.as_deref(), Some("/etc/hiawan/mq.json"));
    let empty: Masque = serde_json::from_str("{}").unwrap();
    assert!(!empty.enabled);
    assert!(empty.config.is_none());
}

#[test]
fn rejects_unknown_root_key() {
    let json = minimal_spec_json().replace("\"version\": 2", "\"version\": 2, \"typo\": 1");
    assert!(serde_json::from_str::<Spec>(&json).is_err());
}

#[test]
fn rejects_unknown_nested_key() {
    let json = minimal_spec_json().replace("\"br-lan\"", "\"br-lan\", \"typo\": 1");
    assert!(serde_json::from_str::<Spec>(&json).is_err());
}

#[test]
fn parses_all_enum_values() {
    let kinds: Vec<OutputKind> =
        serde_json::from_str(r#"["direct","interface","plugin","group"]"#).unwrap();
    assert_eq!(
        kinds,
        vec![
            OutputKind::Direct,
            OutputKind::Interface,
            OutputKind::Plugin,
            OutputKind::Group
        ]
    );
    let picks: Vec<Pick> =
        serde_json::from_str(r#"["order","latency","manual","balance"]"#).unwrap();
    assert_eq!(
        picks,
        vec![Pick::Order, Pick::Latency, Pick::Manual, Pick::Balance]
    );
    let on_fail: Vec<OnFail> = serde_json::from_str(r#"["drop","direct","fallback"]"#).unwrap();
    assert_eq!(
        on_fail,
        vec![OnFail::Drop, OnFail::Direct, OnFail::Fallback]
    );
    let families: Vec<Family> = serde_json::from_str(r#"["4","6","both"]"#).unwrap();
    assert_eq!(families, vec![Family::V4, Family::V6, Family::Both]);
}

#[test]
fn parses_client_and_list_defaults() {
    let c: Client = serde_json::from_str(r#"{"mac":["aa:bb"]}"#).unwrap();
    assert_eq!(c.mac, vec!["aa:bb".to_string()]);
    assert!(c.addr.is_empty());
    let l: List = serde_json::from_str(r#"{}"#).unwrap();
    assert!(l.prefixes_file.is_none());
    assert!(l.domains_file.is_none());
    assert!(l.proto.is_none());
    assert!(l.ports.is_none());
}

#[test]
fn parses_dns_metrics_plugins_external() {
    let d: Dns = serde_json::from_str(
        r#"{"fakeip":"198.18.0.0/15","servers":[{"address":"udp://1.1.1.1:53","detour":"direct"}]}"#,
    )
    .unwrap();
    assert_eq!(d.fakeip, "198.18.0.0/15");
    assert_eq!(d.servers[0].detour.as_deref(), Some("direct"));
    assert!(!d.cache);
    let m: Metrics =
        serde_json::from_str(r#"{"listen":"127.0.0.1:9842","path":"/metrics"}"#).unwrap();
    assert_eq!(m.listen, "127.0.0.1:9842");
    assert_eq!(m.path, "/metrics");
    let p: Plugins = serde_json::from_str(r#"{"allow":["dnsd","fptn"]}"#).unwrap();
    assert_eq!(p.allow, vec!["dnsd".to_string(), "fptn".to_string()]);
    let e: External = serde_json::from_str(r#"{"desync_marks":["0x10000"]}"#).unwrap();
    assert_eq!(e.desync_marks, vec!["0x10000".to_string()]);
    let e2: External = serde_json::from_str(r#"{}"#).unwrap();
    assert!(e2.desync_marks.is_empty());
}

#[test]
fn one_or_many_as_slice_and_items() {
    let one: OneOrMany = serde_json::from_str(r#""work""#).unwrap();
    assert_eq!(one.as_slice(), ["work".to_string()]);
    assert_eq!(one.items(), vec!["work"]);
    let many: OneOrMany = serde_json::from_str(r#"["work","voice"]"#).unwrap();
    assert_eq!(many.as_slice(), ["work".to_string(), "voice".to_string()]);
    assert_eq!(many.items(), vec!["work", "voice"]);
    let empty: OneOrMany = serde_json::from_str(r#"[]"#).unwrap();
    assert!(empty.as_slice().is_empty());
    assert!(empty.items().is_empty());
}

#[test]
fn rule_for_and_to_parsed() {
    let r: Rule = serde_json::from_str(
        r#"{"name":"kids","for":"kids","to":["work","voice"],"out":"res","family":"both"}"#,
    )
    .unwrap();
    assert_eq!(r.client.as_deref(), Some("kids"));
    assert_eq!(r.to.as_ref().unwrap().items(), vec!["work", "voice"]);
    assert_eq!(r.family, Some(Family::Both));
}

fn output_with(kind: &str, extra: &str) -> Output {
    let json = alloc::format!(
        "{{\"kind\":\"{}\"{}{}}}",
        kind,
        if extra.is_empty() { "" } else { "," },
        extra
    );
    serde_json::from_str(&json).unwrap()
}

#[test]
fn direct_rejects_foreign_fields() {
    let o = output_with(
        "direct",
        "\"device\":\"wg0\",\"plugin\":\"fptn\",\"pick\":\"order\"",
    );
    let bad = o.unexpected_fields();
    assert!(bad.contains(&"device"));
    assert!(bad.contains(&"plugin"));
    assert!(bad.contains(&"pick"));
}

#[test]
fn interface_accepts_device_rejects_plugin() {
    let o = output_with("interface", "\"device\":\"wg0\",\"on_fail\":\"drop\"");
    assert!(o.unexpected_fields().is_empty());
    let o2 = output_with("interface", "\"plugin\":\"fptn\"");
    assert_eq!(o2.unexpected_fields(), vec!["plugin"]);
}

#[test]
fn plugin_accepts_fptn_fields_rejects_device() {
    let o = output_with(
        "plugin",
        "\"plugin\":\"fptn\",\"access_token\":\"fptn:abc\",\"vpn_dns\":\"172.20.0.1\"",
    );
    assert!(o.unexpected_fields().is_empty());
    let o2 = output_with("plugin", "\"device\":\"tun0\"");
    assert_eq!(o2.unexpected_fields(), vec!["device"]);
}

#[test]
fn group_accepts_members_rejects_access_token() {
    let o = output_with(
        "group",
        "\"pick\":\"latency\",\"members\":[\"a\",\"b\"],\"tolerance\":50",
    );
    assert!(o.unexpected_fields().is_empty());
    let o2 = output_with("group", "\"access_token\":\"x\"");
    assert_eq!(o2.unexpected_fields(), vec!["access_token"]);
}

#[test]
fn common_fields_are_not_reported_as_unexpected() {
    let o = output_with("direct", "\"on_fail\":\"drop\",\"over\":\"wg0\"");
    assert!(o.unexpected_fields().is_empty());
}
