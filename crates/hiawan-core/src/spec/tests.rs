//! Unit-тесты строгого разбора спеки.

use super::*;
use crate::model::Pick;
use alloc::string::ToString;
use alloc::vec;

const MIN: &str = r#"{
  "version": 2,
  "lan": { "devices": ["br-lan"] },
  "outputs": { "direct": { "kind": "direct" } },
  "rules": [ { "name": "all", "out": "direct" } ]
}"#;

#[test]
fn error_new_and_display() {
    let e = SpecError::new(3, 7, "тест".to_string());
    assert_eq!(e.line, 3);
    assert_eq!(e.column, 7);
    assert_eq!(e.message, "тест");
    assert_eq!(e.to_string(), "spec:3:7: тест");
}

#[test]
fn position_of_finds_key_on_first_line() {
    assert_eq!(position_of("{\"version\": 2}", "version"), (1, 2));
}

#[test]
fn position_of_finds_key_on_third_line() {
    let text = "a\nb\n  \"out\": \"direct\"";
    assert_eq!(position_of(text, "out"), (3, 3));
}

#[test]
fn position_of_missing_key_defaults_to_start() {
    assert_eq!(position_of("abc", "missing"), (1, 1));
}

#[test]
fn valid_name_accepts_and_rejects() {
    for good in ["wg0", "a.b-c_D", "x"] {
        assert!(valid_name(good), "{good}");
    }
    for bad in ["", "-lead", ".", "..", "иван", "a/b", "a b"] {
        assert!(!valid_name(bad), "{bad}");
    }
    assert!(!valid_name(&"x".repeat(32)));
    assert!(valid_name(&"x".repeat(31)));
}

#[test]
fn parses_minimal_spec() {
    let s = parse_spec(MIN).unwrap();
    assert_eq!(s.version, 2);
    assert_eq!(s.lan.devices[0], "br-lan");
}

#[test]
fn parses_full_example_from_prompt() {
    let json = r#"{
      "version": 2,
      "lan": { "devices": ["br-lan"] },
      "clients": { "kids": { "mac": ["aa:bb:cc:dd:ee:01"] } },
      "lists": { "work": { "prefixes_file": "lists/work.lst" } },
      "outputs": {
        "direct": { "kind": "direct" },
        "wg0": { "kind": "interface", "device": "wg0", "on_fail": "drop" },
        "fptn": { "kind": "plugin", "plugin": "fptn", "access_token": "fptn:abc" },
        "res": { "kind": "group", "pick": "latency", "members": ["direct","wg0"] }
      },
      "rules": [ { "name": "blocklist", "for": "kids", "to": "work", "out": "res", "family": "both" } ],
      "dns": { "fakeip": "198.18.0.0/15", "servers": [ { "address": "udp://1.1.1.1:53" } ] },
      "metrics": { "listen": "127.0.0.1:9842", "path": "/metrics" },
      "plugins": { "allow": ["direct","interface","group","fptn"] },
      "external": { "desync_marks": ["0x10000"] }
    }"#;
    let s = parse_spec(json).unwrap();
    assert_eq!(s.outputs.len(), 4);
    assert_eq!(s.outputs["res"].pick, Some(Pick::Latency));
    assert_eq!(s.rules[0].to.as_ref().unwrap().items(), vec!["work"]);
}

#[test]
fn syntax_error_has_line_and_column() {
    let e = parse_spec("{ not json").unwrap_err();
    assert!(e.line >= 1);
    assert!(e.column >= 1);
    assert!(!e.message.is_empty());
}

#[test]
fn wrong_version_is_rejected_with_position() {
    let json = MIN.replace("\"version\": 2", "\"version\": 1");
    let e = parse_spec(&json).unwrap_err();
    assert!(e.message.contains("version: 2"));
    assert_eq!(e.line, 2);
}

#[test]
fn unknown_key_is_rejected_with_position() {
    let json = MIN.replace("\"version\": 2", "\"version\": 2, \"typo\": 1");
    let e = parse_spec(&json).unwrap_err();
    assert!(e.line >= 2);
}

#[test]
fn empty_lan_devices_rejected() {
    let json = MIN.replace("\"br-lan\"", "");
    let e = parse_spec(&json).unwrap_err();
    assert!(e.message.contains("lan.devices"));
}

#[test]
fn invalid_name_rejected() {
    let json = MIN.replace(
        "\"direct\": { \"kind\": \"direct\" }",
        "\"-bad\": { \"kind\": \"direct\" }",
    );
    let e = parse_spec(&json).unwrap_err();
    assert!(e.message.contains("недопустимое имя"));
}

#[test]
fn foreign_field_rejected() {
    let json = MIN.replace(
        "\"direct\": { \"kind\": \"direct\" }",
        "\"direct\": { \"kind\": \"direct\", \"device\": \"wg0\" }",
    );
    let e = parse_spec(&json).unwrap_err();
    assert!(e.message.contains("не допустим"));
    assert!(e.message.contains("device"));
}

#[test]
fn interface_without_device_rejected() {
    let json = MIN
        .replace(
            "\"direct\": { \"kind\": \"direct\" }",
            "\"wg\": { \"kind\": \"interface\" }",
        )
        .replace("\"out\": \"direct\"", "\"out\": \"wg\"");
    let e = parse_spec(&json).unwrap_err();
    assert!(e.message.contains("требует device"));
}

#[test]
fn plugin_without_plugin_name_rejected() {
    let json = MIN
        .replace(
            "\"direct\": { \"kind\": \"direct\" }",
            "\"p\": { \"kind\": \"plugin\" }",
        )
        .replace("\"out\": \"direct\"", "\"out\": \"p\"");
    let e = parse_spec(&json).unwrap_err();
    assert!(e.message.contains("требует plugin"));
}

#[test]
fn plugin_not_in_allow_rejected() {
    let json = r#"{
      "version":2,"lan":{"devices":["br-lan"]},
      "outputs":{"p":{"kind":"plugin","plugin":"vless"}},
      "plugins":{"allow":["dnsd"]},
      "rules":[{"name":"r","out":"p"}]
    }"#;
    let e = parse_spec(json).unwrap_err();
    assert!(e.message.contains("не в plugins.allow"));
}

#[test]
fn fptn_without_token_rejected() {
    let json = r#"{
      "version":2,"lan":{"devices":["br-lan"]},
      "outputs":{"p":{"kind":"plugin","plugin":"fptn"}},
      "plugins":{"allow":["fptn"]},
      "rules":[{"name":"r","out":"p"}]
    }"#;
    let e = parse_spec(json).unwrap_err();
    assert!(e.message.contains("требует access_token"));
}

#[test]
fn two_fptn_outputs_rejected() {
    let json = r#"{
      "version":2,"lan":{"devices":["br-lan"]},
      "outputs":{
        "a":{"kind":"plugin","plugin":"fptn","access_token":"t1"},
        "b":{"kind":"plugin","plugin":"fptn","access_token":"t2"}
      },
      "plugins":{"allow":["fptn"]},
      "rules":[{"name":"r","out":"a"}]
    }"#;
    let e = parse_spec(json).unwrap_err();
    assert!(
        e.message.contains("только один fptn-output"),
        "{}",
        e.message
    );
}

#[test]
fn masque_section_is_accepted_and_validated() {
    let ok = MIN.replace(
        "\"rules\"",
        "\"masque\":{\"enabled\":true,\"config\":\"/run/hiawan/mq.json\"},\"rules\"",
    );
    let s = parse_spec(&ok).unwrap();
    assert!(s.masque.unwrap().enabled);
    let bad = MIN.replace(
        "\"rules\"",
        "\"masque\":{\"enabled\":true,\"config\":\"\"},\"rules\"",
    );
    let e = parse_spec(&bad).unwrap_err();
    assert!(e.message.contains("masque.config"));
}

#[test]
fn group_requires_pick_and_members() {
    let no_pick = r#"{
      "version":2,"lan":{"devices":["br-lan"]},
      "outputs":{"g":{"kind":"group","members":["d"]},"d":{"kind":"direct"}},
      "rules":[{"name":"r","out":"g"}]
    }"#;
    assert!(parse_spec(no_pick)
        .unwrap_err()
        .message
        .contains("требует pick"));
    let no_members = no_pick.replace(
        "\"kind\":\"group\",\"members\":[\"d\"]",
        "\"kind\":\"group\",\"pick\":\"order\"",
    );
    assert!(parse_spec(&no_members)
        .unwrap_err()
        .message
        .contains("members"));
}

#[test]
fn group_unknown_member_rejected() {
    let json = r#"{
      "version":2,"lan":{"devices":["br-lan"]},
      "outputs":{"g":{"kind":"group","pick":"order","members":["ghost"]}},
      "rules":[{"name":"r","out":"g"}]
    }"#;
    let e = parse_spec(json).unwrap_err();
    assert!(e.message.contains("участник"));
}

#[test]
fn group_default_must_be_member() {
    let json = r#"{
      "version":2,"lan":{"devices":["br-lan"]},
      "outputs":{"g":{"kind":"group","pick":"manual","members":["d"],"default":"x"},"d":{"kind":"direct"}},
      "rules":[{"name":"r","out":"g"}]
    }"#;
    let e = parse_spec(json).unwrap_err();
    assert!(e.message.contains("default нет в members"));
}

#[test]
fn rule_unknown_out_client_and_list_rejected() {
    let bad_out = MIN.replace("\"out\": \"direct\"", "\"out\": \"ghost\"");
    assert!(parse_spec(&bad_out).unwrap_err().message.contains("выход"));
    let bad_client = MIN.replace("\"name\": \"all\"", "\"name\": \"all\", \"for\": \"ghost\"");
    assert!(parse_spec(&bad_client)
        .unwrap_err()
        .message
        .contains("клиент"));
    let bad_list = MIN.replace("\"name\": \"all\"", "\"name\": \"all\", \"to\": \"ghost\"");
    assert!(parse_spec(&bad_list)
        .unwrap_err()
        .message
        .contains("список"));
}

#[test]
fn unknown_over_rejected() {
    let json = r#"{
      "version":2,"lan":{"devices":["br-lan"]},
      "outputs":{"d":{"kind":"direct","over":"ghost"}},
      "rules":[{"name":"r","out":"d"}]
    }"#;
    assert!(parse_spec(json).unwrap_err().message.contains("over"));
}

#[test]
fn referenced_outputs_collects_members_and_over() {
    let o: crate::model::Output =
        serde_json::from_str(r#"{"kind":"group","pick":"order","members":["a","b"],"over":"c"}"#)
            .unwrap();
    assert_eq!(referenced_outputs(&o), vec!["a", "b", "c"]);
    let d: crate::model::Output = serde_json::from_str(r#"{"kind":"direct"}"#).unwrap();
    assert!(referenced_outputs(&d).is_empty());
}

const AWG_KEY: &str = "yAnz5TF+lXXJte14tji3zlMNq+hd2rYUIgJBgB3fBmk=";
const AWG_PEER: &str = "gI6EdUSYvn8ugXOt8QQD6Yc+JyiZxIhp3GInSWRfWGE=";

fn awg_spec() -> String {
    format!(
        r#"{{
  "version": 2,
  "lan": {{ "devices": ["br-lan"] }},
  "outputs": {{
    "awg": {{
      "kind": "plugin", "plugin": "awg", "iface": "awg0", "driver": "amneziawg",
      "private_key": "{AWG_KEY}", "peer_public_key": "{AWG_PEER}",
      "endpoint": "example.org:51820", "address": ["10.7.0.2/32"],
      "allowed_ips": ["0.0.0.0/0"], "dns": ["1.1.1.1"], "mtu": 1280,
      "jc": 4, "jmin": 50, "h1": 123456, "s1": 0
    }},
    "direct": {{ "kind": "direct" }}
  }},
  "rules": [ {{ "name": "r", "out": "direct" }} ]
}}"#
    )
}

#[test]
fn awg_output_is_parsed_and_changes_generation() {
    let text = awg_spec();
    let spec = parse_spec(&text).unwrap();
    let out = &spec.outputs["awg"];
    assert_eq!(out.iface.as_deref(), Some("awg0"));
    assert_eq!(out.driver.as_deref(), Some("amneziawg"));
    assert_eq!(out.jc, Some(4));
    assert_eq!(out.h1.as_deref(), Some("123456"));
    assert_eq!(out.s1, Some(0));
    let before = crate::compile::generation_for(&spec);
    let changed = parse_spec(&text.replace("\"jc\": 4", "\"jc\": 5")).unwrap();
    assert_ne!(before, crate::compile::generation_for(&changed));
    let padded =
        parse_spec(&text.replace("\"s1\": 0", "\"s1\": 0, \"s3\": 1, \"i1\": \"<b 0x00ff>\""))
            .unwrap();
    assert_eq!(padded.outputs["awg"].s3, Some(1));
    assert_eq!(padded.outputs["awg"].i1.as_deref(), Some("<b 0x00ff>"));
    assert_ne!(before, crate::compile::generation_for(&padded));
}

#[test]
fn awg_key_and_iface_validators() {
    assert!(valid_wg_key(AWG_KEY));
    assert!(!valid_wg_key("short"));
    assert!(!valid_wg_key(&AWG_KEY.replace("A", "!")));
    assert!(!valid_wg_key(&AWG_KEY.replace("Bmk=", "Bml=")));
    assert!(valid_iface_name("awg0"));
    assert!(!valid_iface_name("a b"));
    assert!(!valid_iface_name(""));
    assert!(!valid_iface_name(&"x".repeat(16)));
}

#[test]
fn awg_output_rejects_bad_values() {
    let base = awg_spec();
    for (old, new, fragment) in [
        ("\"iface\": \"awg0\", ", "", "iface"),
        (
            "\"address\": [\"10.7.0.2/32\"]",
            "\"address\": []",
            "address",
        ),
        ("\"dns\": [\"1.1.1.1\"]", "\"dns\": []", "dns"),
        (
            "\"driver\": \"amneziawg\"",
            "\"driver\": \"openvpn\"",
            "driver",
        ),
        ("\"iface\": \"awg0\"", "\"iface\": \"a b\"", "некорректное"),
        (
            &format!("\"private_key\": \"{AWG_KEY}\""),
            "\"private_key\": \"short\"",
            "private_key",
        ),
        (
            "\"endpoint\": \"example.org:51820\"",
            "\"endpoint\": \"\"",
            "endpoint",
        ),
        ("\"mtu\": 1280", "\"mtu\": 1279", "mtu"),
        ("\"jc\": 4", "\"jc\": 65536", "jc"),
        ("\"s1\": 0", "\"s1\": 0, \"s3\": 65536", "s3"),
        ("\"s1\": 0", "\"s1\": 0, \"i1\": \"<b 0xzz>\"", "i1"),
    ] {
        let text = base.replace(old, new);
        let err = parse_spec(&text).unwrap_err();
        assert!(err.message.contains(fragment), "{old} -> {err}");
    }
    let no_port = base.replace("\"mtu\": 1280", "\"mtu\": 1280,\"listen_port\":0");
    assert!(parse_spec(&no_port)
        .unwrap_err()
        .message
        .contains("listen_port"));
    let wg = base.replace("\"driver\": \"amneziawg\"", "\"driver\": \"wireguard\"");
    assert!(parse_spec(&wg).unwrap_err().message.contains("wireguard"));
    let wg_clean = wg.replace(
        "\"mtu\": 1280,\n      \"jc\": 4, \"jmin\": 50, \"h1\": 123456, \"s1\": 0",
        "\"mtu\": 1280",
    );
    let wg31 = wg_clean.replace("\"mtu\": 1280", "\"mtu\": 1280, \"s3\": 1");
    assert!(parse_spec(&wg31).unwrap_err().message.contains("s3"));
    let wg_pad = wg_clean.replace("\"mtu\": 1280", "\"mtu\": 1280, \"i1\": \"<b 0x00ff>\"");
    assert!(parse_spec(&wg_pad).unwrap_err().message.contains("i1"));
}

#[test]
fn awg_fields_are_rejected_for_foreign_kinds_and_plugins() {
    let base = awg_spec();
    let foreign = base
        .replace(
            "\"kind\": \"direct\"",
            "\"kind\": \"direct\", \"iface\": \"awg0\"",
        )
        .replace(
            "\"plugin\": \"awg\"",
            "\"plugin\": \"fptn\", \"access_token\": \"x\"",
        )
        .replace("\"iface\": \"awg0\", \"driver\"", "\"driver\"");
    assert!(parse_spec(&foreign)
        .unwrap_err()
        .message
        .contains("plugin=awg"));
    let direct = awg_spec().replace(
        "\"kind\": \"direct\"",
        "\"kind\": \"direct\", \"address\": [\"10.0.0.1/32\"]",
    );
    assert!(parse_spec(&direct).unwrap_err().message.contains("address"));
}

#[test]
fn only_one_awg_output_is_allowed() {
    let second = format!(
        "\"direct\": {{ \"kind\": \"direct\" }}, \"awg2\": {{ \"kind\": \"plugin\", \"plugin\": \"awg\", \"iface\": \"awg1\", \"driver\": \"amneziawg\", \"private_key\": \"{AWG_KEY}\", \"peer_public_key\": \"{AWG_PEER}\", \"endpoint\": \"example.org:51820\", \"address\": [\"10.7.0.3/32\"], \"allowed_ips\": [\"0.0.0.0/0\"], \"dns\": [\"1.1.1.1\"], \"mtu\": 1280 }}"
    );
    let text = awg_spec().replace("\"direct\": { \"kind\": \"direct\" }", &second);
    let err = parse_spec(&text).unwrap_err();
    assert!(
        err.message.contains("только один awg-output"),
        "{}",
        err.message
    );
}

#[test]
fn box_output_defaults_engine_and_outbound() {
    let text = r#"{
  "version": 2,
  "lan": { "devices": ["br-lan"] },
  "outputs": {
    "direct": { "kind": "direct" },
    "b": { "kind": "plugin", "plugin": "box",
           "box": { "server": "127.0.0.1", "port": 1080, "credential": "secret", "domains_file": "split.txt" } }
  },
  "rules": [ { "name": "all", "out": "direct" } ],
  "plugins": { "allow": ["box"] }
}"#;
    let spec = parse_spec(text).unwrap();
    let b = spec.outputs.get("b").unwrap().box_config.as_ref().unwrap();
    assert_eq!(b.engine, "light");
    assert_eq!(b.outbound_kind, "socks5");
    assert_eq!(b.credential, "secret");
    assert_eq!(b.domains_file.as_deref(), Some("split.txt"));
}

#[test]
fn box_output_requires_box_section() {
    let text = r#"{
  "version": 2,
  "lan": { "devices": ["br-lan"] },
  "outputs": {
    "direct": { "kind": "direct" },
    "b": { "kind": "plugin", "plugin": "box" }
  },
  "rules": [ { "name": "all", "out": "direct" } ],
  "plugins": { "allow": ["box"] }
}"#;
    let err = parse_spec(text).unwrap_err();
    assert!(err.message.contains("требует box"));
}
