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
