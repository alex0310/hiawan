//! Тесты импорта `.conf` без файлов и процессов.

use super::*;
use serde_json::json;

const KEY: &str = "yAnz5TF+lXXJte14tji3zlMNq+hd2rYUIgJBgB3fBmk=";
const PEER: &str = "gI6EdUSYvn8ugXOt8QQD6Yc+JyiZxIhp3GInSWRfWGE=";

fn conf_text() -> String {
    format!(
        "[Interface]\nPrivateKey = {KEY}\nAddress = 10.7.0.2/32\nDNS = 1.1.1.1\n\
         Jc = 4\nJmin = 50\nH1 = 123456\n\
         [Peer]\nPublicKey = {PEER}\nEndpoint = 162.159.192.1:500\nAllowedIPs = 0.0.0.0/0\n"
    )
}

fn default_spec() -> Value {
    json!({
        "version": 2,
        "lan": { "devices": ["br-lan"] },
        "outputs": { "direct": { "kind": "direct" } },
        "rules": [{ "name": "all", "out": "direct" }]
    })
}

#[test]
fn private_mode_accepts_owner_only_and_rejects_wider() {
    assert!(require_private_mode(0o600).is_ok());
    assert!(require_private_mode(0o400).is_ok());
    assert!(require_private_mode(0o700).is_ok());
    for mode in [0o606, 0o640, 0o644, 0o660, 0o666, 0o777] {
        let err = require_private_mode(mode).unwrap_err();
        assert!(err.contains("0600"), "{mode:o}: {err}");
    }
}

#[test]
fn section_builds_rendered_output() {
    let sec = section(&conf_text(), "awg0").unwrap();
    assert_eq!(sec["kind"], "plugin");
    assert_eq!(sec["plugin"], "awg");
    assert_eq!(sec["iface"], "awg0");
    assert_eq!(sec["driver"], "amneziawg");
    assert_eq!(sec["private_key"], KEY);
    assert_eq!(sec["mtu"], 1280);
    assert_eq!(sec["jc"], 4);
}

#[test]
fn section_rejects_bad_conf_and_bad_iface() {
    assert!(section("mutant", "awg0").is_err());
    assert_eq!(
        section(&conf_text(), "bad iface").unwrap_err(),
        "некорректное значение 'iface'"
    );
    let broken = serde_json::from_str::<Value>("{").unwrap_err();
    assert!(json_error(broken).starts_with("не удалось собрать секцию:"));
}

#[test]
fn merge_inserts_and_replaces_awg_output() {
    let sec = section(&conf_text(), "awg0").unwrap();
    let mut spec = default_spec();
    merge(&mut spec, "awg0", &sec).unwrap();
    assert_eq!(spec["outputs"]["awg0"], sec);

    let sec2 = section(&conf_text(), "awg0").unwrap();
    merge(&mut spec, "awg0", &sec2).unwrap();
    assert_eq!(spec["outputs"].as_object().unwrap().len(), 2);
}

#[test]
fn merge_creates_outputs_when_absent() {
    let sec = section(&conf_text(), "awg0").unwrap();
    let mut spec = json!({"version": 2, "lan": {"devices": ["br-lan"]}});
    merge(&mut spec, "awg0", &sec).unwrap();
    assert_eq!(spec["outputs"]["awg0"], sec);
}

#[test]
fn merge_rejects_second_awg_and_wrong_target() {
    let sec = section(&conf_text(), "awg0").unwrap();
    let mut spec = default_spec();
    spec["outputs"]["old-awg"] = json!({"kind": "plugin", "plugin": "awg"});
    let err = merge(&mut spec, "awg0", &sec).unwrap_err();
    assert!(err.contains("old-awg"), "{err}");

    let mut spec = default_spec();
    let err = merge(&mut spec, "direct", &sec).unwrap_err();
    assert!(err.contains("не является awg"), "{err}");

    let err = merge(&mut spec, "bad name", &sec).unwrap_err();
    assert!(err.contains("некорректное имя"), "{err}");
}

#[test]
fn merge_rejects_malformed_spec() {
    let sec = section(&conf_text(), "awg0").unwrap();
    let mut root = json!([]);
    assert!(merge(&mut root, "awg0", &sec).is_err());
    let mut root = json!({"outputs": []});
    assert!(merge(&mut root, "awg0", &sec).is_err());
}

#[test]
fn summary_has_no_secrets() {
    let sec = section(&conf_text(), "awg0").unwrap();
    let text = summary("awg0", &sec);
    assert!(text.contains("driver=amneziawg"));
    assert!(text.contains("address=1"));
    assert!(text.contains("dns=1"));
    assert!(!text.contains(KEY));
    assert!(!text.contains(PEER));
    let empty = json!({});
    assert!(summary("x", &empty).contains("driver=unknown"));
}
