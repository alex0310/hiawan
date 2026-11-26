//! Тесты валидации AWG 3.1 в спецификации (без файлов и процессов).

use super::*;
use alloc::format;

const KEY: &str = "yAnz5TF+lXXJte14tji3zlMNq+hd2rYUIgJBgB3fBmk=";
const PEER: &str = "gI6EdUSYvn8ugXOt8QQD6Yc+JyiZxIhp3GInSWRfWGE=";

fn spec31() -> String {
    format!(
        r#"{{
  "version": 2,
  "lan": {{ "devices": ["br-lan"] }},
  "outputs": {{
    "direct": {{ "kind": "direct" }},
    "awg": {{
      "kind": "plugin", "plugin": "awg", "iface": "awg0", "driver": "amneziawg",
      "private_key": "{KEY}", "peer_public_key": "{PEER}",
      "endpoint": "example.org:51820", "address": ["10.7.0.2/32"],
      "allowed_ips": ["0.0.0.0/0"], "dns": ["1.1.1.1"], "mtu": 1280,
      "jc": 4, "jmin": 50, "jmax": 100,
      "s1": 12, "s2": 12, "s3": 12, "s4": 12,
      "h1": "1-4", "h2": "5-8", "h3": "9-12", "h4": "13-16",
      "header_protection_key": "{KEY}",
      "content_padding_addition": "1-2", "rekey_after_time": 30,
      "rekey_timeout": "5-10", "reject_after_time": 300,
      "keepalive_timeout": 20, "max_handshake_attempts": 3,
      "random_trailers": "on", "disable_cookies": 0,
      "persistent_keepalive": "20-30"
    }}
  }},
  "rules": [{{ "name": "r", "out": "direct" }}]
}}"#
    )
}

fn wg_spec(extra: &str) -> String {
    format!(
        r#"{{
  "version": 2,
  "lan": {{ "devices": ["br-lan"] }},
  "outputs": {{
    "direct": {{ "kind": "direct" }},
    "awg": {{
      "kind": "plugin", "plugin": "awg", "iface": "awg0", "driver": "wireguard",
      "private_key": "{KEY}", "peer_public_key": "{PEER}",
      "endpoint": "example.org:51820", "address": ["10.7.0.2/32"],
      "allowed_ips": ["0.0.0.0/0"], "dns": ["1.1.1.1"], "mtu": 1280{extra}
    }}
  }},
  "rules": [{{ "name": "r", "out": "direct" }}]
}}"#
    )
}

#[test]
fn boolean_validator_matches_upstream() {
    for good in ["on", "ON", "Off", "0", "1", "42"] {
        assert!(valid_bool(good), "{good}");
    }
    for bad in ["", "maybe", "on\n", "-1", "1.5"] {
        assert!(!valid_bool(bad), "{bad}");
    }
}

#[test]
fn awg_31_spec_is_accepted_and_parsed_as_strings() {
    let spec = crate::spec::parse_spec(&spec31()).unwrap();
    let out = &spec.outputs["awg"];
    assert_eq!(out.header_protection_key.as_deref(), Some(KEY));
    assert_eq!(out.h1.as_deref(), Some("1-4"));
    assert_eq!(out.h4.as_deref(), Some("13-16"));
    assert_eq!(out.content_padding_addition.as_deref(), Some("1-2"));
    assert_eq!(out.rekey_after_time.as_deref(), Some("30"));
    assert_eq!(out.rekey_timeout.as_deref(), Some("5-10"));
    assert_eq!(out.reject_after_time.as_deref(), Some("300"));
    assert_eq!(out.keepalive_timeout.as_deref(), Some("20"));
    assert_eq!(out.max_handshake_attempts.as_deref(), Some("3"));
    assert_eq!(out.random_trailers.as_deref(), Some("on"));
    assert_eq!(out.disable_cookies.as_deref(), Some("0"));
    assert_eq!(out.persistent_keepalive.as_deref(), Some("20-30"));
}

#[test]
fn awg_31_spec_rejects_bad_values_and_links() {
    let base = spec31();
    for (old, new, fragment) in [
        (
            &format!("\"header_protection_key\": \"{KEY}\""),
            "\"header_protection_key\": \"bad\"",
            "header_protection_key",
        ),
        ("\"s1\": 12", "\"s1\": 11", "S1"),
        ("\"h1\": \"1-4\"", "\"h1\": \"7-9\"", "пересекаются"),
        ("\"h1\": \"1-4\"", "\"h1\": \"4294967296\"", "h1"),
        (
            "\"content_padding_addition\": \"1-2\"",
            "\"content_padding_addition\": \"65536\"",
            "content_padding_addition",
        ),
        (
            "\"random_trailers\": \"on\"",
            "\"random_trailers\": \"maybe\"",
            "random_trailers",
        ),
        (
            "\"persistent_keepalive\": \"20-30\"",
            "\"persistent_keepalive\": \"bad\"",
            "persistent_keepalive",
        ),
    ] as [(&str, &str, &str); 7]
    {
        let err = crate::spec::parse_spec(&base.replace(old, new)).unwrap_err();
        assert!(err.message.contains(fragment), "{old} -> {err}");
    }
    let wg = base.replace("\"driver\": \"amneziawg\"", "\"driver\": \"wireguard\"");
    assert!(crate::spec::parse_spec(&wg)
        .unwrap_err()
        .message
        .contains("wireguard"));

    // `off` допустим и для обычного WireGuard; остальные 3.1-поля — нет.
    let plain = wg_spec(",\"persistent_keepalive\":\"off\"");
    let out = &crate::spec::parse_spec(&plain).unwrap().outputs["awg"];
    assert_eq!(out.persistent_keepalive.as_deref(), Some("off"));
    for extra in [
        ",\"random_trailers\":1",
        ",\"disable_cookies\":0",
        ",\"h1\":1",
        ",\"header_protection_key\":null,\"content_padding_addition\":\"1\"",
        ",\"persistent_keepalive\":\"20-30\"",
    ] {
        assert!(crate::spec::parse_spec(&wg_spec(extra)).is_err(), "{extra}");
    }
}
