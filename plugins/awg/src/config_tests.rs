use super::*;
use hiawan_plugin_sdk::json;

const KEY: &str = "yAnz5TF+lXXJte14tji3zlMNq+hd2rYUIgJBgB3fBmk=";
const PEER: &str = "gI6EdUSYvn8ugXOt8QQD6Yc+JyiZxIhp3GInSWRfWGE=";

pub(crate) fn base() -> String {
    format!(
        r#"{{"iface":"awg0","driver":"amneziawg","private_key":"{KEY}","peer_public_key":"{PEER}","endpoint":"example.org:51820","address":["10.7.0.2/32","fd00::2/128"],"allowed_ips":["0.0.0.0/0","::/0"],"dns":["1.1.1.1"],"mtu":1280,"jc":4,"jmin":50,"h1":123456,"s1":0}}"#
    )
}

pub(crate) fn parse(text: &str) -> Result<AwgConfig, ConfigError> {
    let v = json::parse(text).unwrap();
    parse_config(&v)
}

#[test]
fn parses_full_awg_config() {
    let c = parse(&base()).unwrap();
    assert_eq!(c.iface, "awg0");
    assert_eq!(c.driver, Driver::AmneziaWG);
    assert_eq!(c.private_key, KEY);
    assert_eq!(c.endpoint, "example.org:51820");
    assert_eq!(c.address, vec!["10.7.0.2/32", "fd00::2/128"]);
    assert_eq!(c.allowed_ips, vec!["0.0.0.0/0", "::/0"]);
    assert_eq!(c.mtu, 1280);
    assert_eq!(c.jc, Some(4));
    assert_eq!(c.h1, Some(123456));
    assert_eq!(c.s1, Some(0));
    assert_eq!(c.listen_port, None);
    assert_eq!(c.fwmark, None);
}

#[test]
fn parses_ipv6_endpoint_and_wireguard_driver() {
    let text = base()
        .replace("amneziawg", "wireguard")
        .replace("example.org:51820", "[fd00::1]:51820")
        .replace(",\"jc\":4,\"jmin\":50,\"h1\":123456,\"s1\":0", "");
    let c = parse(&text).unwrap();
    assert_eq!(c.driver, Driver::WireGuard);
    assert_eq!(c.driver.module(), "wireguard");
    assert_eq!(c.driver.tool(), "wg");
    assert_eq!(c.endpoint, "[fd00::1]:51820");
}

#[test]
fn rejects_unknown_key() {
    let err = parse(&base().replace("{\"iface\"", "{\"oops\":1,\"iface\"")).unwrap_err();
    assert!(matches!(&err, ConfigError::UnknownKey(k) if k == "oops"));
    assert!(err.to_string().contains("oops"));
}

#[test]
fn rejects_missing_and_wrong_type() {
    assert!(matches!(
        parse("[]").unwrap_err(),
        ConfigError::Type("root")
    ));
    assert!(matches!(
        parse(&base().replace("\"iface\":\"awg0\",", "")).unwrap_err(),
        ConfigError::Missing("iface")
    ));
    assert!(matches!(
        parse(&base().replace("\"mtu\":1280", "\"mtu\":\"1280\"")).unwrap_err(),
        ConfigError::Type("mtu")
    ));
    assert!(matches!(
        parse(&base().replace(
            "\"address\":[\"10.7.0.2/32\",\"fd00::2/128\"]",
            "\"address\":\"10.7.0.2/32\""
        ))
        .unwrap_err(),
        ConfigError::Type("address")
    ));
    assert!(matches!(
        parse(&base().replace("\"dns\":[\"1.1.1.1\"]", "\"dns\":[1]")).unwrap_err(),
        ConfigError::Type("dns")
    ));
}

#[test]
fn rejects_bad_values() {
    let key_field = format!("\"private_key\":\"{KEY}\"");
    for (old, new, key) in [
        (
            "\"driver\":\"amneziawg\"",
            "\"driver\":\"openvpn\"",
            "driver",
        ),
        ("\"iface\":\"awg0\"", "\"iface\":\"a b c\"", "iface"),
        ("\"iface\":\"awg0\"", "\"iface\":\"\"", "iface"),
        (key_field.as_str(), "\"private_key\":\"bad\"", "private_key"),
        (
            "\"endpoint\":\"example.org:51820\"",
            "\"endpoint\":\"example.org\"",
            "endpoint",
        ),
        (
            "\"endpoint\":\"example.org:51820\"",
            "\"endpoint\":\"example.org:0\"",
            "endpoint",
        ),
        (
            "\"address\":[\"10.7.0.2/32\"",
            "\"address\":[\"10.7.0.2/33\"",
            "address",
        ),
        (
            "\"address\":[\"10.7.0.2/32\"",
            "\"address\":[\"nope/24\"",
            "address",
        ),
        ("\"dns\":[\"1.1.1.1\"]", "\"dns\":[\"nope\"]", "dns"),
        ("\"mtu\":1280", "\"mtu\":1279", "mtu"),
        ("\"mtu\":1280", "\"mtu\":1501", "mtu"),
        ("\"jc\":4", "\"jc\":65536", "jc"),
        (
            "\"mtu\":1280",
            "\"mtu\":1280,\"fwmark\":4294967296",
            "fwmark",
        ),
    ] {
        let text = base().replace(old, new);
        let err = parse(&text).unwrap_err();
        assert!(
            matches!(&err, ConfigError::BadValue(k) if *k == key),
            "{text}: {err}"
        );
    }
}

#[test]
fn rejects_bad_keys_and_wg_obfuscation() {
    assert!(!valid_key("short"));
    assert!(!valid_key(&format!("{}B=", "A".repeat(42))));
    assert!(valid_key(KEY));
    assert!(valid_key(PEER));
    assert!(!valid_key(&KEY.replace("A", "!")));

    let text = base().replace("amneziawg", "wireguard");
    assert!(matches!(
        parse(&text).unwrap_err(),
        ConfigError::BadValue("driver")
    ));
}

#[test]
fn rejects_empty_lists() {
    let text = base().replace(
        "\"allowed_ips\":[\"0.0.0.0/0\",\"::/0\"]",
        "\"allowed_ips\":[]",
    );
    assert!(matches!(
        parse(&text).unwrap_err(),
        ConfigError::BadValue("address")
    ));
}

#[test]
fn renders_interface_and_peer_sections() {
    let c = parse(&base()).unwrap();
    let text = render_config(&c);
    assert!(text.starts_with(&format!("[Interface]\nPrivateKey = {KEY}\n")));
    assert!(text.contains("Jc = 4\n"));
    assert!(text.contains("Jmin = 50\n"));
    assert!(text.contains("S1 = 0\n"));
    assert!(text.contains(&format!("\n[Peer]\nPublicKey = {PEER}\n")));
    assert!(text.contains("H1 = 123456\n"));
    assert!(!text.contains("H2 ="));

    let wg = parse(
        &base()
            .replace("amneziawg", "wireguard")
            .replace(",\"jc\":4,\"jmin\":50,\"h1\":123456,\"s1\":0", ""),
    )
    .unwrap();
    let text = render_config(&wg);
    assert!(!text.contains("Jc"));
    assert!(!text.contains("H1"));
    assert!(text.contains("MTU = 1280\n"));
    assert!(text.contains("DNS = 1.1.1.1\n"));
}

#[test]
fn renders_optional_fields() {
    let text = base().replace(
        "\"mtu\":1280",
        "\"mtu\":1420,\"listen_port\":51820,\"fwmark\":65536,\"table\":101,\"persistent_keepalive\":25",
    );
    let out = render_config(&parse(&text).unwrap());
    assert!(out.contains("ListenPort = 51820\n"));
    assert!(out.contains("FwMark = 65536\n"));
    assert!(out.contains("Table = 101\n"));
    assert!(out.contains("PersistentKeepalive = 25\n"));
}

#[test]
fn error_traits_and_display() {
    let e = ConfigError::Type("x");
    assert_eq!(e.to_string(), "config type: x");
    assert_eq!(ConfigError::Missing("x").to_string(), "config missing: x");
    assert_eq!(
        ConfigError::BadValue("x").to_string(),
        "config bad value: x"
    );
    assert_eq!(
        ConfigError::UnknownKey("x".into()).to_string(),
        "config unknown key: x"
    );
    let boxed: Box<dyn std::error::Error> = Box::new(e.clone());
    assert!(boxed.to_string().contains("config type"));
    assert_eq!(e.clone(), ConfigError::Type("x"));
    assert_eq!(Driver::AmneziaWG, Driver::AmneziaWG);
}
