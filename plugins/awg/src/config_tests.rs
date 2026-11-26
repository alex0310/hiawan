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
    assert_eq!(c.h1.as_deref(), Some("123456"));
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
    // Address/DNS/MTU/Table не распознаются `awg setconf`; их не должно быть
    // в файле для setconf (адреса и MTU выставляет runner через `ip`).
    assert!(!text.contains("Address ="));
    assert!(!text.contains("DNS ="));
    assert!(!text.contains("MTU ="));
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
    assert!(!out.contains("Table ="));
    assert!(out.contains("PersistentKeepalive = 25\n"));
}

#[test]
fn parses_and_renders_awg_3_1_padding() {
    let text = base().replace(
        "\"s1\":0",
        "\"s1\":0,\"s3\":1,\"s4\":2,\"i1\":\"<b 0x00ff>\",\"i2\":\"<b 0xdeadbeef>\"",
    );
    let c = parse(&text).unwrap();
    assert_eq!(c.s3, Some(1));
    assert_eq!(c.s4, Some(2));
    assert_eq!(c.i1.as_deref(), Some("<b 0x00ff>"));
    assert_eq!(c.i2.as_deref(), Some("<b 0xdeadbeef>"));
    assert_eq!(c.i3, None);

    let rendered = render_config(&c);
    assert!(rendered.contains("S3 = 1\n"));
    assert!(rendered.contains("S4 = 2\n"));
    assert!(rendered.contains("I1 = <b 0x00ff>\n"));
    assert!(rendered.contains("I2 = <b 0xdeadbeef>\n"));
    assert!(rendered.find("I1 =").unwrap() < rendered.find("[Peer]").unwrap());
    assert!(!rendered.contains("I3 ="));
    assert!(!rendered.contains("I4 ="));
    assert!(!rendered.contains("I5 ="));
}

#[test]
fn rejects_bad_padding_and_wireguard_3_x_fields() {
    assert!(valid_padding("<b 0x00ff>"));
    for bad in ["", "<b 0x>", "<i 0x00ff>", "<b 0x00gg>", "00ff"] {
        assert!(!valid_padding(bad), "{bad}");
    }
    assert!(!valid_padding(&format!("<b 0x{}>", "ab".repeat(2049))));

    for (old, new, expected) in [
        (
            "\"s1\":0",
            "\"s1\":0,\"s3\":65536",
            ConfigError::BadValue("s3"),
        ),
        (
            "\"s1\":0",
            "\"s1\":0,\"i1\":\"bad\"",
            ConfigError::BadValue("i1"),
        ),
        ("\"s1\":0", "\"s1\":0,\"i2\":42", ConfigError::Type("i2")),
    ] {
        assert_eq!(parse(&base().replace(old, new)).unwrap_err(), expected);
    }
    let wg = base()
        .replace("amneziawg", "wireguard")
        .replace(",\"jc\":4,\"jmin\":50,\"h1\":123456,\"s1\":0", "");
    for extra in ["\"s3\":1", "\"i1\":\"<b 0x00ff>\""] {
        let text = wg.replace("\"mtu\":1280", &format!("\"mtu\":1280,{extra}"));
        assert!(matches!(
            parse(&text).unwrap_err(),
            ConfigError::BadValue("driver")
        ));
    }
}

fn base31() -> String {
    base()
        .replace("\"h1\":123456,", "")
        .replace(
            "\"s1\":0",
            "\"s1\":12,\"s2\":12,\"s3\":12,\"s4\":12,\"h1\":\"1-4\",\"h2\":\"5-8\",\
         \"h3\":\"9-12\",\"h4\":\"13-16\",\"header_protection_key\":\"KEY31\",\
         \"content_padding_addition\":\"1-2\",\"rekey_after_time\":30,\
         \"rekey_timeout\":\"5-10\",\"reject_after_time\":300,\"keepalive_timeout\":20,\
         \"max_handshake_attempts\":3,\"random_trailers\":\"ON\",\"disable_cookies\":0,\
         \"persistent_keepalive\":\"20-30\"",
        )
        .replace("KEY31", KEY)
}

#[test]
fn parses_and_renders_awg_31_fields() {
    let c = parse(&base31()).unwrap();
    assert_eq!(c.header_protection_key.as_deref(), Some(KEY));
    assert_eq!(c.h1.as_deref(), Some("1-4"));
    assert_eq!(c.h4.as_deref(), Some("13-16"));
    assert_eq!(c.content_padding_addition.as_deref(), Some("1-2"));
    assert_eq!(c.rekey_after_time.as_deref(), Some("30"));
    assert_eq!(c.rekey_timeout.as_deref(), Some("5-10"));
    assert_eq!(c.reject_after_time.as_deref(), Some("300"));
    assert_eq!(c.keepalive_timeout.as_deref(), Some("20"));
    assert_eq!(c.max_handshake_attempts.as_deref(), Some("3"));
    assert_eq!(c.random_trailers.as_deref(), Some("on"));
    assert_eq!(c.disable_cookies.as_deref(), Some("off"));
    assert_eq!(c.persistent_keepalive.as_deref(), Some("20-30"));

    let rendered = render_config(&c);
    let peer = rendered.find("[Peer]").unwrap();
    for line in [
        "H1 = 1-4\n",
        "H4 = 13-16\n",
        &format!("HeaderProtectionKey = {KEY}\n"),
        "ContentPaddingAddition = 1-2\n",
        "RekeyAfterTime = 30\n",
        "RekeyTimeout = 5-10\n",
        "RejectAfterTime = 300\n",
        "KeepaliveTimeout = 20\n",
        "MaxHandshakeAttempts = 3\n",
        "RandomTrailers = on\n",
        "DisableCookies = off\n",
    ] {
        assert!(rendered.contains(line), "{line}");
        assert!(rendered.find(line).unwrap() < peer, "{line}");
    }
    assert!(rendered[peer..].contains("PersistentKeepalive = 20-30\n"));
}

#[test]
fn normalizes_keepalive_off_and_boolean_numbers() {
    let relaxed = base31()
        .replace(
            "\"persistent_keepalive\":\"20-30\"",
            "\"persistent_keepalive\":\"OFF\"",
        )
        .replace("\"random_trailers\":\"ON\"", "\"random_trailers\":2")
        .replace("\"disable_cookies\":0", "\"disable_cookies\":\"off\"");
    let c = parse(&relaxed).unwrap();
    assert_eq!(c.persistent_keepalive.as_deref(), Some("off"));
    assert_eq!(c.random_trailers.as_deref(), Some("on"));
    assert_eq!(c.disable_cookies.as_deref(), Some("off"));
    assert!(render_config(&c).contains("PersistentKeepalive = off\n"));

    // Для обычного WireGuard `off` допустим, но не диапазон и не булевы 3.1.
    let wg = base().replace("amneziawg", "wireguard").replace(
        ",\"jc\":4,\"jmin\":50,\"h1\":123456,\"s1\":0",
        ",\"persistent_keepalive\":\"off\"",
    );
    assert_eq!(
        parse(&wg).unwrap().persistent_keepalive.as_deref(),
        Some("off")
    );
    assert_eq!(
        parse(&wg.replace("\"off\"", "\"20-30\"")).unwrap_err(),
        ConfigError::BadValue("driver")
    );
    assert_eq!(
        parse(&wg.replace("\"mtu\":1280", "\"mtu\":1280,\"disable_cookies\":0")).unwrap_err(),
        ConfigError::BadValue("driver")
    );
}

#[test]
fn rejects_invalid_awg_31_fields() {
    let cases: &[(&str, &str, ConfigError)] = &[
        (
            "\"h1\":\"1-4\"",
            "\"h1\":\"7-9\"",
            ConfigError::BadValue("h1"),
        ),
        (
            "\"h1\":\"1-4\"",
            "\"h1\":\"4294967296\"",
            ConfigError::BadValue("h1"),
        ),
        (
            &format!("\"header_protection_key\":\"{KEY}\""),
            "\"header_protection_key\":\"short\"",
            ConfigError::BadValue("header_protection_key"),
        ),
        ("\"s1\":12", "\"s1\":11", ConfigError::BadValue("s1")),
        (
            "\"content_padding_addition\":\"1-2\"",
            "\"content_padding_addition\":\"65536\"",
            ConfigError::BadValue("content_padding_addition"),
        ),
        (
            "\"rekey_timeout\":\"5-10\"",
            "\"rekey_timeout\":\"10-5\"",
            ConfigError::BadValue("rekey_timeout"),
        ),
        (
            "\"random_trailers\":\"ON\"",
            "\"random_trailers\":\"maybe\"",
            ConfigError::BadValue("random_trailers"),
        ),
        (
            "\"persistent_keepalive\":\"20-30\"",
            "\"persistent_keepalive\":\"bad\"",
            ConfigError::BadValue("persistent_keepalive"),
        ),
        (
            "\"persistent_keepalive\":\"20-30\"",
            "\"persistent_keepalive\":-1",
            ConfigError::Type("persistent_keepalive"),
        ),
        (
            "\"mtu\":1280",
            "\"mtu\":1280,\"unknown_31\":1",
            ConfigError::UnknownKey("unknown_31".to_string()),
        ),
    ];
    for (old, new, expected) in cases {
        assert_eq!(parse(&base31().replace(old, new)).unwrap_err(), *expected);
    }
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
