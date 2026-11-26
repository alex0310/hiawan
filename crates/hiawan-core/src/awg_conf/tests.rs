//! Тесты разбора `.conf` и рендера секции `spec.json`.

use super::*;
use alloc::format;
use alloc::string::ToString;
use serde_json::Value;

const KEY: &str = "yAnz5TF+lXXJte14tji3zlMNq+hd2rYUIgJBgB3fBmk=";
const PEER: &str = "gI6EdUSYvn8ugXOt8QQD6Yc+JyiZxIhp3GInSWRfWGE=";

fn base() -> &'static str {
    "[Interface]\nPrivateKey = yAnz5TF+lXXJte14tji3zlMNq+hd2rYUIgJBgB3fBmk=\n\
     Address = 10.7.0.2/32, fd00::2/128\n\
     DNS = 1.1.1.1, 2606:4700:4700::1111\n\
     MTU = 1280\n\
     [Peer]\n\
     PublicKey = gI6EdUSYvn8ugXOt8QQD6Yc+JyiZxIhp3GInSWRfWGE=\n\
     Endpoint = 162.159.192.1:500\n\
     AllowedIPs = 0.0.0.0/0, ::/0\n\
     PersistentKeepalive = 25\n"
}

fn awg_conf() -> &'static str {
    "[Interface]\n# экспорт AmneziaVPN\n\
     PrivateKey = yAnz5TF+lXXJte14tji3zlMNq+hd2rYUIgJBgB3fBmk=\n\
     Address = 10.7.0.2/32\n\
     DNS = 1.1.1.1\n\
     Jc = 4\n\
     Jmin = 50\n\
     Jmax = 100\n\
     S1 = 0\n\
     S2 = 0\n\
     H1 = 123456\n\
     H2 = 654321\n\
     H3 = 111111\n\
     H4 = 222222\n\
     [Peer]\n\
     PublicKey = gI6EdUSYvn8ugXOt8QQD6Yc+JyiZxIhp3GInSWRfWGE=\n\
     Endpoint = [2606:4700:4700::1111]:500\n\
     AllowedIPs = 0.0.0.0/0\n"
}

#[test]
fn parses_full_amneziawg_conf() {
    let conf = parse(awg_conf()).unwrap();
    assert_eq!(conf.private_key.as_deref(), Some(KEY));
    assert_eq!(conf.peer_public_key.as_deref(), Some(PEER));
    assert_eq!(conf.endpoint.as_deref(), Some("[2606:4700:4700::1111]:500"));
    assert_eq!(conf.address, ["10.7.0.2/32"]);
    assert_eq!(conf.allowed_ips, ["0.0.0.0/0"]);
    assert_eq!(conf.dns, ["1.1.1.1"]);
    assert_eq!(conf.jc, Some(4));
    assert_eq!(conf.h4.as_deref(), Some("222222"));
    assert!(conf.has_obfuscation());

    let rendered = render(&conf, "awg0").unwrap();
    let v: Value = serde_json::from_str(&rendered).unwrap();
    assert_eq!(v["kind"], "plugin");
    assert_eq!(v["plugin"], "awg");
    assert_eq!(v["iface"], "awg0");
    assert_eq!(v["driver"], "amneziawg");
    assert_eq!(v["private_key"], KEY);
    assert_eq!(v["peer_public_key"], PEER);
    assert_eq!(v["mtu"], 1280); // по умолчанию, если MTU в .conf нет
    assert_eq!(v["jc"], 4);
    assert_eq!(v["h4"], "222222");
    assert!(v.get("persistent_keepalive").is_none());
}

#[test]
fn rendered_section_passes_spec_validation() {
    let conf = parse(base()).unwrap();
    let section = render(&conf, "awg0").unwrap();
    let spec = format!(
        "{{\"version\":2,\"lan\":{{\"devices\":[\"br-lan\"]}},\
         \"outputs\":{{\"direct\":{{\"kind\":\"direct\"}},\"awg0\":{section}}},\
         \"rules\":[{{\"name\":\"all\",\"out\":\"awg0\"}}]}}"
    );
    let parsed = crate::spec::parse_spec(&spec).unwrap();
    assert_eq!(parsed.outputs["awg0"].driver.as_deref(), Some("wireguard"));
}

#[test]
fn plain_wireguard_conf_has_no_obfuscation() {
    let conf = parse(base()).unwrap();
    assert!(!conf.has_obfuscation());
    let rendered = render(&conf, "awg0").unwrap();
    let v: Value = serde_json::from_str(&rendered).unwrap();
    assert_eq!(v["driver"], "wireguard");
    assert_eq!(v["mtu"], 1280);
    assert_eq!(v["address"].as_array().unwrap().len(), 2);
    assert_eq!(v["dns"].as_array().unwrap().len(), 2);
    assert_eq!(v["endpoint"], "162.159.192.1:500");
    for key in ["jc", "jmin", "jmax", "s1", "s2", "h1", "h2", "h3", "h4"] {
        assert!(v.get(key).is_none(), "{key} не должен попасть в wireguard");
    }
}

#[test]
fn numeric_fields_are_kept_in_spec() {
    let text = base().replace("[Peer]", "ListenPort = 51820\nH1 = 1\n[Peer]");
    let conf = parse(&text).unwrap();
    assert_eq!(conf.listen_port, Some(51820));
    let v: Value = serde_json::from_str(&render(&conf, "awg0").unwrap()).unwrap();
    assert_eq!(v["listen_port"], 51820);
    assert_eq!(v["driver"], "amneziawg");
}

#[test]
fn duplicate_and_unknown_keys_are_rejected() {
    assert_eq!(parse("PrivateKey = x\n"), Err(ConfError::BadLine(1)));
    assert_eq!(
        parse("[Else]\nPrivateKey = x\n"),
        Err(ConfError::BadSection(1))
    );
    assert!(matches!(
        parse(&base().replace("[Peer]", "[Interface]\n[Peer]")),
        Err(ConfError::BadSection(_))
    ));
    assert_eq!(
        parse(&base().replace("[Peer]", &format!("PrivateKey = {KEY}\n[Peer]"))),
        Err(ConfError::DuplicateKey("PrivateKey".to_string()))
    );
    assert_eq!(
        parse(&base().replace(
            "Address = 10.7.0.2/32, fd00::2/128",
            "Address = 10.7.0.2/32\nAddress = 10.7.0.3/32"
        )),
        Err(ConfError::DuplicateKey("Address".to_string()))
    );
    assert_eq!(
        parse(&base().replace(
            "DNS = 1.1.1.1, 2606:4700:4700::1111",
            "DNS = 1.1.1.1\nDNS = 8.8.8.8"
        )),
        Err(ConfError::DuplicateKey("DNS".to_string()))
    );
    assert_eq!(
        parse(&base().replace("[Peer]", "Unexpected = 1\n[Peer]")),
        Err(ConfError::UnknownKey("Unexpected".to_string()))
    );
    assert_eq!(
        parse(&format!("{}[Peer]\nPublicKey = {PEER}\n", base())),
        Err(ConfError::MultiplePeers)
    );
}

#[test]
fn missing_and_invalid_fields_are_rejected() {
    let cases: &[(&str, ConfError)] = &[
        ("PrivateKey", ConfError::MissingKey("PrivateKey")),
        ("PublicKey", ConfError::MissingKey("PublicKey")),
        ("Endpoint", ConfError::MissingKey("Endpoint")),
        ("Address", ConfError::BadValue("Address")),
        ("AllowedIPs", ConfError::BadValue("AllowedIPs")),
        ("DNS", ConfError::BadValue("DNS")),
    ];
    let full = base();
    for (key, expected) in cases {
        let text = full
            .lines()
            .filter(|line| !line.starts_with(*key))
            .collect::<Vec<_>>()
            .join("\n");
        assert_eq!(parse(&text), Err(expected.clone()), "key {key}");
    }
    assert_eq!(
        parse(&base().replace(KEY, "not-a-key")),
        Err(ConfError::BadValue("PrivateKey"))
    );
    assert_eq!(
        parse(&base().replace(PEER, "not-a-key")),
        Err(ConfError::BadValue("PublicKey"))
    );
    assert_eq!(
        parse(&base().replace("162.159.192.1:500", "bad host")),
        Err(ConfError::BadValue("Endpoint"))
    );
    assert_eq!(
        parse(&base().replace("162.159.192.1:500", "host:0")),
        Err(ConfError::BadValue("Endpoint"))
    );
    assert_eq!(
        parse(&base().replace("10.7.0.2/32", "10.7.0.2"))
            .unwrap()
            .address[0],
        "10.7.0.2/32"
    );
    assert_eq!(
        parse(&base().replace("1.1.1.1, 2606:4700:4700::1111", "1.1.1.1/32")),
        Err(ConfError::BadValue("DNS"))
    );
    assert_eq!(
        parse(&base().replace("MTU = 1280", "MTU = 1279")),
        Err(ConfError::BadValue("MTU"))
    );
    assert_eq!(
        parse(&base().replace("MTU = 1280", "MTU = 1501")),
        Err(ConfError::BadValue("MTU"))
    );
    assert_eq!(
        parse(&base().replace("MTU = 1280", "MTU = x")),
        Err(ConfError::BadValue("MTU"))
    );
    assert_eq!(
        parse(&base().replace("MTU = 1280", "MTU = 1280\nListenPort = 0")),
        Err(ConfError::BadValue("ListenPort"))
    );
    assert_eq!(
        parse(&base().replace("MTU = 1280", "Jc = 65536")),
        Err(ConfError::BadValue("Jc"))
    );
    assert_eq!(
        parse(&base().replace("MTU = 1280", "S2 = 65536")),
        Err(ConfError::BadValue("S2"))
    );
    assert_eq!(
        parse(&base().replace("MTU = 1280", "H1 = x")),
        Err(ConfError::BadValue("H1"))
    );
}

#[test]
fn comments_and_whitespace_are_ignored() {
    let text = format!("; header\n\n{}# trailer\n", base());
    assert_eq!(parse(&text).unwrap(), parse(base()).unwrap());
}

#[test]
fn render_rejects_bad_iface_and_incomplete_conf() {
    let conf = parse(base()).unwrap();
    assert_eq!(render(&conf, ""), Err(ConfError::BadValue("iface")));
    assert_eq!(
        render(&conf, "bad iface"),
        Err(ConfError::BadValue("iface"))
    );
    let empty: AwgConf = AwgConf::default();
    assert_eq!(render(&empty, "awg0"), Err(ConfError::BadValue("render")));
}

#[test]
fn parses_awg_3_1_padding_and_bare_addresses() {
    let text = "[Interface]\n\
        PrivateKey = yAnz5TF+lXXJte14tji3zlMNq+hd2rYUIgJBgB3fBmk=\n\
        S1 = 0\nS2 = 0\nS3 = 1\nS4 = 2\n\
        Jc = 120\nJmin = 23\nJmax = 911\n\
        H1 = 1\nH2 = 2\nH3 = 3\nH4 = 4\n\
        MTU = 1280\nI1 = <b 0xc2000000011419fa4bb3599f336777de79f>\n\
        Address = 172.16.0.2, 2606:4700:110:821e:cee2:90b6:f8dd:1186\n\
        DNS = 1.1.1.1, 2606:4700:4700::1111\n\
        [Peer]\n\
        PublicKey = gI6EdUSYvn8ugXOt8QQD6Yc+JyiZxIhp3GInSWRfWGE=\n\
        AllowedIPs = 0.0.0.0/0, ::/0\n\
        Endpoint = 162.159.192.1:500\n";
    let conf = parse(text).unwrap();
    assert_eq!(
        conf.address,
        [
            "172.16.0.2/32",
            "2606:4700:110:821e:cee2:90b6:f8dd:1186/128"
        ]
    );
    assert_eq!(conf.s3, Some(1));
    assert_eq!(conf.s4, Some(2));
    assert_eq!(
        conf.i1.as_deref(),
        Some("<b 0xc2000000011419fa4bb3599f336777de79f>")
    );
    assert!(conf.has_obfuscation());

    let section: Value = serde_json::from_str(&render(&conf, "awg0").unwrap()).unwrap();
    assert_eq!(section["driver"], "amneziawg");
    assert_eq!(section["s3"], 1);
    assert_eq!(section["s4"], 2);
    assert_eq!(section["i1"], "<b 0xc2000000011419fa4bb3599f336777de79f>");
    assert_eq!(section["address"].as_array().unwrap().len(), 2);
    assert_eq!(section["dns"].as_array().unwrap().len(), 2);
}

#[test]
fn padding_parser_is_strict() {
    assert!(valid_padding("<b 0x00ff>"));
    for bad in [
        "",
        "<b 0x>",
        "<i 0x00ff>",
        "<b 0x00gg>",
        "00ff",
        "<b 0x00ff",
    ] {
        assert!(!valid_padding(bad), "{bad}");
    }
    assert!(!valid_padding(&format!("<b 0x{}>", "ab".repeat(2049))));

    let text = base().replace("[Peer]", "I1 = <b 0x00ff>\nI1 = <b 0x00aa>\n[Peer]");
    assert_eq!(
        parse(&text).unwrap_err(),
        ConfError::DuplicateKey("I1".to_string())
    );
    let text = awg_conf().replace("[Peer]", "I2 = bad\n[Peer]");
    assert_eq!(parse(&text).unwrap_err(), ConfError::BadValue("I2"));
    let text = awg_conf().replace("[Peer]", "S3 = 65536\n[Peer]");
    assert_eq!(parse(&text).unwrap_err(), ConfError::BadValue("S3"));
    let text = awg_conf().replace("H1 = 123456", "H1 = 4294967296");
    assert_eq!(parse(&text).unwrap_err(), ConfError::BadValue("H1"));
}

#[test]
fn normalize_cidr_accepts_plain_ips_and_rejects_garbage() {
    assert_eq!(normalize_cidr("10.0.0.1/8"), Some("10.0.0.1/8".to_string()));
    assert_eq!(normalize_cidr("10.0.0.1"), Some("10.0.0.1/32".to_string()));
    assert_eq!(normalize_cidr("fd00::1"), Some("fd00::1/128".to_string()));
    assert_eq!(normalize_cidr("not-an-ip"), None);
    assert_eq!(
        parse(&base().replace(
            "AllowedIPs = 0.0.0.0/0, ::/0",
            "AllowedIPs = 10.0.0.1, fd00::1"
        ))
        .unwrap()
        .allowed_ips,
        ["10.0.0.1/32", "fd00::1/128"]
    );
    assert_eq!(
        parse(&base().replace("AllowedIPs = 0.0.0.0/0, ::/0", "AllowedIPs = nope")),
        Err(ConfError::BadValue("AllowedIPs"))
    );
}

fn v31_conf() -> String {
    let interface = format!(
        "Jc = 4\nJmin = 50\nJmax = 100\nS1 = 12\nS2 = 12\nS3 = 12\nS4 = 12\n\
         H1 = 1-4\nH2 = 5-8\nH3 = 9-12\nH4 = 13-16\n\
         HeaderProtectionKey = {KEY}\nContentPaddingAddition = 1-2\nRekeyAfterTime = 30\n\
         RekeyTimeout = 5-10\nRejectAfterTime = 300\nKeepaliveTimeout = 20\n\
         MaxHandshakeAttempts = 3\nRandomTrailers = ON\nDisableCookies = 0\n"
    );
    base()
        .replace("PersistentKeepalive = 25", "PersistentKeepalive = 20-30")
        .replace("[Peer]", &format!("{interface}[Peer]"))
}

#[test]
fn parses_awg_31_timing_padding_and_header_protection() {
    let conf = parse(&v31_conf()).unwrap();
    assert_eq!(conf.header_protection_key.as_deref(), Some(KEY));
    assert_eq!(conf.content_padding_addition.as_deref(), Some("1-2"));
    assert_eq!(conf.rekey_after_time.as_deref(), Some("30"));
    assert_eq!(conf.rekey_timeout.as_deref(), Some("5-10"));
    assert_eq!(conf.reject_after_time.as_deref(), Some("300"));
    assert_eq!(conf.keepalive_timeout.as_deref(), Some("20"));
    assert_eq!(conf.max_handshake_attempts.as_deref(), Some("3"));
    assert_eq!(conf.random_trailers.as_deref(), Some("on"));
    assert_eq!(conf.disable_cookies.as_deref(), Some("off"));
    assert_eq!(conf.persistent_keepalive.as_deref(), Some("20-30"));

    let section = render(&conf, "awg0").unwrap();
    let v: Value = serde_json::from_str(&section).unwrap();
    assert_eq!(v["driver"], "amneziawg");
    assert_eq!(v["header_protection_key"], KEY);
    assert_eq!(v["content_padding_addition"], "1-2");
    assert_eq!(v["rekey_after_time"], "30");
    assert_eq!(v["rekey_timeout"], "5-10");
    assert_eq!(v["reject_after_time"], "300");
    assert_eq!(v["keepalive_timeout"], "20");
    assert_eq!(v["max_handshake_attempts"], "3");
    assert_eq!(v["random_trailers"], "on");
    assert_eq!(v["disable_cookies"], "off");
    assert_eq!(v["persistent_keepalive"], "20-30");
    let spec = format!(
        "{{\"version\":2,\"lan\":{{\"devices\":[\"br-lan\"]}},\
         \"outputs\":{{\"direct\":{{\"kind\":\"direct\"}},\"awg0\":{section}}},\
         \"rules\":[{{\"name\":\"all\",\"out\":\"awg0\"}}]}}"
    );
    assert!(crate::spec::parse_spec(&spec).is_ok());
}

#[test]
fn keepalive_off_keeps_plain_wireguard_driver() {
    let conf =
        parse(&base().replace("PersistentKeepalive = 25", "PersistentKeepalive = OFF")).unwrap();
    assert_eq!(conf.persistent_keepalive.as_deref(), Some("off"));
    assert!(!conf.has_obfuscation());
    let v: Value = serde_json::from_str(&render(&conf, "awg0").unwrap()).unwrap();
    assert_eq!(v["driver"], "wireguard");
    assert_eq!(v["persistent_keepalive"], "off");
}

#[test]
fn awg_31_values_and_cross_field_links_are_checked() {
    let cases: &[(&str, &str, ConfError)] = &[
        (
            &format!("HeaderProtectionKey = {KEY}"),
            "HeaderProtectionKey = short",
            ConfError::BadValue("HeaderProtectionKey"),
        ),
        (
            &format!("HeaderProtectionKey = {KEY}"),
            &format!("HeaderProtectionKey = {KEY}\nHeaderProtectionKey = {KEY}"),
            ConfError::DuplicateKey("HeaderProtectionKey".to_string()),
        ),
        (
            "RandomTrailers = ON",
            "RandomTrailers = maybe",
            ConfError::BadValue("RandomTrailers"),
        ),
        ("H1 = 1-4", "H1 = 7-9", ConfError::BadValue("H1")),
        ("S1 = 12", "S1 = 11", ConfError::BadValue("S1")),
        (
            "ContentPaddingAddition = 1-2",
            "ContentPaddingAddition = 65536",
            ConfError::BadValue("ContentPaddingAddition"),
        ),
        (
            "RekeyTimeout = 5-10",
            "RekeyTimeout = 10-5",
            ConfError::BadValue("RekeyTimeout"),
        ),
        ("H1 = 1-4", "H1 = 1-2-3", ConfError::BadValue("H1")),
        (
            "PersistentKeepalive = 20-30",
            "PersistentKeepalive = 65536",
            ConfError::BadValue("PersistentKeepalive"),
        ),
        (
            "PersistentKeepalive = 20-30",
            "PersistentKeepalive = 20\nPersistentKeepalive = 30",
            ConfError::DuplicateKey("PersistentKeepalive".to_string()),
        ),
        ("Jmin = 50", "Jmin = 200", ConfError::BadValue("Jmin")),
    ];
    for (old, new, expected) in cases {
        assert_eq!(parse(&v31_conf().replace(old, new)).unwrap_err(), *expected);
    }
    // Число и OFF — допустимые булевы значения upstream.
    let relaxed = v31_conf()
        .replace("RandomTrailers = ON", "RandomTrailers = 2")
        .replace("DisableCookies = 0", "DisableCookies = OFF");
    let conf = parse(&relaxed).unwrap();
    assert_eq!(conf.random_trailers.as_deref(), Some("on"));
    assert_eq!(conf.disable_cookies.as_deref(), Some("off"));
}

#[test]
fn error_messages_are_human_readable() {
    assert_eq!(
        ConfError::BadSection(3).to_string(),
        "строка 3: неизвестная секция"
    );
    assert_eq!(
        ConfError::BadLine(2).to_string(),
        "строка 2: ожидается 'Ключ = значение'"
    );
    assert_eq!(
        ConfError::UnknownKey("X".into()).to_string(),
        "неизвестный ключ 'X'"
    );
    assert_eq!(
        ConfError::DuplicateKey("X".into()).to_string(),
        "повтор ключа 'X'"
    );
    assert_eq!(
        ConfError::MissingKey("X").to_string(),
        "отсутствует обязательный ключ 'X'"
    );
    assert_eq!(
        ConfError::BadValue("X").to_string(),
        "некорректное значение 'X'"
    );
    assert_eq!(
        ConfError::MultiplePeers.to_string(),
        "поддерживается ровно один [Peer]"
    );
}
