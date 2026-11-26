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
    assert_eq!(conf.h4, Some(222222));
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
    assert_eq!(v["h4"], 222222);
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
        parse(&base().replace("10.7.0.2/32", "10.7.0.2")),
        Err(ConfError::BadValue("Address"))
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
