//! Unit-тесты менеджера Cloudflare WARP (§24 ТЗ).

use super::*;
use base64::engine::general_purpose::STANDARD;
use base64::Engine;
use std::os::unix::fs::PermissionsExt;

const RESPONSE: &str = r#"{
  "id":"dev-123","token":"tok-456","type":"Android",
  "config":{
    "client_id":"cid-789",
    "peers":[{"public_key":"PEERKEY","endpoint":{"v4":"162.159.192.1:2408","v6":"[2606:4700:d0::a29f:c001]:2408"}}],
    "interface":{"addresses":{"v4":"172.16.0.2","v6":"fd01:5ca1:ab1e:8e4c::2"}}
  },
  "account":{"license":"WARP-PLUS"}
}"#;

pub(super) fn profile() -> WarpProfile {
    parse_register_response(RESPONSE).unwrap()
}

#[test]
fn driver_selection() {
    assert_eq!(WarpDriver::select(true, true), WarpDriver::AmneziaWg);
    assert_eq!(WarpDriver::select(true, false), WarpDriver::Wireguard);
    assert_eq!(WarpDriver::select(false, true), WarpDriver::Wireguard);
    assert_eq!(WarpDriver::AmneziaWg.genl_family(), "amneziawg");
    assert_eq!(WarpDriver::Wireguard.as_str(), "wireguard");
}

#[test]
fn register_request_shape() {
    let r = build_register_request("PUBKEY", "2026-01-01T00:00:00Z");
    assert_eq!(r.method, "POST");
    assert_eq!(r.url, "https://cloudflareclient.com/v0a2158/reg");
    assert!(r
        .headers
        .iter()
        .any(|(k, v)| k == "User-Agent" && v == "okhttp/3.12.1"));
    assert!(r.body.contains("\"key\":\"PUBKEY\""));
    assert!(r.body.contains("\"type\":\"Android\""));
    assert!(r.body.contains("\"tos\":\"2026-01-01T00:00:00Z\""));
    let r2 = build_register_request_for_prefix("/v0a4005/reg", "PUBKEY", "2026-01-01T00:00:00Z");
    assert_eq!(r2.url, "https://cloudflareclient.com/v0a4005/reg");
    assert!(should_fallback_register(Some(404), true));
    assert!(should_fallback_register(Some(522), true));
    assert!(should_fallback_register(Some(524), true));
    assert!(should_fallback_register(None, false));
    assert!(!should_fallback_register(Some(200), true));
}

#[test]
fn license_request_shape() {
    let p = profile();
    let r = build_license_request(&p, "LIC", "TOK");
    assert_eq!(r.method, "PUT");
    assert!(r.url.contains("/dev-123/account"));
    assert!(r.body.contains("LIC"));
    assert!(r.headers.iter().any(|(k, _)| k == "Authorization"));
}

#[test]
fn parse_register_response_ok() {
    let p = profile();
    assert_eq!(p.device_id, "dev-123");
    assert_eq!(p.access_token, "tok-456");
    assert_eq!(p.peer_public_key, "PEERKEY");
    assert_eq!(p.ipv4, "172.16.0.2");
    assert_eq!(p.ipv6, "fd01:5ca1:ab1e:8e4c::2");
    assert_eq!(p.client_id, "cid-789");
    assert_eq!(p.endpoints[0].address(), "162.159.192.1:2408");
    assert_eq!(p.license.as_deref(), Some("WARP-PLUS"));
}

#[test]
fn parse_register_response_rejects_bad_payloads() {
    assert_eq!(parse_register_response("nope"), Err(WarpError::BadJson));
    assert_eq!(
        parse_register_response("{}"),
        Err(WarpError::MissingField("id"))
    );
    for e in [
        WarpError::Io("x"),
        WarpError::BadJson,
        WarpError::MissingField("x"),
        WarpError::BadKey,
        WarpError::BadEndpoint("x".into()),
        WarpError::LicenseNotActive,
    ] {
        assert!(!e.to_string().is_empty());
    }
    assert!(parse_endpoint("nonsense").is_err());
    assert!(parse_endpoint(":2408").is_err());
    // Нечисловой порт и переполнение u16 — покрываем замыкание map_err.
    assert!(matches!(
        parse_endpoint("1.2.3.4:notaport"),
        Err(WarpError::BadEndpoint(_))
    ));
    assert!(matches!(
        parse_endpoint("1.2.3.4:70000"),
        Err(WarpError::BadEndpoint(_))
    ));
    assert_eq!(parse_endpoint("1.2.3.4:500").unwrap().port, 500);
}

#[test]
fn keypair_generation_is_local_32_bytes() {
    let (priv_b64, pub_b64) = generate_keypair().unwrap();
    assert_eq!(STANDARD.decode(&priv_b64).unwrap().len(), 32);
    assert_eq!(STANDARD.decode(&pub_b64).unwrap().len(), 32);
    assert_ne!(priv_b64, pub_b64);
}

#[test]
fn awg_params_render_all_fields() {
    let a = AwgParams {
        jc: 4,
        jmin: 10,
        jmax: 50,
        s1: 15,
        s2: 25,
        h1: 1,
        h2: 2,
        h3: 3,
        h4: 4,
        s3: Some(5),
        s4: Some(6),
        i1: Some("<b 0xcafe>".into()),
        i2: None,
        i3: None,
        i4: None,
        i5: None,
        header_protection_key: Some("/etc/hiawan/hpk".into()),
        content_padding_addition: Some("0-50".into()),
        rekey_after_time: Some("120-180".into()),
        rekey_timeout: Some("5".into()),
        reject_after_time: Some("180".into()),
        keepalive_timeout: Some("10".into()),
        max_handshake_attempts: Some("18".into()),
        random_trailers: Some("off".into()),
        disable_cookies: Some("on".into()),
    };
    let r = a.render();
    assert!(r.contains("jc 4"));
    assert!(r.contains("h4 4"));
    assert!(r.contains("s3 5 s4 6"));
    assert!(r.contains("i1 '<b 0xcafe>'"));
    assert!(r.contains("header-protection-key '/etc/hiawan/hpk'"));
    assert!(r.contains("content-padding-addition '0-50'"));
    assert!(r.contains("rekey-after-time '120-180'"));
    assert!(r.contains("random-trailers 'off'"));
    assert!(r.contains("disable-cookies 'on'"));
}

#[test]
fn interface_commands_include_mtu_1280() {
    let cmds = render_interface_commands(&profile(), WarpDriver::Wireguard);
    assert!(cmds.iter().any(|c| c.contains("mtu 1280")));
    assert!(cmds.iter().any(|c| c.contains("type wireguard")));
    assert!(cmds
        .iter()
        .any(|c| c.contains("private-key /run/hiawan/warp.key")));
    assert!(cmds.iter().any(|c| c.contains("umask 077; printf '%s'")));
    // Ключ пишется во временный файл 0600, а не передаётся в argv wg set.
    let mut p2 = profile();
    p2.private_key = "PRIVBASE64".into();
    let cmds2 = render_interface_commands(&p2, WarpDriver::Wireguard);
    assert!(!cmds2
        .iter()
        .any(|c| c.contains("PRIVBASE64") && c.contains("wg set")));
    assert!(cmds2
        .iter()
        .any(|c| c.contains("printf '%s' 'PRIVBASE64' > /run/hiawan/warp.key")));
    let awg = render_interface_commands(&profile(), WarpDriver::AmneziaWg);
    assert!(awg.iter().any(|c| c.contains("awg set")));
    assert!(awg
        .iter()
        .any(|c| c.contains("private-key /run/hiawan/warp.key")));

    // Ветка с включённой обфускацией AmneziaWG: параметры попадают в команду.
    let mut p = profile();
    p.awg = Some(AwgParams {
        jc: 4,
        jmin: 10,
        jmax: 50,
        s1: 15,
        s2: 25,
        h1: 1,
        h2: 2,
        h3: 3,
        h4: 4,
        s3: None,
        s4: None,
        i1: Some("<b 0x01>".into()),
        i2: None,
        i3: None,
        i4: None,
        i5: None,
        header_protection_key: None,
        content_padding_addition: None,
        rekey_after_time: None,
        rekey_timeout: None,
        reject_after_time: None,
        keepalive_timeout: None,
        max_handshake_attempts: None,
        random_trailers: None,
        disable_cookies: None,
    });
    let cmds = render_interface_commands(&p, WarpDriver::AmneziaWg);
    let peer = cmds
        .iter()
        .find(|c| c.contains("awg set wg_warp private-key"))
        .unwrap();
    assert!(!peer.contains("jc 4"));
    assert!(peer.contains("allowed-ips 0.0.0.0/0,::/0"));
    assert!(peer.contains("persistent-keepalive 25"));
    assert!(cmds.iter().any(|c| c.starts_with("awg set wg_warp jc 4")
        && c.contains("h4 4")
        && c.contains("i1 '<b 0x01>'")));
    // Без AWG-драйвера параметры обфускации в `wg set` не попадают.
    let plain = render_interface_commands(&p, WarpDriver::Wireguard);
    assert!(!plain.iter().any(|c| c.contains("jc 4")));
}

#[test]
fn anti_loop_rules_use_mask_and_bypass() {
    let cmds = render_anti_loop_rules(&profile(), "wan", "192.168.1.1", WarpDriver::Wireguard);
    assert!(cmds.iter().any(|c| c.contains("/0x00ff0000")));
    assert!(cmds.iter().any(|c| c.contains("lookup 101")));
    assert!(cmds.iter().any(|c| c.contains("0x10000000")));
    assert!(cmds
        .iter()
        .any(|c| c.contains("comment \"hiawan-warp-bypass\"")));
    assert!(cmds.iter().any(|c| c.contains("fwmark")));
    assert!(cmds.iter().any(|c| c.contains("162.159.192.1/32")));
    assert!(cmds.iter().any(|c| c.contains("default dev wg_warp")));
    // PPPoE/point-to-point: без шлюза endpoint-маршрут идёт просто через dev.
    let pppoe = render_anti_loop_rules(&profile(), "pppoe-wan", "", WarpDriver::Wireguard);
    assert!(pppoe
        .iter()
        .any(|c| c == "ip route replace 162.159.192.1/32 dev pppoe-wan"));
    assert!(!pppoe.iter().any(|c| c.contains("162.159.192.1/32 via")));
}

#[test]
fn public_json_hides_secrets_and_keeps_fields() {
    let mut p = profile();
    p.license = Some("WARP-PLUS-KEY".into());
    let v = profile_public_json(&p);
    assert_eq!(v["private_key"], "<redacted>");
    assert_eq!(v["access_token"], "<redacted>");
    assert_eq!(v["license"], "<redacted>");
    // Несекретные поля остаются читаемыми.
    assert_eq!(v["ipv4"], "172.16.0.2");
    assert_eq!(v["peer_public_key"], "PEERKEY");
    assert_eq!(
        v["endpoints"][0]["address"].as_str().unwrap_or_default(),
        ""
    );
    // Отсутствующая лицензия остаётся null, а не "<redacted>".
    let mut bare = profile();
    bare.license = None;
    let bare_v = profile_public_json(&bare);
    assert!(bare_v["license"].is_null());
}

#[test]
fn endpoint_pool_and_rotation() {
    let mut pool = EndpointPool::default_pool();
    assert_eq!(
        pool.len(),
        DEFAULT_WARP_HOSTS.len() * DEFAULT_WARP_PORTS.len()
    );
    assert!(pool.len() > 200);
    assert!(!pool.is_empty());
    assert!(EndpointPool {
        candidates: vec![],
        index: 0,
        failures: 0
    }
    .is_empty());
    let first = pool.current().unwrap().clone();
    assert_eq!(first.address(), "162.159.192.1:2408");
    let next = pool.advance().unwrap();
    assert_ne!(next, first);
    assert_eq!(pool.failures, 0);
    assert_eq!(pool.record_failure(), 1);
    assert!(Endpoint {
        host: "x".into(),
        port: 1
    }
    .address()
    .contains("x:1"));
    assert!(EndpointPool {
        candidates: vec![],
        index: 0,
        failures: 0
    }
    .advance()
    .is_none());
}

#[test]
fn health_and_watchdog_decisions() {
    assert!(!needs_failover(10, 0));
    assert!(needs_failover(151, 0));
    assert!(needs_failover(0, 3));
    assert_eq!(WARP_HANDSHAKE_MAX_AGE_SEC, 150);
    assert_eq!(WARP_PROBE_FAILURE_THRESHOLD, 3);
    let mut pool = EndpointPool::default_pool();
    assert_eq!(watchdog_tick(10, 0, &mut pool), WatchdogAction::Healthy);
    assert_eq!(watchdog_tick(200, 0, &mut pool), WatchdogAction::Roam);
    let mut empty = EndpointPool {
        candidates: vec![],
        index: 0,
        failures: 0,
    };
    assert_eq!(watchdog_tick(200, 0, &mut empty), WatchdogAction::FailOpen);
}

#[test]
fn parse_latest_handshake_and_age() {
    assert_eq!(
        parse_latest_handshake("PEERKEY\t1700000000\n"),
        Some(1700000000)
    );
    assert_eq!(parse_latest_handshake("A\t10\nB\t20\n"), Some(20));
    assert_eq!(parse_latest_handshake(""), None);
    assert_eq!(parse_latest_handshake("garbage"), None);
    assert_eq!(handshake_age_sec(1700000100, 1700000000), 100);
    assert!(handshake_age_sec(100, 0) > 1_000_000);
    let (age, fail) = watchdog_decide(1700000300, Some(1700000000), 0);
    assert_eq!(age, 300);
    assert!(fail);
    let (_, ok) = watchdog_decide(1700000100, Some(1700000000), 0);
    assert!(!ok);
}

#[test]
fn probe_command_and_result() {
    let cmd = render_probe_cmd();
    assert!(cmd.contains("--interface wg_warp"));
    assert!(cmd.starts_with("curl -4 "));
    assert!(cmd.contains("curl"));
    assert!(probe_ok("204", 0));
    assert!(probe_ok("302", 0));
    assert!(!probe_ok("000", 7));
    assert!(!probe_ok("500", 0));
    assert!(!probe_ok("", 0));
    assert_eq!(
        render_latest_handshake_cmd(WarpDriver::Wireguard),
        "wg show wg_warp latest-handshakes"
    );
    assert_eq!(
        render_latest_handshake_cmd(WarpDriver::AmneziaWg),
        "awg show wg_warp latest-handshakes"
    );
}

#[test]
fn firewall_zone_is_managed_by_uci_and_idempotent() {
    let up = render_firewall_commands(true);
    assert!(up.contains(&"uci set firewall.hiawan_warp=zone".to_string()));
    assert!(up.contains(&"uci set firewall.hiawan_warp.device='wg_warp'".to_string()));
    assert!(up.contains(&"uci set firewall.hiawan_warp.input='ACCEPT'".to_string()));
    assert!(up.contains(&"uci set firewall.hiawan_warp.forward='ACCEPT'".to_string()));
    assert!(up.contains(&"uci set firewall.hiawan_warp_fwd_lan.src='lan'".to_string()));
    assert!(up.contains(&"uci set firewall.hiawan_warp_fwd_out.dest='lan'".to_string()));
    assert!(up.contains(&"uci commit firewall".to_string()));
    assert!(up
        .last()
        .is_some_and(|c| c.contains("fw4 reload") && c.contains("/etc/init.d/firewall reload")));
    assert_eq!(up.len(), 16);
    // Повторный up не плодит секции: команды идентичны.
    assert_eq!(up, render_firewall_commands(true));

    let down = render_firewall_commands(false);
    assert!(down.contains(&"uci -q delete firewall.hiawan_warp".to_string()));
    assert!(down.contains(&"uci -q delete firewall.hiawan_warp_fwd_lan".to_string()));
    assert!(down.contains(&"uci -q delete firewall.hiawan_warp_fwd_out".to_string()));
    assert!(down.contains(&"uci commit firewall".to_string()));
    // Down не содержит set-команд зоны.
    assert!(!down
        .iter()
        .any(|c| c.contains("=zone") || c.contains(".src=")));
}

#[test]
fn roam_command_keeps_interface_up() {
    let p = profile();
    let ep = Endpoint {
        host: "188.114.96.1".into(),
        port: 500,
    };
    let cmd = render_endpoint_roam(&p, &ep, WarpDriver::AmneziaWg);
    assert!(cmd.starts_with("awg set wg_warp peer"));
    assert!(cmd.contains("188.114.96.1:500"));
    assert!(!cmd.contains("ip link")); // без разрыва интерфейса
}

#[test]
fn down_commands_cleanup_nft_rules_and_key() {
    let cmds = render_warp_down_commands(None);
    assert!(cmds.iter().any(|c| c.contains("hiawan-warp-bypass")));
    assert!(cmds.iter().any(|c| c.contains("ip link del dev wg_warp")));
    assert!(cmds
        .iter()
        .any(|c| c.contains("rm -f /run/hiawan/warp.key")));
    let cmds = render_warp_down_commands(Some(&profile()));
    assert!(cmds
        .iter()
        .any(|c| c.contains("ip route del 162.159.192.1/32")));
}

#[test]
fn save_and_load_profile_0600() {
    let dir = std::env::temp_dir().join("hiawan-warp-tests");
    std::fs::create_dir_all(&dir).unwrap();
    let path = dir.join("warp.json");
    let p = profile();
    save_profile(path.to_str().unwrap(), &p).unwrap();
    assert_eq!(
        std::fs::metadata(&path).unwrap().permissions().mode() & 0o777,
        0o600
    );
    assert_eq!(load_profile(path.to_str().unwrap()).unwrap(), p);
    assert!(matches!(
        load_profile("/no/such.json"),
        Err(WarpError::Io(_))
    ));
}

#[test]
fn awg_2_0_3_1_profile_roundtrip_and_shell_escaping() {
    let json = r#"{
      "jc":4,"jmin":40,"jmax":70,"s1":0,"s2":0,"h1":1,"h2":2,"h3":3,"h4":4,
      "s3":5,"s4":6,
      "i1":"<b 0xce00>","i2":"a'b","i3":null,"i4":null,"i5":null,
      "header_protection_key":"/etc/hiawan/hpk",
      "content_padding_addition":"0-50","rekey_after_time":"120-180",
      "random_trailers":"off","disable_cookies":"on"
    }"#;
    let a: AwgParams = serde_json::from_str(json).unwrap();
    let rendered = a.render();
    assert!(rendered.contains("i1 '<b 0xce00>'"));
    assert!(rendered.contains("i2 'a'\\''b'"));
    assert!(rendered.contains("header-protection-key '/etc/hiawan/hpk'"));
    assert!(rendered.contains("rekey-after-time '120-180'"));
    let roundtrip = serde_json::to_string(&a).unwrap();
    let a2: AwgParams = serde_json::from_str(&roundtrip).unwrap();
    assert_eq!(a, a2);
    // Старые профили без расширенных полей остаются совместимыми.
    let legacy: AwgParams = serde_json::from_str(
        r#"{"jc":4,"jmin":40,"jmax":70,"s1":0,"s2":0,"h1":1,"h2":2,"h3":3,"h4":4}"#,
    )
    .unwrap();
    assert!(legacy.i1.is_none() && legacy.random_trailers.is_none());
}
