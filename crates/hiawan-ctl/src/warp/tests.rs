//! Unit-тесты менеджера Cloudflare WARP (§24 ТЗ).

use super::*;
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

fn profile() -> WarpProfile {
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
    };
    assert!(a.render().contains("jc 4"));
    assert!(a.render().contains("h4 4"));
}

#[test]
fn interface_commands_include_mtu_1280() {
    let cmds = render_interface_commands(&profile(), WarpDriver::Wireguard);
    assert!(cmds.iter().any(|c| c.contains("mtu 1280")));
    assert!(cmds.iter().any(|c| c.contains("type wireguard")));
    let awg = render_interface_commands(&profile(), WarpDriver::AmneziaWg);
    assert!(awg.iter().any(|c| c.contains("awg set")));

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
    });
    let cmds = render_interface_commands(&p, WarpDriver::AmneziaWg);
    assert!(cmds
        .iter()
        .any(|c| c.contains("jc 4") && c.contains("h4 4")));
}

#[test]
fn anti_loop_rules_use_mask_and_bypass() {
    let cmds = render_anti_loop_rules(&profile(), "wan", "192.168.1.1");
    assert!(cmds.iter().any(|c| c.contains("/0x00ff0000")));
    assert!(cmds.iter().any(|c| c.contains("lookup 101")));
    assert!(cmds.iter().any(|c| c.contains("0x40000000")));
    assert!(cmds.iter().any(|c| c.contains("fwmark")));
    assert!(cmds.iter().any(|c| c.contains("162.159.192.1/32")));
    assert!(cmds.iter().any(|c| c.contains("default dev wg_warp")));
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
