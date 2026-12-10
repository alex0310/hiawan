use super::*;
use crate::warp::{parse_register_response, Endpoint};
use std::os::unix::fs::PermissionsExt;

fn profile() -> MasqueProfile {
    let reg = r#"{"id":"dev-1","token":"tok-1","config":{
            "client_id":"cid",
            "peers":[{"public_key":"PEERKEY","endpoint":{"v4":"162.159.192.1:2408","ports":[2408,500]}}],
            "interface":{"addresses":{"v4":"172.16.0.2","v6":"2606:4700:d0::2"}}}}"#;
    let device = parse_register_response(reg).unwrap();
    MasqueProfile {
        device_id: device.device_id,
        access_token: device.access_token,
        client_key_b64: "PKCS8B64".into(),
        server_spki_b64: "SPKIB64".into(),
        ipv4: "172.16.0.2/32".into(),
        ipv6: "2606:4700:d0::2".into(),
        endpoint_host: "162.159.198.1".into(),
    }
}

#[test]
fn daemon_config_comes_from_profile() {
    let cfg = build_daemon_config(&profile(), 4500);
    assert_eq!(cfg.host, "162.159.198.1");
    assert_eq!(cfg.port, 4500);
    assert_eq!(cfg.client_key_b64, "PKCS8B64");
    assert_eq!(cfg.server_spki_b64, "SPKIB64");
    assert_eq!(cfg.fwmark, WARP_SOCKET_FWMARK);
    assert_eq!(cfg.fwmark, mark::HIAWAN_TUNNEL_SOCKET_FWMARK);
    assert_eq!(cfg.fwmark, 0x8000);
    assert_eq!(cfg.sni, MASQUE_SNI);
    assert_eq!(cfg.authority, MASQUE_AUTHORITY);
    assert_eq!(cfg.dev, MASQUE_IFACE);
}

#[test]
fn config_path_sits_next_to_enroll_profile() {
    assert_eq!(
        daemon_config_path("/etc/hiawan/warp-masque.json"),
        "/etc/hiawan/masque.json"
    );
    assert_eq!(daemon_config_path("/tmp/x/mq.json"), "/tmp/x/masque.json");
}

#[test]
fn config_roundtrip_is_secret() {
    let dir = std::env::temp_dir().join("hiawan-masque-route-test");
    std::fs::create_dir_all(&dir).unwrap();
    let path = dir.join("masque.json");
    let s = path.to_str().unwrap();
    let cfg = build_daemon_config(&profile(), 443);
    save_daemon_config(s, &cfg).unwrap();
    assert_eq!(
        std::fs::metadata(&path).unwrap().permissions().mode() & 0o777,
        0o600
    );
    assert_eq!(load_daemon_config(s).unwrap(), cfg);
    assert!(load_daemon_config("/no/such/masque.json").is_err());
}

#[test]
fn identical_config_keeps_file_untouched() {
    use std::os::unix::fs::PermissionsExt;
    let dir = std::env::temp_dir().join("hiawan-masque-route-idempotent");
    std::fs::create_dir_all(&dir).unwrap();
    let path = dir.join("masque.json");
    let s = path.to_str().unwrap();
    let cfg = build_daemon_config(&profile(), 443);
    save_daemon_config(s, &cfg).unwrap();
    // Имитируем «уже записанный» конфиг: если функция перезапишет его,
    // write_secret_file вернёт 0600. Пропуск оставляет 0644.
    std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o644)).unwrap();
    save_daemon_config(s, &cfg).unwrap();
    assert_eq!(
        std::fs::metadata(&path).unwrap().permissions().mode() & 0o777,
        0o644
    );
    assert_eq!(load_daemon_config(s).unwrap(), cfg);
    // Изменившийся конфиг обязательно перезаписывается.
    save_daemon_config(s, &build_daemon_config(&profile(), 4500)).unwrap();
    assert_eq!(load_daemon_config(s).unwrap().port, 4500);
    assert_eq!(
        std::fs::metadata(&path).unwrap().permissions().mode() & 0o777,
        0o600
    );
}

#[test]
fn restart_needed_only_for_running_daemon_with_stale_config() {
    assert!(!needs_daemon_restart(false, true, true));
    assert!(!needs_daemon_restart(true, false, false));
    // Новая enrollment: файл заменён после старта процесса.
    assert!(needs_daemon_restart(true, false, true));
    // Смена порта/ключа: содержимое отличается.
    assert!(needs_daemon_restart(true, true, false));
    assert!(needs_daemon_restart(true, true, true));
}

#[test]
fn status_redacts_secrets() {
    let v = profile_public_json(&profile());
    let text = v.to_string();
    assert!(text.contains("<redacted>"));
    assert!(!text.contains("PKCS8B64"));
    assert!(!text.contains("tok-1"));
    assert_eq!(v["endpoint_host"], "162.159.198.1");
}

#[test]
fn up_and_down_commands_cover_loop_protection() {
    let cfg = build_daemon_config(&profile(), 443);
    let up = render_up_commands(&cfg, "wan", "192.168.1.1");
    assert!(up
        .iter()
        .any(|c| c.contains("ip address add 172.16.0.2/32")));
    assert!(up.iter().any(|c| c.contains("ip -6 address add")));
    assert!(up.iter().any(|c| c.contains("ip link set mtu 1280")));
    assert!(up.iter().any(|c| c.contains("lookup 101 pref 1000")));
    assert!(up
        .iter()
        .any(|c| c.contains("default dev hiawan-masque0 table 101")));
    assert!(up
        .iter()
        .any(|c| c.contains("ip route replace 162.159.198.1/32 via 192.168.1.1 dev wan")));
    assert!(up
        .iter()
        .any(|c| { c == "ip route replace 162.159.198.1/32 via 192.168.1.1 dev wan table 101" }));
    assert!(up
        .iter()
        .any(|c| { c.contains("nft list table inet hiawan") && c.contains(MASQUE_NFT_COMMENT) }));
    assert!(up.contains(&format!(
        "uci set firewall.{MASQUE_FIREWALL_ZONE}.device='hiawan-masque0'"
    )));
    // LAN-клиенты требуют NAT: без masq=1 туннель видит чужой source.
    assert!(up.contains(&format!("uci set firewall.{MASQUE_FIREWALL_ZONE}.masq='1'")));
    assert!(up.contains(&format!(
        "uci set firewall.{MASQUE_FIREWALL_ZONE}_fwd_lan.dest='{MASQUE_FIREWALL_ZONE}'"
    )));
    // v4-адрес None — endpoint-маршрут не рендерится (hostname/v6).
    let v6 = MasqueProfile {
        endpoint_host: "2606:4700::1".into(),
        ..profile()
    };
    let up6 = render_route_commands(Some(&build_daemon_config(&v6, 443)), "wan", "gw");
    assert!(!up6.iter().any(|c| c.contains("ip route replace 2")));
    // Маршрут использует cfg.dev, а не хардкод имени по умолчанию.
    let custom = hiawan_masque::config::MasqueConfig {
        dev: "mq-custom0".into(),
        ..build_daemon_config(&profile(), 443)
    };
    let up_custom = render_route_commands(Some(&custom), "wan", "gw");
    assert!(up_custom
        .iter()
        .any(|c| c.contains("default dev mq-custom0 table 101")));

    let down = render_down_commands(&cfg);
    assert!(down
        .iter()
        .any(|c| c.contains(MASQUE_NFT_COMMENT) && c.contains("nft delete rule")));
    assert!(down
        .iter()
        .any(|c| c.contains("ip link del dev hiawan-masque0")));
    assert!(down.contains(&format!("uci -q delete firewall.{MASQUE_FIREWALL_ZONE}")));
    assert!(down.iter().any(|c| c.contains("ip route flush table 101")));
}

#[test]
fn default_route_parsing_and_endpoint_route() {
    assert_eq!(
        parse_ipv4_default_route("default via 78.29.0.1 dev wan proto static src 78.29.9.228"),
        Some(("wan".into(), Some("78.29.0.1".into())))
    );
    assert_eq!(
        parse_ipv4_default_route("default dev pppoe-wan scope link"),
        Some(("pppoe-wan".into(), None))
    );
    assert_eq!(
        parse_ipv4_default_route("162.159.198.2 via 78.29.0.1 dev wan"),
        None
    );
    assert_eq!(parse_ipv4_default_route("default"), None);
    let cfg = build_daemon_config(&profile(), 443);
    let via = render_route_commands(Some(&cfg), "wan", "78.29.0.1");
    assert!(via
        .iter()
        .any(|c| c == "ip route replace 162.159.198.1/32 via 78.29.0.1 dev wan"));
    assert!(via
        .iter()
        .any(|c| c == "ip route replace 162.159.198.1/32 via 78.29.0.1 dev wan table 101"));
    let onlink = render_route_commands(Some(&cfg), "pppoe-wan", "");
    assert!(onlink
        .iter()
        .any(|c| c == "ip route replace 162.159.198.1/32 dev pppoe-wan"));
    assert!(onlink
        .iter()
        .any(|c| c == "ip route replace 162.159.198.1/32 dev pppoe-wan table 101"));
    assert!(!onlink
        .iter()
        .any(|c| c.contains("ip route replace 162.159.198.1/32 via ")));
}

#[test]
fn tunnel_reply_bypass_is_inserted_before_classification() {
    let cfg = build_daemon_config(&profile(), 443);
    let up = render_up_commands(&cfg, "wan", "192.168.1.1");
    let inbound = up
        .iter()
        .find(|c| c.contains("iifname") && c.contains("prerouting"))
        .expect("reply из TUN должен сбрасывать route-биты");
    assert!(inbound.contains("nft insert rule inet hiawan prerouting"));
    assert!(inbound.contains("meta mark set (meta mark & 0xff00ffff) | 0x10000000"));
    assert!(!up
        .iter()
        .any(|c| c.contains("nft add rule inet hiawan prerouting")));
}

#[test]
fn stale_output_bypass_is_removed_on_down() {
    let cfg = build_daemon_config(&profile(), 443);
    let down = render_down_commands(&cfg);
    // Убираем и старый правильный handle в output, если он остался после
    // предыдущей версии пакета.
    assert_eq!(
        down.iter()
            .filter(|c| c.contains(MASQUE_NFT_COMMENT) && c.contains("nft delete rule"))
            .count(),
        2
    );
}

#[test]
fn endpoint_route_is_installed_before_pbr_rule() {
    let cfg = build_daemon_config(&profile(), 443);
    let commands = render_route_commands(Some(&cfg), "wan", "192.168.1.1");
    let endpoint = commands
        .iter()
        .position(|c| c == "ip route replace 162.159.198.1/32 via 192.168.1.1 dev wan")
        .unwrap();
    let endpoint_in_tunnel_table = commands
        .iter()
        .position(|c| c == "ip route replace 162.159.198.1/32 via 192.168.1.1 dev wan table 101")
        .unwrap();
    let rule = commands
        .iter()
        .position(|c| c.contains("ip rule add fwmark"))
        .unwrap();
    let default_route = commands
        .iter()
        .position(|c| c.contains("default dev hiawan-masque0 table 101"))
        .unwrap();
    assert!(endpoint < rule);
    assert!(endpoint_in_tunnel_table < rule);
    assert!(rule < default_route);
}

#[test]
fn endpoint_ipv4_parsing() {
    assert_eq!(
        parse_endpoint_ipv4("162.159.198.1"),
        Some(std::net::Ipv4Addr::new(162, 159, 198, 1))
    );
    assert_eq!(parse_endpoint_ipv4("cloudflare.com"), None);
    // Endpoint-тип из API не смешиваем с рендером адресов.
    let e = Endpoint {
        host: "162.159.198.1".into(),
        port: 443,
    };
    assert_eq!(e.address(), "162.159.198.1:443");
}

#[test]
fn runtime_status_exposes_facts_and_metric() {
    assert!(route_is_tunnel(
        "default dev hiawan-masque0 table 101",
        "hiawan-masque0"
    ));
    assert!(!route_is_tunnel(
        "default via 78.29.0.1 dev wan",
        "hiawan-masque0"
    ));
    let mut v = serde_json::json!({"access_token":"<redacted>"});
    merge_runtime_status(
        &mut v,
        MasqueRuntimeFacts {
            tun_present: true,
            daemon_pid: Some(1234),
            route_present: true,
            last_probe_ok: Some(true),
            last_rtt_ms: Some(58),
            current_port: Some(500),
            fail_open: false,
        },
    );
    assert_eq!(v["runtime"]["daemon_pid"], 1234);
    assert_eq!(v["runtime"]["last_rtt_ms"], 58);
    assert_eq!(v["runtime"]["current_port"], 500);
    assert_eq!(v["runtime"]["hiawan_masque_fail_open"], 0);
    assert_eq!(v["access_token"], "<redacted>");
}
