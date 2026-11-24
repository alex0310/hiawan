//! Чистая логика маршрутизации/конфигурации MASQUE-туннеля (Sans-I/O):
//! конфиг демона из профиля enroll, рендер ip/nft/fw4 команд и redaction.
//! Сетевые вызовы и запуск демона — в `bin/glue/warp_sys.rs`.

use super::masque::MasqueProfile;
use super::{
    render_tunnel_firewall_commands, WarpError, WARP_PREF, WARP_ROUTE_ID, WARP_SOCKET_FWMARK,
    WARP_TABLE_ID,
};
use hiawan_core::mark;
use hiawan_masque::config::{MasqueConfig, MASQUE_AUTHORITY, MASQUE_IFACE, MASQUE_MTU, MASQUE_SNI};
use std::path::Path;

/// Комментарий nft-правила bypass для пакетов выхода из MASQUE-TUN.
pub const MASQUE_NFT_COMMENT: &str = "hiawan-masque-bypass";
/// Имя fw4-зоны (и префикс секций forwarding).
pub const MASQUE_FIREWALL_ZONE: &str = "hiawan_masque";
/// Имя конфига демона рядом с секретным профилем enroll.
pub const MASQUE_DAEMON_CONFIG_NAME: &str = "masque.json";

/// Конфиг демона лежит рядом с профилем enroll: /etc/hiawan/warp-masque.json
/// → /etc/hiawan/masque.json. Оба файла секретны (0600).
pub fn daemon_config_path(enroll_path: &str) -> String {
    Path::new(enroll_path)
        .with_file_name(MASQUE_DAEMON_CONFIG_NAME)
        .to_string_lossy()
        .into_owned()
}

/// Конфиг демона из профиля enrollment. `fwmark` направляет QUIC-сокет
/// мимо таблицы туннеля — как `wg set ... fwmark` в WG-пути.
pub fn build_daemon_config(p: &MasqueProfile, port: u16) -> MasqueConfig {
    MasqueConfig {
        dev: MASQUE_IFACE.to_string(),
        host: p.endpoint_host.clone(),
        port,
        fwmark: WARP_SOCKET_FWMARK,
        client_key_b64: p.client_key_b64.clone(),
        server_spki_b64: p.server_spki_b64.clone(),
        ipv4: p.ipv4.clone(),
        ipv6: p.ipv6.clone(),
        sni: MASQUE_SNI.to_string(),
        authority: MASQUE_AUTHORITY.to_string(),
        idle_ms: 30_000,
        keepalive_ms: 25_000,
        handshake_ms: 8_000,
    }
}

pub fn save_daemon_config(path: &str, cfg: &MasqueConfig) -> Result<(), WarpError> {
    let json = serde_json::to_string_pretty(cfg).map_err(|_| WarpError::BadJson)?;
    super::api::write_secret_file(path, &json)
}

pub fn load_daemon_config(path: &str) -> Result<MasqueConfig, WarpError> {
    let text = super::api::read_profile_file(path)?;
    serde_json::from_str(&text).map_err(|_| WarpError::BadJson)
}

/// Статус MASQUE: токен и приватный ключ never в stdout/логах.
pub fn profile_public_json(p: &MasqueProfile) -> serde_json::Value {
    let mut v = serde_json::to_value(p).unwrap_or(serde_json::Value::Null);
    for key in ["access_token", "client_key_b64"] {
        if v.get(key).is_some_and(|x| !x.is_null()) {
            v[key] = serde_json::Value::String("<redacted>".to_string());
        }
    }
    v
}

/// Команды после запуска демона (TUN уже создан): адреса/MTU, ip rule,
/// default-маршрут через TUN, endpoint через WAN, bypass в nft, fw4-зона.
pub fn render_up_commands(cfg: &MasqueConfig, wan_dev: &str, wan_gw: &str) -> Vec<String> {
    let dev = &cfg.dev;
    let mut out = vec![
        std::format!(
            "ip address add {}/32 dev {} 2>/dev/null || true",
            MasqueConfig::addr_without_prefix(&cfg.ipv4),
            dev
        ),
        std::format!("ip link set mtu {} dev {} up", MASQUE_MTU, dev),
    ];
    if !cfg.ipv6.is_empty() {
        out.push(std::format!(
            "ip -6 address add {}/128 dev {} 2>/dev/null || true",
            MasqueConfig::addr_without_prefix(&cfg.ipv6),
            dev
        ));
    }
    out.extend(render_route_commands(Some(cfg), wan_dev, wan_gw));
    out.push(render_nft_bypass_add(dev));
    out.extend(render_tunnel_firewall_commands(
        dev,
        MASQUE_FIREWALL_ZONE,
        true,
    ));
    out
}

/// Маршруты и правила (отдельно от интерфейсных команд — для тестов и
/// повторного применения без смены адресов).
pub fn render_route_commands(
    cfg: Option<&MasqueConfig>,
    wan_dev: &str,
    wan_gw: &str,
) -> Vec<String> {
    let mut out = Vec::new();
    let dev = cfg.map(|c| c.dev.as_str()).unwrap_or(MASQUE_IFACE);
    for family in ["", "-6 "] {
        out.push(std::format!(
            "ip {family}rule del fwmark {:#010x}/{:#010x} lookup {} pref {} 2>/dev/null || true; ip {family}rule add fwmark {:#010x}/{:#010x} lookup {} pref {}",
            mark::fwmark_for_route(WARP_ROUTE_ID), mark::HIAWAN_ROUTE_MASK, WARP_TABLE_ID, WARP_PREF,
            mark::fwmark_for_route(WARP_ROUTE_ID), mark::HIAWAN_ROUTE_MASK, WARP_TABLE_ID, WARP_PREF
        ));
        out.push(std::format!(
            "ip {family}route replace default dev {} table {}",
            dev,
            WARP_TABLE_ID
        ));
    }
    // Точка MASQUE всегда через WAN, иначе QUIC завернётся сам в себя.
    if let Some(cfg) = cfg {
        if let Some(ip) = parse_endpoint_ipv4(&cfg.host) {
            out.push(std::format!(
                "ip route replace {}/32 via {} dev {}",
                ip,
                wan_gw,
                wan_dev
            ));
        }
    }
    out
}

fn parse_endpoint_ipv4(host: &str) -> Option<std::net::Ipv4Addr> {
    host.parse().ok()
}

fn render_nft_bypass_add(dev: &str) -> String {
    let rule = std::format!(
        "oifname \"{}\" ct mark set (ct mark & {:#010x}) | {:#010x} comment \"{}\"",
        dev,
        mark::HIAWAN_OPENWRT_MASK,
        mark::HIAWAN_BYPASS_BIT,
        MASQUE_NFT_COMMENT
    );
    let quoted = rule.replace('\'', "'\\''");
    std::format!(
        "nft -a list chain inet hiawan output 2>/dev/null | grep -q 'comment \"{}\"' || nft add rule inet hiawan output '{}'",
        MASQUE_NFT_COMMENT, quoted
    )
}

/// Снятие туннеля: удаляем bypass по handle, правила/таблицы, TUN и зону.
pub fn render_down_commands(cfg: &MasqueConfig) -> Vec<String> {
    let mut out = vec![
        std::format!(
            "nft -a list chain inet hiawan output 2>/dev/null | awk '/comment \"{}\"/{{for(i=1;i<=NF;i++) if($i==\"handle\") print $(i+1)}}' | while read -r h; do nft delete rule inet hiawan output handle $h; done",
            MASQUE_NFT_COMMENT
        ),
        std::format!(
            "ip rule del fwmark {:#010x}/{:#010x} lookup {} pref {} 2>/dev/null || true",
            mark::fwmark_for_route(WARP_ROUTE_ID), mark::HIAWAN_ROUTE_MASK, WARP_TABLE_ID, WARP_PREF),
        std::format!(
            "ip -6 rule del fwmark {:#010x}/{:#010x} lookup {} pref {} 2>/dev/null || true",
            mark::fwmark_for_route(WARP_ROUTE_ID), mark::HIAWAN_ROUTE_MASK, WARP_TABLE_ID, WARP_PREF),
        std::format!("ip route flush table {} 2>/dev/null || true", WARP_TABLE_ID),
        std::format!("ip -6 route flush table {} 2>/dev/null || true", WARP_TABLE_ID),
        std::format!("ip link del dev {} 2>/dev/null || true", cfg.dev),
    ];
    out.extend(render_tunnel_firewall_commands(
        &cfg.dev,
        MASQUE_FIREWALL_ZONE,
        false,
    ));
    out
}

#[cfg(test)]
mod tests {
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
        assert!(up.iter().any(|c| c.contains(MASQUE_NFT_COMMENT)));
        assert!(up.contains(&format!(
            "uci set firewall.{MASQUE_FIREWALL_ZONE}.device='hiawan-masque0'"
        )));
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
}
