//! Конфиг демона MASQUE: профиль + параметры туннеля (JSON, 0600).

use serde::{Deserialize, Serialize};

/// Имя TUN-устройства по умолчанию.
pub const MASQUE_IFACE: &str = "hiawan-masque0";
/// MTU туннеля (как в steer, WB_MQ_MTU).
pub const MASQUE_MTU: u32 = 1280;
/// SNI и authority. `consumer-masque.cloudflareclient.com` не проходил на
/// части сетей; рабочий SNI подобран warpscout-сканером и проверен probe.
pub const MASQUE_SNI: &str = "www.apple.com";
pub const MASQUE_AUTHORITY: &str = "cloudflareaccess.com";
/// ALPN и протокол CONNECT-IP.
pub const MASQUE_ALPN: &str = "h3";
pub const MASQUE_PROTOCOL: &str = "cf-connect-ip";
/// Порты точки MASQUE: адрес даёт API, порт перебираем (steer/wbmain.c).
pub const MASQUE_PORTS: &[u16] = &[443, 500, 1701, 4500, 4443, 8443, 8095];

/// Конфиг демона: производный от профиля + параметры запуска.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct MasqueConfig {
    /// TUN-устройство.
    pub dev: String,
    /// Точка: IPv4/IPv6 литерал.
    pub host: String,
    pub port: u16,
    /// Метка сокета QUIC: наружу мимо самого туннеля.
    #[serde(default)]
    pub fwmark: u32,
    /// Приватный ключ P-256, base64 PKCS#8.
    pub client_key_b64: String,
    /// SPKI сервера, base64 DER.
    pub server_spki_b64: String,
    /// Адреса туннеля (могут нести /32 — обрезаем при настройке TUN).
    pub ipv4: String,
    #[serde(default)]
    pub ipv6: String,
    /// SNI/authority/ALPN/протокол — константы, но переопределяемы для тестов.
    #[serde(default)]
    pub sni: String,
    #[serde(default)]
    pub authority: String,
    /// Idle/keepalive/handshake, мс.
    pub idle_ms: u64,
    pub keepalive_ms: u64,
    pub handshake_ms: u64,
}

impl Default for MasqueConfig {
    fn default() -> Self {
        MasqueConfig {
            dev: MASQUE_IFACE.into(),
            host: String::new(),
            // 500 — рабочий порт точки Cloudflare (443 срывается на части сетей).
            port: 500,
            fwmark: 0,
            client_key_b64: String::new(),
            server_spki_b64: String::new(),
            ipv4: String::new(),
            ipv6: String::new(),
            sni: MASQUE_SNI.into(),
            authority: MASQUE_AUTHORITY.into(),
            idle_ms: 30_000,
            keepalive_ms: 25_000,
            handshake_ms: 8_000,
        }
    }
}

impl MasqueConfig {
    /// Следующий порт для перебора точек (roam/failover).
    pub fn next_port(&self) -> Option<u16> {
        let idx = MASQUE_PORTS.iter().position(|p| *p == self.port)?;
        MASQUE_PORTS.get(idx + 1).copied()
    }

    /// Адрес без префикса: `172.16.0.2/32` → `172.16.0.2`.
    pub fn addr_without_prefix(s: &str) -> &str {
        match s.split_once('/') {
            Some((a, _)) => a,
            None => s,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn defaults_match_steer_constants() {
        let c = MasqueConfig::default();
        assert_eq!(c.dev, MASQUE_IFACE);
        assert_eq!(c.sni, "www.apple.com");
        assert_eq!(c.authority, "cloudflareaccess.com");
        assert_eq!(MASQUE_PORTS.first(), Some(&443));
        assert_eq!(MASQUE_MTU, 1280);
        assert_eq!(MASQUE_PROTOCOL, "cf-connect-ip");
        assert_eq!(MASQUE_ALPN, "h3");
    }

    #[test]
    fn port_rotation_ends_at_last() {
        let mut c = MasqueConfig {
            port: 443,
            ..MasqueConfig::default()
        };
        assert_eq!(c.next_port(), Some(500));
        c.port = 8095;
        assert_eq!(c.next_port(), None);
        c.port = 9999;
        assert_eq!(c.next_port(), None);
    }

    #[test]
    fn prefix_is_stripped() {
        assert_eq!(
            MasqueConfig::addr_without_prefix("172.16.0.2/32"),
            "172.16.0.2"
        );
        assert_eq!(
            MasqueConfig::addr_without_prefix("2606:4700::2"),
            "2606:4700::2"
        );
    }

    #[test]
    fn config_json_roundtrip_with_defaults() {
        let mut c = MasqueConfig {
            host: "162.159.198.1".into(),
            ..MasqueConfig::default()
        };
        c.client_key_b64 = "k".into();
        c.server_spki_b64 = "s".into();
        c.ipv4 = "172.16.0.2/32".into();
        c.fwmark = 0x8000;
        let s = serde_json::to_string(&c).unwrap();
        let back: MasqueConfig = serde_json::from_str(&s).unwrap();
        assert_eq!(back, c);
        // Отсутствующие поля — пустые строки (serde default), не константы:
        // константы подставляет только `MasqueConfig::default()`.
        let slim: MasqueConfig = serde_json::from_value(serde_json::json!({
            "dev": "hiawan-masque0", "host": "h", "port": 443,
            "client_key_b64": "k", "server_spki_b64": "s",
            "ipv4": "a", "idle_ms": 1, "keepalive_ms": 1, "handshake_ms": 1,
        }))
        .unwrap();
        assert_eq!(slim.ipv6, "");
        assert_eq!(slim.sni, "");
        assert_eq!(slim.authority, "");
    }
}
