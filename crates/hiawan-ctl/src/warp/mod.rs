//! Менеджер Cloudflare WARP для `hiawan-ctl` (§24 ТЗ).
//! Криптотуннель и HTTP-клиент вынесены сюда; `steerd` ставит только
//! `ctmark` (route_id = 1). HTTP/TLS делегируется внешнему агенту (`curl`),
//! поэтому здесь формируются запросы и разбираются ответы, без TLS-стека.

use hiawan_core::mark;
use std::string::{String, ToString};
use std::vec::Vec;

pub mod api;
pub mod awg;
pub mod license;
pub use license::*;
pub mod masque;
pub mod masque_route;
pub mod masque_tun;
pub use api::*;
pub use awg::AwgParams;

pub const WARP_API_BASE: &str = "https://cloudflareclient.com";
/// SNI `api.cloudflareclient.com` у части провайдеров режется, а тот же API
/// по SNI `cloudflareclient.com` + `Host: api.cloudflareclient.com` отвечает.
pub const WARP_API_HOST: &str = "api.cloudflareclient.com";
/// Актуальные префиксы Consumer API. Пробуем по порядку: новые → старый fallback.
/// 404/522/524/connection errors означают, что префикс недоступен/устарел.
pub const WARP_REG_PREFIXES: &[&str] = &[
    "/v0a4005/reg",
    "/v0a2483/reg",
    "/v0a2158/reg",
    "/v0i1909051800/reg",
    "/v0a1922/reg",
];
pub const WARP_REG_PATH: &str = "/v0a2158/reg";
pub const WARP_IFACE: &str = "wg_warp";
pub const WARP_TABLE_ID: u32 = 101;
pub const WARP_PREF: u32 = 1000;
pub const WARP_MTU: u32 = 1280;
/// Keepalive инициирует рукопожатие без пользовательского трафика (steer: 5с для scan).
pub const WARP_KEEPALIVE_SEC: u32 = 25;
pub const WARP_ROUTE_ID: u8 = 1;
/// fwmark на сокет самого WG/MASQUE (не путать с маршрутной меткой Hiawan).
/// Единый источник — `hiawan_core::mark`, nft пропускает его до классификации.
pub const WARP_SOCKET_FWMARK: u32 = mark::HIAWAN_TUNNEL_SOCKET_FWMARK;
pub const WARP_HANDSHAKE_MAX_AGE_SEC: u64 = 150;
pub const WARP_PROBE_FAILURE_THRESHOLD: u32 = 3;
pub const WARP_NFT_COMMENT: &str = "hiawan-warp-bypass";

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum WarpDriver {
    Wireguard,
    AmneziaWg,
}

impl WarpDriver {
    pub fn select(obfuscation: bool, awg_available: bool) -> WarpDriver {
        if obfuscation && awg_available {
            WarpDriver::AmneziaWg
        } else {
            WarpDriver::Wireguard
        }
    }
    pub fn genl_family(&self) -> &'static str {
        match self {
            WarpDriver::Wireguard => "wireguard",
            WarpDriver::AmneziaWg => "amneziawg",
        }
    }
    pub fn interface_type(&self) -> &'static str {
        self.genl_family()
    }
    pub fn as_str(&self) -> &'static str {
        self.genl_family()
    }
}

#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct Endpoint {
    pub host: String,
    pub port: u16,
}

impl Endpoint {
    pub fn address(&self) -> String {
        std::format!("{}:{}", self.host, self.port)
    }
}

/// JSON профиля для `warp status` **без секретов**: `private_key`,
/// `access_token` и `license` (ключ WAR+) маскируются — статус часто
/// попадает в логи/терминал, секреты там быть не должно (§24).
pub fn profile_public_json(p: &WarpProfile) -> serde_json::Value {
    let mut v = serde_json::to_value(p).unwrap_or(serde_json::Value::Null);
    for key in ["private_key", "access_token", "license"] {
        if v.get(key).is_some_and(|x| !x.is_null()) {
            v[key] = serde_json::Value::String("<redacted>".to_string());
        }
    }
    v
}

#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct WarpProfile {
    pub device_id: String,
    pub access_token: String,
    pub private_key: String,
    pub peer_public_key: String,
    pub ipv4: String,
    pub ipv6: String,
    pub client_id: String,
    pub endpoints: Vec<Endpoint>,
    pub awg: Option<AwgParams>,
    pub license: Option<String>,
    /// `account_type` из ответа PUT /account (`unlimited` у WAR+).
    #[serde(default)]
    pub account_type: Option<String>,
    #[serde(default)]
    pub warp_plus: bool,
}

/// Команды создания/настройки `wg_warp`. Реальный genl-драйвер вызывается
/// системным слоем; здесь детерминированный текст команд.
pub const WARP_KEY_PATH: &str = "/run/hiawan/warp.key";

/// Команды создания/настройки `wg_warp`. Реальный genl-драйвер вызывается
/// системным слоем; здесь детерминированный текст команд.
pub fn render_interface_commands(profile: &WarpProfile, driver: WarpDriver) -> Vec<String> {
    let mut out = vec![
        std::format!(
            "mkdir -p {} && chmod 0700 {}",
            std::path::Path::new(WARP_KEY_PATH)
                .parent()
                .and_then(|p| p.to_str())
                .unwrap_or("/run/hiawan"),
            std::path::Path::new(WARP_KEY_PATH)
                .parent()
                .and_then(|p| p.to_str())
                .unwrap_or("/run/hiawan")
        ),
        std::format!(
            "umask 077; printf '%s' '{}' > {}",
            profile.private_key,
            WARP_KEY_PATH
        ),
        std::format!(
            "ip link del dev {} 2>/dev/null || true; ip link add dev {} type {}",
            WARP_IFACE,
            WARP_IFACE,
            driver.interface_type()
        ),
        std::format!("ip address add {}/32 dev {}", profile.ipv4, WARP_IFACE),
    ];
    // UUID/IPv6 из API может отсутствовать (ручной профиль без регистрации).
    if !profile.ipv6.is_empty() {
        out.push(std::format!(
            "ip -6 address add {}/128 dev {}",
            profile.ipv6,
            WARP_IFACE
        ));
    }
    out.push(std::format!(
        "ip link set mtu {} dev {}",
        WARP_MTU,
        WARP_IFACE
    ));
    let ep = profile
        .endpoints
        .first()
        .map(|e| e.address())
        .unwrap_or_default();
    let base = match driver {
        WarpDriver::Wireguard => "wg",
        WarpDriver::AmneziaWg => "awg",
    };
    // Параметры AWG — интерфейсные, только для `awg` и отдельной командой:
    // после `peer ... endpoint ...` они трактуются как атрибуты пира
    // (`Invalid argument: jc`). `wg` их вообще не понимает.
    if driver == WarpDriver::AmneziaWg {
        if let Some(awg) = &profile.awg {
            out.push(std::format!("awg set {} {}", WARP_IFACE, awg.render()));
        }
    }
    out.push(std::format!(
        "{} set {} private-key {} peer {} allowed-ips 0.0.0.0/0,::/0 endpoint {} persistent-keepalive {}",
        base,
        WARP_IFACE,
        WARP_KEY_PATH,
        profile.peer_public_key,
        ep,
        WARP_KEEPALIVE_SEC
    ));
    out.push(std::format!("ip link set {} up", WARP_IFACE));
    out
}

/// Защита от routing loop + привязка к битовой карте Hiawan.
pub fn render_anti_loop_rules(
    profile: &WarpProfile,
    wan_dev: &str,
    wan_gw: &str,
    driver: WarpDriver,
) -> Vec<String> {
    let mut out = vec![
        std::format!(
            "ip rule del fwmark {:#010x}/{:#010x} lookup {} pref {} 2>/dev/null || true; ip rule add fwmark {:#010x}/{:#010x} lookup {} pref {}",
            mark::fwmark_for_route(WARP_ROUTE_ID), mark::HIAWAN_ROUTE_MASK, WARP_TABLE_ID, WARP_PREF,
            mark::fwmark_for_route(WARP_ROUTE_ID), mark::HIAWAN_ROUTE_MASK, WARP_TABLE_ID, WARP_PREF
        ),
        std::format!(
            "ip -6 rule del fwmark {:#010x}/{:#010x} lookup {} pref {} 2>/dev/null || true; ip -6 rule add fwmark {:#010x}/{:#010x} lookup {} pref {}",
            mark::fwmark_for_route(WARP_ROUTE_ID), mark::HIAWAN_ROUTE_MASK, WARP_TABLE_ID, WARP_PREF,
            mark::fwmark_for_route(WARP_ROUTE_ID), mark::HIAWAN_ROUTE_MASK, WARP_TABLE_ID, WARP_PREF
        ),
        std::format!(
            "ip route replace default dev {} table {}",
            WARP_IFACE,
            WARP_TABLE_ID
        ),
        std::format!(
            "ip -6 route replace default dev {} table {}",
            WARP_IFACE,
            WARP_TABLE_ID
        ),
    ];
    // Endpoint WARP всегда через основной wan, иначе туннель завернётся сам в себя.
    // Для PPPoE/point-to-point шлюза нет — маршрут без `via`.
    for ep in &profile.endpoints {
        if let Ok(ip) = ep.host.parse::<std::net::Ipv4Addr>() {
            let route = if wan_gw.is_empty() {
                std::format!("ip route replace {}/32 dev {}", ip, wan_dev)
            } else {
                std::format!("ip route replace {}/32 via {} dev {}", ip, wan_gw, wan_dev)
            };
            out.push(route);
        }
    }
    // fwmark на сокет WG и Bypass для исходящих UDP пакетов самого туннеля.
    // Используем ту же утилиту, что и для peer-конфигурации.
    let base = match driver {
        WarpDriver::Wireguard => "wg",
        WarpDriver::AmneziaWg => "awg",
    };
    out.push(std::format!(
        "{} set {} fwmark {:#010x}",
        base,
        WARP_IFACE,
        WARP_SOCKET_FWMARK
    ));
    let rule = std::format!(
        "oifname \"{}\" ct mark set (ct mark & {:#010x}) | {:#010x} comment \"{}\"",
        WARP_IFACE,
        mark::HIAWAN_OPENWRT_MASK,
        mark::HIAWAN_BYPASS_BIT,
        WARP_NFT_COMMENT
    );
    let rule_quoted = rule.replace('\'', "'\\''");
    out.push(std::format!(
        "nft -a list chain inet hiawan output 2>/dev/null | grep -q 'comment \"{}\"' || nft add rule inet hiawan output '{}'",
        WARP_NFT_COMMENT, rule_quoted
    ));
    out
}

/// Firewall-зона fw4 для туннеля. Политика `input` в fw4 по умолчанию `drop`,
/// а `wg_warp` создаётся вручную (не через netifd) и ни одной зоне не принадлежит:
/// без зоны ответы из туннеля тихо отбрасываются — рукопожатие есть, данных нет.
/// Named-секции UCI делают повторный `up` идемпотентным; `down` их снимает.
pub fn render_firewall_commands(enabled: bool) -> Vec<String> {
    render_tunnel_firewall_commands(WARP_IFACE, "hiawan_warp", enabled)
}

/// Универсальная fw4-зона для ручного туннеля: `dev` — интерфейс,
/// `zone` — имя зоны/префикс секций forwarding (lan ↔ tunnel).
pub fn render_tunnel_firewall_commands(dev: &str, zone: &str, enabled: bool) -> Vec<String> {
    let mut out = Vec::new();
    if enabled {
        out.push(std::format!("uci set firewall.{zone}=zone"));
        out.push(std::format!("uci set firewall.{zone}.name='{zone}'"));
        out.push(std::format!("uci set firewall.{zone}.device='{dev}'"));
        for pol in ["input", "output", "forward"] {
            out.push(std::format!("uci set firewall.{zone}.{pol}='ACCEPT'"));
        }
        // LAN-клиенты приходят со своим 192.168.1.x: без masquerade туннель
        // получает чужой source и отбрасывает пакеты (как было у tun-fptn0).
        out.push(std::format!("uci set firewall.{zone}.masq='1'"));
        out.push(std::format!("uci set firewall.{zone}.mtu_fix='1'"));
        out.push(std::format!("uci set firewall.{zone}_fwd_lan=forwarding"));
        out.push(std::format!("uci set firewall.{zone}_fwd_lan.src='lan'"));
        out.push(std::format!(
            "uci set firewall.{zone}_fwd_lan.dest='{zone}'"
        ));
        out.push(std::format!("uci set firewall.{zone}_fwd_out=forwarding"));
        out.push(std::format!("uci set firewall.{zone}_fwd_out.src='{zone}'"));
        out.push(std::format!("uci set firewall.{zone}_fwd_out.dest='lan'"));
    } else {
        for sec in [
            format!("firewall.{zone}"),
            format!("firewall.{zone}_fwd_lan"),
            format!("firewall.{zone}_fwd_out"),
        ] {
            out.push(std::format!("uci -q delete {sec}"));
        }
    }
    out.push("uci commit firewall".to_string());
    out.push("fw4 reload 2>/dev/null || /etc/init.d/firewall reload".to_string());
    out
}

/// Команды снятия туннеля WARP. Удаляет интерфейс, правила ip rule и
/// nft-bypass правило по комментарию (через handle). Удаление endpoint-маршрутов
/// не делаем: они безвредны и исходные значения неизвестны; при `warp up`
/// они заменяются `ip route replace`.
pub fn render_warp_down_commands(profile: Option<&WarpProfile>) -> Vec<String> {
    let mut out = vec![
        std::format!(
            "nft -a list chain inet hiawan output 2>/dev/null | awk '/comment \"{}\"/{{for(i=1;i<=NF;i++) if($i==\"handle\") print $(i+1)}}' | while read -r h; do nft delete rule inet hiawan output handle $h; done",
            WARP_NFT_COMMENT
        ),
        std::format!("ip rule del fwmark {:#010x}/{:#010x} lookup {} pref {} 2>/dev/null || true",
            mark::fwmark_for_route(WARP_ROUTE_ID), mark::HIAWAN_ROUTE_MASK, WARP_TABLE_ID, WARP_PREF),
        std::format!("ip -6 rule del fwmark {:#010x}/{:#010x} lookup {} pref {} 2>/dev/null || true",
            mark::fwmark_for_route(WARP_ROUTE_ID), mark::HIAWAN_ROUTE_MASK, WARP_TABLE_ID, WARP_PREF),
        std::format!("ip route flush table {} 2>/dev/null || true", WARP_TABLE_ID),
        std::format!("ip -6 route flush table {} 2>/dev/null || true", WARP_TABLE_ID),
        std::format!("ip link del dev {} 2>/dev/null || true", WARP_IFACE),
        std::format!("rm -f {}", WARP_KEY_PATH),
    ];
    if let Some(p) = profile {
        for ep in &p.endpoints {
            if let Ok(ip) = ep.host.parse::<std::net::Ipv4Addr>() {
                out.push(std::format!("ip route del {}/32 2>/dev/null || true", ip));
            }
        }
    }
    out
}

pub const DEFAULT_WARP_HOSTS: &[&str] = &[
    "162.159.192.1",
    "162.159.193.1",
    "162.159.195.1",
    "188.114.96.1",
    "188.114.97.1",
];

pub const DEFAULT_WARP_PORTS: &[u16] = &[
    2408, 500, 1701, 4500, 859, 864, 878, 880, 890, 894, 903, 908, 928, 934, 939, 942, 943, 945,
    946, 955, 968, 987, 988, 1002, 1010, 1014, 1018, 1070, 1074, 1180, 1387, 1843, 2371, 2506,
    3138, 3476, 3581, 3854, 4177, 4198, 4233, 5279, 5956, 7103, 7152, 7156, 7281, 7559, 8319, 8742,
    8854, 8886,
];

#[derive(Debug, Clone)]
pub struct EndpointPool {
    pub candidates: Vec<Endpoint>,
    pub index: usize,
    pub failures: u32,
}

impl EndpointPool {
    pub fn default_pool() -> EndpointPool {
        let mut candidates = Vec::new();
        // Сначала все хосты на основном порту 2408, затем следующий порт: так
        // failover до рабочего пула занимает единицы шагов, а не десятки.
        for port in DEFAULT_WARP_PORTS {
            for host in DEFAULT_WARP_HOSTS {
                candidates.push(Endpoint {
                    host: (*host).to_string(),
                    port: *port,
                });
            }
        }
        EndpointPool {
            candidates,
            index: 0,
            failures: 0,
        }
    }

    pub fn len(&self) -> usize {
        self.candidates.len()
    }

    pub fn is_empty(&self) -> bool {
        self.candidates.is_empty()
    }

    pub fn current(&self) -> Option<&Endpoint> {
        self.candidates.get(self.index)
    }

    /// Бесшовный roam: следующий кандидат без разрыва интерфейса.
    pub fn advance(&mut self) -> Option<Endpoint> {
        if self.candidates.is_empty() {
            return None;
        }
        self.index = (self.index + 1) % self.candidates.len();
        self.failures = 0;
        self.current().cloned()
    }

    pub fn record_failure(&mut self) -> u32 {
        self.failures += 1;
        self.failures
    }
}

pub fn render_endpoint_roam(profile: &WarpProfile, ep: &Endpoint, driver: WarpDriver) -> String {
    let base = match driver {
        WarpDriver::Wireguard => "wg",
        WarpDriver::AmneziaWg => "awg",
    };
    std::format!(
        "{} set {} peer {} endpoint {}",
        base,
        WARP_IFACE,
        profile.peer_public_key,
        ep.address()
    )
}

pub mod masque_watchdog;
pub use masque_watchdog::*;

mod watchdog;
pub use watchdog::*;

#[cfg(test)]
mod tests;
#[cfg(test)]
mod tests_register;
