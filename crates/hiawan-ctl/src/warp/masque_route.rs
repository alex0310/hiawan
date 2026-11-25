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

/// Сериализация конфига демона: одна точка и для записи, и для сравнения.
pub fn daemon_config_json(cfg: &MasqueConfig) -> Result<String, WarpError> {
    serde_json::to_string_pretty(cfg).map_err(|_| WarpError::BadJson)
}

pub fn save_daemon_config(path: &str, cfg: &MasqueConfig) -> Result<(), WarpError> {
    let json = daemon_config_json(cfg)?;
    // Не перезаписываем совпадающий конфиг: это сохраняет mtime и позволяет
    // отличить реально новую enrollment/порт от повторного `up --apply`.
    if std::fs::read_to_string(path).ok().as_deref() == Some(json.as_str()) {
        return Ok(());
    }
    super::api::write_secret_file(path, &json)
}

/// Демон читает конфиг только при старте. Регистрация (`register`) меняет
/// токен/ключ на сервере и перезаписывает файлы, поэтому работающий процесс
/// с прежним конфигом получает `CONNECT: connection lost`. Перезапуск нужен,
/// если демон жив, а конфиг либо изменился, либо был заменён после старта.
pub fn needs_daemon_restart(
    daemon_running: bool,
    config_changed: bool,
    config_newer_than_process: bool,
) -> bool {
    daemon_running && (config_changed || config_newer_than_process)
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
    out.extend(render_nft_bypass_add(dev));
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
    // Сначала эндпоинт, затем rule и default. Иначе между `ip rule add` и
    // endpoint-маршрутом Packet уже уходит в пустую table 101/QUIC-петлю.
    if let Some(cfg) = cfg {
        if let Some(ip) = parse_endpoint_ipv4(&cfg.host) {
            let via = if wan_gw.is_empty() {
                // PPPoE/точка-в-точке: шлюза нет, достаточно устройства.
                std::format!("dev {wan_dev}")
            } else {
                std::format!("via {wan_gw} dev {wan_dev}")
            };
            out.push(std::format!("ip route replace {ip}/32 {via}"));
            // fwmark route 1 уводит пакеты в table 101, где лежит default
            // через TUN. Эндпоинт должен остаться в WAN и в этой таблице,
            // иначе QUIC-сокет при совпадении метки завернётся сам в себя.
            out.push(std::format!(
                "ip route replace {ip}/32 {via} table {WARP_TABLE_ID}"
            ));
        }
    }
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
    out
}

/// Разбор первой строки `ip route show default`: (`dev`, `via`). `via` может
/// отсутствовать (PPPoE), поэтому returning `None` — нормальный случай.
pub fn parse_ipv4_default_route(line: &str) -> Option<(String, Option<String>)> {
    let rest = line.strip_prefix("default ")?.trim();
    let words: Vec<&str> = rest.split_whitespace().collect();
    let mut dev = None;
    let mut via = None;
    let mut i = 0;
    while i < words.len() {
        match words[i] {
            "dev" if i + 1 < words.len() => dev = Some(words[i + 1]),
            "via" if i + 1 < words.len() => via = Some(words[i + 1]),
            _ => {}
        }
        i += 1;
    }
    dev.map(|d| (d.to_string(), via.map(|v| v.to_string())))
}

fn parse_endpoint_ipv4(host: &str) -> Option<std::net::Ipv4Addr> {
    host.parse().ok()
}

fn render_nft_bypass_add(dev: &str) -> Vec<String> {
    // Деконкапсулированный ответ из TUN приходит в prerouting с ct mark
    // route_id=1. Правило должно стоять ДО Step 2/3, поэтому `insert`, а не
    // `add`: в конце цепочки оно не предотвратит повторную очередь и петлю.
    // Output уже полностью защищён Step 1d, отдельного правила там не нужно.
    let clear_meta = std::format!(
        "meta mark set (meta mark & {:#010x}) | {:#010x}",
        mark::HIAWAN_FWMARK_KEEP_MASK,
        mark::HIAWAN_BYPASS_BIT
    );
    let inbound = std::format!(
        "iifname \"{}\" {} comment \"{}\"",
        dev,
        clear_meta,
        MASQUE_NFT_COMMENT
    );
    let quoted = inbound.replace('\'', "'\\''");
    // Таблица inet hiawan создаётся hiawan-steerd. Если установлен только
    // masque-пакет, bypass не нужен — не валим `up` из-за отсутствующей таблицы.
    vec![std::format!(
        "nft list table inet hiawan >/dev/null 2>&1 && (nft -a list chain inet hiawan prerouting 2>/dev/null | grep -q 'comment \"{}\"' || nft insert rule inet hiawan prerouting '{}') || true",
        MASQUE_NFT_COMMENT, quoted
    )]
}

/// Снятие туннеля: удаляем bypass по handle, правила/таблицы, TUN и зону.
pub fn render_down_commands(cfg: &MasqueConfig) -> Vec<String> {
    let mut out = Vec::new();
    for chain in ["prerouting", "output"] {
        out.push(std::format!(
            "nft -a list chain inet hiawan {chain} 2>/dev/null | awk '/comment \"{}\"/{{for(i=1;i<=NF;i++) if($i==\"handle\") print $(i+1)}}' | while read -r h; do nft delete rule inet hiawan {chain} handle $h; done",
            MASQUE_NFT_COMMENT
        ));
    }
    out.extend(vec![
        std::format!(
            "ip rule del fwmark {:#010x}/{:#010x} lookup {} pref {} 2>/dev/null || true",
            mark::fwmark_for_route(WARP_ROUTE_ID),
            mark::HIAWAN_ROUTE_MASK,
            WARP_TABLE_ID,
            WARP_PREF
        ),
        std::format!(
            "ip -6 rule del fwmark {:#010x}/{:#010x} lookup {} pref {} 2>/dev/null || true",
            mark::fwmark_for_route(WARP_ROUTE_ID),
            mark::HIAWAN_ROUTE_MASK,
            WARP_TABLE_ID,
            WARP_PREF
        ),
        std::format!("ip route flush table {} 2>/dev/null || true", WARP_TABLE_ID),
        std::format!(
            "ip -6 route flush table {} 2>/dev/null || true",
            WARP_TABLE_ID
        ),
        std::format!("ip link del dev {} 2>/dev/null || true", cfg.dev),
    ]);
    out.extend(render_tunnel_firewall_commands(
        &cfg.dev,
        MASQUE_FIREWALL_ZONE,
        false,
    ));
    out
}

/// Факты, которые `status` собирает из системы (без секретов).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct MasqueRuntimeFacts {
    pub tun_present: bool,
    pub daemon_pid: Option<u32>,
    pub route_present: bool,
    pub last_probe_ok: Option<bool>,
    pub last_rtt_ms: Option<u64>,
    pub current_port: Option<u16>,
    pub fail_open: bool,
}

/// Есть ли маршрут по умолчанию через MASQUE-TUN в таблице 101.
pub fn route_is_tunnel(output: &str, dev: &str) -> bool {
    output.lines().any(|line| {
        let line = line.trim();
        line.starts_with("default") && line.split_whitespace().any(|w| w == dev)
    })
}

/// Добавляет раздел `runtime` к публичному статусу профиля. Секреты не трогаем:
/// токен/ключи уже замаскированы в `profile_public_json`.
pub fn merge_runtime_status(base: &mut serde_json::Value, facts: MasqueRuntimeFacts) {
    base["runtime"] = serde_json::json!({
        "tun_present": facts.tun_present,
        "daemon_pid": facts.daemon_pid,
        "route_present": facts.route_present,
        "last_probe_ok": facts.last_probe_ok,
        "last_rtt_ms": facts.last_rtt_ms,
        "current_port": facts.current_port,
        "fail_open": facts.fail_open,
        "hiawan_masque_fail_open": if facts.fail_open { 1 } else { 0 },
    });
}

#[cfg(test)]
#[path = "masque_route_tests.rs"]
mod tests;
