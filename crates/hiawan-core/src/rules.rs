//! Генератор правил `nftables` (`table inet hiawan`) и Policy-Based Routing
//! (`ip rule` / `ip -6 rule`) для `hiawan-ctl` (§19 ТЗ).
//! Одна ответственность: детерминированный текст конфигурации, собранный
//! **только** из констант `mark.rs` — никаких «зашитых» чисел в строках.

use crate::dns_cache::ROUTE_ID_WARP;
use crate::mark;
use alloc::format;
use alloc::string::{String, ToString};
use alloc::vec::Vec;

/// Куда отправлять неклассифицированный пакет (шаг 2).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ClassifyTarget {
    /// NFQUEUE userspace-демон `steerd`. `bypass` = не дропать, если слушателя нет.
    NfQueue { num: u16, bypass: bool },
    /// Заглушка для будущего `kmod-*`: ядро классифицирует само (итерация C).
    KernelModule { name: &'static str },
}

impl ClassifyTarget {
    pub fn render(&self) -> String {
        match self {
            ClassifyTarget::NfQueue { num, bypass } => {
                if *bypass {
                    format!("queue num {} bypass", num)
                } else {
                    format!("queue num {}", num)
                }
            }
            ClassifyTarget::KernelModule { name } => {
                format!(
                    "# kmod hook: {} (iteration C stub, no userspace queue)",
                    name
                )
            }
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct NftConfig {
    pub table: &'static str,
    /// `mangle` = -150: до routing decision.
    pub priority: &'static str,
    pub classify: ClassifyTarget,
    /// Маршрут для ещё неклассифицированных пакетов. Его нужно выставить
    /// ДО `queue`: после verdict NFQUEUE продолжает со следующего хука,
    /// поэтому правила после `queue` для текущего пакета не выполняются.
    pub default_route_id: u8,
}

pub const DEFAULT_NFT: NftConfig = NftConfig {
    table: "hiawan",
    priority: "mangle",
    classify: ClassifyTarget::NfQueue {
        num: 0,
        bypass: true,
    },
    default_route_id: ROUTE_ID_WARP,
};

/// Декларативное правило PBR (ip rule / rtnetlink RTM_*RULE).
/// Единый источник истины для `hiawan-ctl` (текст) и `steerd` (rtnetlink).
#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct IpRuleSpec {
    /// Маршрутный ID (8 бит, fwmark = route_id << 16). 0 = не правило PBR.
    pub route_id: u8,
    /// Целевая таблица маршрутизации.
    pub table: u32,
    /// Приоритет ip rule.
    pub priority: u32,
    /// Маска fwmark; по умолчанию `HIAWAN_ROUTE_MASK` (0x00ff0000).
    pub fwmark_mask: u32,
}

impl IpRuleSpec {
    pub fn new(route_id: u8, table: u32, priority: u32) -> IpRuleSpec {
        IpRuleSpec {
            route_id,
            table,
            priority,
            fwmark_mask: mark::HIAWAN_ROUTE_MASK,
        }
    }

    pub fn fwmark(&self) -> u32 {
        mark::fwmark_for_route(self.route_id)
    }
}

/// Совместимость со старым именем.
pub type PbrRule = IpRuleSpec;

/// Декларативный маршрут (ip route / rtnetlink RTM_*ROUTE).
/// `dev` — имя интерфейса; `steerd` разрешает его в ifindex при отправке rtnetlink.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct RouteSpec {
    pub family: RouteFamily,
    pub table: u32,
    pub dev: String,
    /// Префикс назначения; `default` для маршрута по умолчанию.
    pub dst: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RouteFamily {
    V4,
    V6,
}

impl RouteSpec {
    pub fn default_v4(table: u32, dev: impl Into<String>) -> RouteSpec {
        RouteSpec {
            family: RouteFamily::V4,
            table,
            dev: dev.into(),
            dst: "default".into(),
        }
    }

    pub fn default_v6(table: u32, dev: impl Into<String>) -> RouteSpec {
        RouteSpec {
            family: RouteFamily::V6,
            table,
            dev: dev.into(),
            dst: "default".into(),
        }
    }
}

fn hex(value: u32) -> String {
    format!("{:#010x}", value)
}

fn chain_body(
    config: &NftConfig,
    hook: &str,
    chain_type: &str,
    local_output: bool,
    local_input: bool,
) -> Vec<String> {
    let drop = hex(mark::HIAWAN_DROP_BIT);
    let bypass = hex(mark::HIAWAN_BYPASS_BIT);
    let keep = hex(mark::HIAWAN_FWMARK_KEEP_MASK);
    let route = hex(mark::HIAWAN_ROUTE_MASK);
    let classify = config.classify.render();
    let mut lines = alloc::vec![
        format!("    chain {} {{", hook),
        format!(
            "        {} hook {} priority {}; policy accept;",
            chain_type, hook, config.priority
        ),
        String::new(),
        "        # Step 1 - Drop / Reject Flag (bit 31): drop before any work".to_string(),
        format!("        ct mark & {} != 0 drop", drop),
        String::new(),
    ];
    if local_input {
        // Входящие пакеты к любому адресу роутера (LAN, WAN, loopback) не
        // должны классифицироваться PBR. Иначе SYN на SSH/LuCI и — что привело
        // к завису — QUIC-ответы MASQUE на WAN-IP уходят в table 101/TUN.
        // `fib` проверяет тип dst по main table, поэтому динамический WAN-IP
        // не нужно прописывать вручную; .mark намеренно не используется.
        lines.extend(alloc::vec![
            "        # Step 1e - Local delivery: router's own IPs (LAN/WAN/loopback)".to_string(),
            "        # QUIC replies to the router's WAN address must not re-enter the TUN"
                .to_string(),
            format!(
                "        fib daddr type local meta mark set (meta mark & {}) | {} accept",
                keep, bypass
            ),
            String::new(),
        ]);
    }
    if local_output {
        // Главное защитное правило: локальные ответы (SSH/LuCI/DNS/dnsmasq)
        // остаются в main table даже если ct mark содержит route_id=1.
        // `accept` в type route останавливает шаг 3 до копирования route-битов.
        lines.extend(alloc::vec![
            "        # Step 1d - Router-originated traffic: never PBR into tunnels".to_string(),
            "        # Management (SSH/LuCI/DNS) must survive any spec default".to_string(),
            // ct mark разделяется обеими сторонами соединения: без этого
            // QUIC-ответ MASQUE приходит в prerouting с route_id=1 и уходит
            // обратно в TUN. Сохраняем чужие биты (в т.ч. desync_mark zapret2).
            format!("        ct mark set (ct mark & {}) | {}", keep, bypass),
            format!("        meta mark set (meta mark & {}) | {}", keep, bypass),
            "        accept".to_string(),
            String::new(),
        ]);
    }
    lines.extend(alloc::vec![
        "        # Step 1b - Socket bypass (SO_MARK): local probes/control bypass interception"
            .to_string(),
        format!("        meta mark & {} != 0 accept", bypass),
        String::new(),
        // WARP/WG/MASQUE ставят SO_MARK 0x8000 на свой UDP-сокет. Без этого
        // правила стеerd классифицирует его как обычный cache-miss и даёт
        // route_id=1; пакет уходит в table 101 (TUN) и заворачивается в сам
        // себя. Младшие 16 бит не изменяем: только читаем и делаем accept.
        "        # Step 1c - Tunnel socket (SO_MARK 0x8000): never steer tunnel into itself"
            .to_string(),
        format!(
            "        meta mark & {} != 0 accept",
            hex(mark::HIAWAN_TUNNEL_SOCKET_FWMARK)
        ),
        String::new(),
        // ВАЖНО: Step 3 ДОЛЖЕН быть до Step 2. После `queue` ядро продолжает
        // со следующего хука, а не со следующего правила: всё, что стоит после
        // NFQUEUE, для первого пакета потока не выполняется. Поэтому копируем
        // маршрутные биты в fwmark заранее.
        "        # Step 3 - copy ONLY routing bits from ctmark into fwmark".to_string(),
        // Linux 6.12 / nftables (OpenWrt 25.12) can reject expressions that mix
        // `meta mark` and `ct mark` sources in one RHS (EOPNOTSUPP). Clear route
        // bits in fwmark while preserving OpenWrt (0x0000FFFF) and tag
        // (0x0F000000) bits, then OR in each route bit from ctmark separately
        // (ct mark in match, meta mark in action) — no cross-register RHS.
        format!("        meta mark set meta mark & {}", keep),
    ]);
    // Route ID occupies 8 bits at shift 16 (0x00FF0000). Copy bit-by-bit so we
    // never read ct mark and meta mark in the same RHS expression.
    let mut bit: u32 = 1 << mark::HIAWAN_ROUTE_SHIFT;
    let route_hi = mark::HIAWAN_ROUTE_MASK;
    while bit != 0 && (bit & route_hi) != 0 {
        lines.push(format!(
            "        ct mark & {} != 0 meta mark set meta mark | {}",
            hex(bit),
            hex(bit)
        ));
        bit <<= 1;
    }
    // Keep the full route mask referenced for generator-contract tests/docs.
    let _ = route;
    if local_input && config.default_route_id != 0 {
        // Первый пакет нового потока ещё не имеет вердикта, поэтому ct mark
        // пуст. Без этого правила он ушёл бы в main table даже при policy
        // default = WARP. После вердикта выставляется Bypass, и Rule 3a
        // перестаёт действовать: явные direct-решения движка сохраняются.
        lines.extend(alloc::vec![
            String::new(),
            "        # Step 3a - default route BEFORE queue (queued packets skip the rest)"
                .to_string(),
            format!(
                "        ct mark & {} == 0 meta mark set meta mark | {}",
                bypass,
                hex(mark::fwmark_for_route(config.default_route_id))
            ),
        ]);
    }
    lines.extend(alloc::vec![
        String::new(),
        "        # Step 2 - Classification: only unanalyzed connections".to_string(),
        format!("        ct mark & {} == 0 {}", bypass, classify),
    ]);
    lines.push("    }".to_string());
    lines
}

/// Полный ruleset. Приоритет хуков `mangle` (-150); `type route` в `output`
/// заставляет ядро повторить routing decision после изменения `fwmark`.
/// ВАЖНО: hardware/software flow offloading должны быть отключены.
pub fn render_nftables(config: &NftConfig) -> String {
    let mut lines: Vec<String> = alloc::vec![
        "#!/usr/sbin/nft -f".to_string(),
        "# Hiawan traffic marking (§19). Generated by `hiawan-ctl emit-nft`.".to_string(),
        "# DO NOT EDIT: source of truth = crates/hiawan-core/src/mark.rs + rules.rs".to_string(),
        "# Hook priority `mangle` = -150, i.e. BEFORE the routing decision.".to_string(),
        "# `type route` on output triggers a re-route check after fwmark changed.".to_string(),
        "# HARD REQUIREMENT: hardware AND software flow offloading MUST be off.".to_string(),
        String::new(),
        // Идемпотентная перезагрузка: без flush повторный `nft -f -` добавляет
        // правила в конец существующей таблицы вместо замены.
        format!("add table inet {}", config.table),
        format!("flush table inet {}", config.table),
        String::new(),
        format!("table inet {} {{", config.table),
    ];
    lines.extend(chain_body(config, "prerouting", "type filter", false, true));
    lines.push(String::new());
    lines.extend(chain_body(config, "output", "type route", true, false));
    lines.push("}".to_string());
    lines.join("\n")
}

/// `ip rule add fwmark <route_id << 16>/0x00ff0000 lookup <table> pref <p>`.
/// Маска `/0x00ff0000` ОБЯЗАТЕЛЬНА: иначе чужие биты fwmark испортят выбор.
pub fn render_ip_rule(rule: &IpRuleSpec) -> String {
    format!(
        "ip rule add fwmark {}/{} lookup {} pref {}",
        hex(rule.fwmark()),
        hex(rule.fwmark_mask),
        rule.table,
        rule.priority
    )
}

pub fn render_ip6_rule(rule: &IpRuleSpec) -> String {
    format!(
        "ip -6 rule add fwmark {}/{} lookup {} pref {}",
        hex(rule.fwmark()),
        hex(rule.fwmark_mask),
        rule.table,
        rule.priority
    )
}

/// Пара правил (IPv4 + IPv6) на каждый маршрут, в фиксированном порядке.
pub fn render_ip_rules(rules: &[IpRuleSpec]) -> Vec<String> {
    let mut out = Vec::with_capacity(rules.len() * 2);
    for rule in rules {
        out.push(render_ip_rule(rule));
        out.push(render_ip6_rule(rule));
    }
    out
}

/// Текстовое представление декларативного маршрута (для CLI/отладки).
pub fn render_route(route: &RouteSpec) -> String {
    match route.family {
        RouteFamily::V4 => format!(
            "ip route replace {} dev {} table {}",
            route.dst, route.dev, route.table
        ),
        RouteFamily::V6 => format!(
            "ip -6 route replace {} dev {} table {}",
            route.dst, route.dev, route.table
        ),
    }
}

pub fn render_routes(routes: &[RouteSpec]) -> Vec<String> {
    routes.iter().map(render_route).collect()
}

// --- Динамические nft set для пассивного канала DNS (§21) -----------------

pub const NFT_SET_V4: &str = "hiawan_v4";
pub const NFT_SET_V6: &str = "hiawan_v6";
/// Временный bypass туннеля: IP отсюда идут в WAN даже при маршруте в туннель.
pub const NFT_SET_DIRECT_V4: &str = "hiawan_direct_v4";
pub const NFT_SET_DIRECT_V6: &str = "hiawan_direct_v6";

/// Именованные множества, которые наполняет штатный `dnsmasq` OpenWrt 22.03+.
pub fn render_nft_sets() -> String {
    alloc::vec![
        format!("    set {} {{", NFT_SET_V4),
        "        type ipv4_addr".to_string(),
        "        flags timeout".to_string(),
        "    }".to_string(),
        format!("    set {} {{", NFT_SET_V6),
        "        type ipv6_addr".to_string(),
        "        flags timeout".to_string(),
        "    }".to_string(),
    ]
    .join("\n")
}

/// Имя набора для конкретного route_id: несколько маршрутов требуют
/// отдельных set, иначе один адрес из CDN перезаписывает чужой маршрут.
pub fn set_name(v6: bool, route_id: u8) -> String {
    format!("{}_{}", if v6 { NFT_SET_V6 } else { NFT_SET_V4 }, route_id)
}

/// Наборы с таймаутом для всех используемых route_id (v4 + v6).
pub fn render_nft_sets_for(route_ids: &[u8]) -> String {
    let mut ids: Vec<u8> = route_ids.to_vec();
    ids.sort_unstable();
    ids.dedup();
    let mut out = Vec::new();
    for v6 in [false, true] {
        let kind = if v6 { "ipv6_addr" } else { "ipv4_addr" };
        let name = if v6 {
            NFT_SET_DIRECT_V6
        } else {
            NFT_SET_DIRECT_V4
        };
        out.push(format!("    set {name} {{"));
        out.push(format!("        type {kind}"));
        out.push("        flags timeout".to_string());
        out.push("        timeout 300s".to_string());
        out.push("    }".to_string());
    }
    for id in ids {
        for v6 in [false, true] {
            let kind = if v6 { "ipv6_addr" } else { "ipv4_addr" };
            out.push(format!("    set {} {{", set_name(v6, id)));
            out.push(format!("        type {kind}"));
            out.push("        flags timeout".to_string());
            out.push("        timeout 300s".to_string());
            out.push("    }".to_string());
        }
    }
    out.join("\n")
}

/// Fast-path с пер-маршрутными наборами: каждый домен кладёт свой IP в set
/// со своим route_id, поэтому общие CDN-адреса не перетирают маршруты.
pub fn render_nftables_with_route_sets(config: &NftConfig, route_ids: &[u8]) -> String {
    let base = render_nftables(config);
    let table_line = format!("table inet {} {{\n", config.table);
    let sets = format!("{}\n", render_nft_sets_for(route_ids));
    let out = base.replacen(&table_line, &format!("{}{}", table_line, sets), 1);
    let step2 = format!(
        "        ct mark & {} == 0 {}",
        hex(mark::HIAWAN_BYPASS_BIT),
        config.classify.render()
    );
    let mut fast_path = alloc::vec![
        "        # Step 0 - DNS fast-path (nftset): mark + Bypass, no userspace".to_string(),
        direct_set_rule("ip", NFT_SET_DIRECT_V4),
        direct_set_rule("ip6", NFT_SET_DIRECT_V6),
    ];
    let mut ids: Vec<u8> = route_ids.to_vec();
    ids.sort_unstable();
    ids.dedup();
    for id in ids {
        fast_path.push(set_rule("ip", &set_name(false, id), id));
        fast_path.push(set_rule("ip6", &set_name(true, id), id));
    }
    fast_path.push(String::new());
    out.replace(&step2, &format!("{}\n{}", fast_path.join("\n"), step2))
}

/// Маска, сохраняемая при записи вердикта из nft set: младшие 16 бит OpenWrt
/// плюс уже выставленный DPI Tag. Drop/старый route/Bypass пересобираются.
pub fn ctmark_keep_mask() -> u32 {
    mark::HIAWAN_OPENWRT_MASK | mark::HIAWAN_TAG_MASK
}

/// IP, для которого туннель не работает: route-биты снимаются, идём в WAN.
fn direct_set_rule(family: &str, set: &str) -> String {
    format!(
        "        {} daddr @{} ct mark set (ct mark & {}) | {} meta mark set (meta mark & {}) | {}",
        family,
        set,
        hex(ctmark_keep_mask()),
        hex(mark::HIAWAN_BYPASS_BIT),
        hex(mark::HIAWAN_FWMARK_KEEP_MASK),
        hex(mark::HIAWAN_BYPASS_BIT)
    )
}

fn set_rule(family: &str, set: &str, route_id: u8) -> String {
    // Step 3 (ct mark → fwmark) выполняется ДО fast-path, поэтому здесь
    // надо выставить оба маркера: ct — чтобы не дёргать steerd, meta — чтобы
    // routing decision уже увидел fwmark и ушёл в таблицу туннеля.
    format!(
        "        {} daddr @{} ct mark set (ct mark & {}) | {} | {} meta mark set (meta mark & {}) | {} | {}",
        family,
        set,
        hex(ctmark_keep_mask()),
        hex(mark::HIAWAN_BYPASS_BIT),
        hex(mark::fwmark_for_route(route_id)),
        hex(mark::HIAWAN_FWMARK_KEEP_MASK),
        hex(mark::HIAWAN_BYPASS_BIT),
        hex(mark::fwmark_for_route(route_id))
    )
}

/// Ruleset с пассивным fast-path: пакеты, попавшие в `@hiawan_v4/v6`,
/// получают route_id + Bypass **до** NFQUEUE, минуя пробуждение `steerd`.
pub fn render_nftables_with_sets(config: &NftConfig, route_id: u8) -> String {
    let base = render_nftables(config);
    let table_line = format!("table inet {} {{\n", config.table);
    let sets = format!("{}\n", render_nft_sets());
    let mut out = base.replacen(&table_line, &format!("{}{}", table_line, sets), 1);
    let step2 = format!(
        "        ct mark & {} == 0 {}",
        hex(mark::HIAWAN_BYPASS_BIT),
        config.classify.render()
    );
    let fast_path = alloc::vec![
        "        # Step 0 - DNS fast-path (nftset): mark + Bypass, no userspace".to_string(),
        set_rule("ip", NFT_SET_V4, route_id),
        set_rule("ip6", NFT_SET_V6, route_id),
        String::new(),
    ]
    .join("\n");
    out = out.replace(&step2, &format!("{}\n{}", fast_path, step2));
    out
}

/// Сниппет для `dnsmasq`: `nftset=/example.com/4#inet#hiawan#hiawan_v4`.
/// (Строка `nftset=/://example.com` из постановки задачи — опечатка;
/// здесь канонический формат OpenWrt с явным family/table/set.)
pub fn render_dnsmasq_nftset(domains: &[&str], family: u8, table: &str, set: &str) -> String {
    domains
        .iter()
        .map(|d| format!("nftset=/{}/{}#inet#{}#{}", d, family, table, set))
        .collect::<Vec<String>>()
        .join("\n")
}

#[cfg(test)]
mod tests;
