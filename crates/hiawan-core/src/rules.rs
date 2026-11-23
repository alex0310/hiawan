//! Генератор правил `nftables` (`table inet hiawan`) и Policy-Based Routing
//! (`ip rule` / `ip -6 rule`) для `hiawan-ctl` (§19 ТЗ).
//! Одна ответственность: детерминированный текст конфигурации, собранный
//! **только** из констант `mark.rs` — никаких «зашитых» чисел в строках.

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
}

pub const DEFAULT_NFT: NftConfig = NftConfig {
    table: "hiawan",
    priority: "mangle",
    classify: ClassifyTarget::NfQueue {
        num: 0,
        bypass: true,
    },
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

fn chain_body(config: &NftConfig, hook: &str, chain_type: &str) -> Vec<String> {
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
        "        # Step 1b - Socket bypass (SO_MARK): local probes/control bypass interception"
            .to_string(),
        format!("        meta mark & {} != 0 accept", bypass),
        String::new(),
        "        # Step 2 - Classification: only unanalyzed connections".to_string(),
        format!("        ct mark & {} == 0 {}", bypass, classify),
        String::new(),
        "        # Step 3 - copy ONLY routing bits from ctmark into fwmark".to_string(),
        // Linux 6.12 / nftables (OpenWrt 25.12) can reject expressions that mix
        // `meta mark` and `ct mark` sources in one RHS (EOPNOTSUPP). Clear route
        // bits in fwmark while preserving OpenWrt (0x0000FFFF) and tag
        // (0x3F000000) bits, then OR in each route bit from ctmark separately
        // (ct mark in match, meta mark in action) — no cross-register RHS.
        format!("        meta mark set meta mark & {}", keep),
    ];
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
    lines.extend(chain_body(config, "prerouting", "type filter"));
    lines.push(String::new());
    lines.extend(chain_body(config, "output", "type route"));
    lines.push("}".to_string());
    lines.push(String::new());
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

/// Маска, сохраняемая при записи вердикта из nft set: младшие 16 бит OpenWrt
/// плюс уже выставленный DPI Tag. Drop/старый route/Bypass пересобираются.
pub fn ctmark_keep_mask() -> u32 {
    mark::HIAWAN_OPENWRT_MASK | mark::HIAWAN_TAG_MASK
}

fn set_rule(family: &str, set: &str, route_id: u8) -> String {
    format!(
        "        {} daddr @{} ct mark set (ct mark & {}) | {} | {}",
        family,
        set,
        hex(ctmark_keep_mask()),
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
