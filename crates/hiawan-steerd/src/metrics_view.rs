//! Полный набор метрик §9 ТЗ. Чистый рендеринг: ни HTTP-парсера, ни криптографии,
//! ни исходящих соединений; заголовок HTTP формируется в `hiawan-core::metrics`.

use crate::control::{FptnStatusView, PluginStatusView, RssBudgetView, WarpStatusView};

/// Все значения, которые демон может собрать локально. Поля без источника в
/// текущем codebase честно равны 0 и помечены комментариями в выводе.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MetricsView<'a> {
    pub core_rss_bytes: u64,
    pub uptime_seconds: u64,
    pub budget: &'a RssBudgetView,
    pub applies_ok: u64,
    pub applies_failed: u64,
    pub applies_rolled_back: u64,
    pub apply_duration_ms: u64,
    pub nft_rules: usize,
    pub nft_sets: usize,
    pub nft_batch_failures: u64,
    pub plugins: &'a [PluginStatusView],
    pub fptn: &'a FptnStatusView,
    pub warp: &'a WarpStatusView,
    pub signature_failures: u64,
    pub ctl_denied: u64,
    pub dns_cache_entries: usize,
    pub dns_fakeip_entries: usize,
    pub dns_reverse_entries: usize,
    pub active_conns: u64,
    pub rtt_ms: u64,
    pub ewma_rtt_ms: u64,
    pub jitter_ms: u64,
    pub pressure_level: u64,
    pub memory_available_bytes: u64,
    pub external_desync_present: u8,
}

fn label(s: &str) -> String {
    s.chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || c == '_' || c == '-' || c == '.' {
                c
            } else {
                '_'
            }
        })
        .take(64)
        .collect()
}

/// Текст метрик в формате Prometheus 0.0.4. Все обязательные имена present,
/// даже если источник значения ещё не подключён (тогда значение 0 + комментарий).
pub fn render(v: &MetricsView<'_>) -> String {
    let mut out = String::new();
    out.push_str(&format!(
        "# TYPE hiawan_core_rss_bytes gauge\nhiawan_core_rss_bytes {}\n\
         # TYPE hiawan_core_uptime_seconds counter\nhiawan_core_uptime_seconds {}\n\
         # TYPE hiawan_total_rss_bytes gauge\nhiawan_total_rss_bytes {}\n\
         # TYPE hiawan_rss_budget_bytes gauge\nhiawan_rss_budget_bytes {}\n\
         # TYPE hiawan_rss_budget_rejections_total counter\nhiawan_rss_budget_rejections_total {}\n",
        v.core_rss_bytes,
        v.uptime_seconds,
        v.budget.total_bytes,
        v.budget.limit_bytes,
        v.budget.rejections
    ));
    out.push_str(&format!(
        "# TYPE hiawan_spec_applies_total counter\n\
         hiawan_spec_applies_total{{result=\"ok\"}} {}\n\
         hiawan_spec_applies_total{{result=\"failed\"}} {}\n\
         hiawan_spec_applies_total{{result=\"rolled_back\"}} {}\n\
         # TYPE hiawan_spec_apply_duration_seconds gauge\nhiawan_spec_apply_duration_seconds {}\n",
        v.applies_ok,
        v.applies_failed,
        v.applies_rolled_back,
        v.apply_duration_ms as f64 / 1000.0
    ));
    out.push_str(&format!(
        "# TYPE hiawan_nft_rules gauge\nhiawan_nft_rules {}\n\
         # TYPE hiawan_nft_sets gauge\nhiawan_nft_sets {}\n\
         # TYPE hiawan_nft_batch_failures_total counter\nhiawan_nft_batch_failures_total {}\n",
        v.nft_rules, v.nft_sets, v.nft_batch_failures
    ));
    out.push_str("# TYPE hiawan_plugin_up gauge\n# TYPE hiawan_plugin_rss_bytes gauge\n# TYPE hiawan_plugin_restarts_total counter\n");
    for p in v.plugins {
        let name = label(&p.name);
        let up = if p.state == "running" { 1 } else { 0 };
        out.push_str(&format!(
            "hiawan_plugin_up{{plugin=\"{name}\"}} {up}\n\
             hiawan_plugin_rss_bytes{{plugin=\"{name}\"}} {}\n\
             hiawan_plugin_restarts_total{{plugin=\"{name}\"}} {}\n",
            p.rss_kb.unwrap_or(0) * 1024,
            p.failures
        ));
    }
    out.push_str(&format!(
        "# TYPE hiawan_signature_failures_total counter\nhiawan_signature_failures_total {}\n\
         # TYPE hiawan_ctl_denied_total counter\nhiawan_ctl_denied_total {}\n",
        v.signature_failures, v.ctl_denied
    ));
    out.push_str(&format!(
        "# TYPE hiawan_dns_cache_entries gauge\nhiawan_dns_cache_entries {}\n\
         # TYPE hiawan_dns_fakeip_entries gauge\nhiawan_dns_fakeip_entries {}\n\
         # TYPE hiawan_dns_reverse_entries gauge\nhiawan_dns_reverse_entries {}\n\
         # TYPE hiawan_active_conns gauge\nhiawan_active_conns {}\n\
         # hiawan_rtt_ms/ewma/jitter: измеритель RTT в ядре пока не подключён\n\
         # TYPE hiawan_rtt_ms gauge\nhiawan_rtt_ms {}\n\
         # TYPE hiawan_ewma_rtt_ms gauge\nhiawan_ewma_rtt_ms {}\n\
         # TYPE hiawan_jitter_ms gauge\nhiawan_jitter_ms {}\n\
         # TYPE hiawan_pressure_level gauge\nhiawan_pressure_level {}\n\
         # TYPE hiawan_memory_available_bytes gauge\nhiawan_memory_available_bytes {}\n\
         # TYPE hiawan_external_desync_present gauge\nhiawan_external_desync_present {}\n",
        v.dns_cache_entries,
        v.dns_fakeip_entries,
        v.dns_reverse_entries,
        v.active_conns,
        v.rtt_ms,
        v.ewma_rtt_ms,
        v.jitter_ms,
        v.pressure_level,
        v.memory_available_bytes,
        v.external_desync_present
    ));
    let fptn_up = if v.fptn.phase == "running" || v.fptn.phase == "connected" {
        1
    } else {
        0
    };
    out.push_str(&format!(
        "# TYPE hiawan_fptn_tunnel_up gauge\nhiawan_fptn_tunnel_up {fptn_up}\n\
         # TYPE hiawan_fptn_active_tunnels gauge\nhiawan_fptn_active_tunnels {}\n\
         # TYPE hiawan_fptn_reconnects_total counter\nhiawan_fptn_reconnects_total {}\n\
         # TYPE hiawan_fptn_rtt_ms gauge\nhiawan_fptn_rtt_ms {}\n\
         # TYPE hiawan_fptn_probe_rtt_ms gauge\nhiawan_fptn_probe_rtt_ms {}\n\
         # TYPE hiawan_fptn_keepalive_pings_total counter\nhiawan_fptn_keepalive_pings_total {}\n\
         # TYPE hiawan_fptn_bytes_total counter\n\
         hiawan_fptn_bytes_total{{dir=\"rx\"}} {}\n\
         hiawan_fptn_bytes_total{{dir=\"tx\"}} {}\n\
         # TYPE hiawan_fptn_yaff_errors_total counter\nhiawan_fptn_yaff_errors_total {}\n\
         # TYPE hiawan_fptn_pool_slots gauge\nhiawan_fptn_pool_slots {}\n\
         # TYPE hiawan_fptn_tunnel_lifetime_seconds gauge\nhiawan_fptn_tunnel_lifetime_seconds {}\n\
         # TYPE hiawan_warp_enabled gauge\nhiawan_warp_enabled {}\n\
         # TYPE hiawan_warp_up gauge\nhiawan_warp_up {}\n",
        v.fptn.active_tunnels,
        v.fptn.reconnects,
        v.fptn.rtt_ms,
        v.fptn.probe_rtt_ms,
        v.fptn.keepalive_pings,
        v.fptn.bytes_rx,
        v.fptn.bytes_tx,
        v.fptn.yaff_errors,
        v.fptn.pool_slots,
        v.fptn.tunnel_lifetime_seconds,
        u8::from(v.warp.enabled),
        u8::from(v.warp.state == "up")
    ));
    out
}

/// Число правил/сетов в сгенерированном ruleset (для метрик §9).
pub fn nft_counts(ruleset: &str) -> (usize, usize) {
    (
        ruleset.matches("add rule").count(),
        ruleset.matches("add set").count(),
    )
}

/// RSS текущего процесса (для `hiawan_core_rss_bytes`). Один системный вызов,
/// покрыт тестом на самой тестовой сборке.
pub fn self_rss_bytes() -> u64 {
    let text = match std::fs::read_to_string("/proc/self/statm") {
        Ok(t) => t,
        Err(_) => return 0,
    };
    let pages = text
        .split_whitespace()
        .nth(1)
        .and_then(|s| s.parse::<u64>().ok())
        .unwrap_or(0);
    let page = unsafe { libc::sysconf(libc::_SC_PAGESIZE).max(1) } as u64;
    pages.saturating_mul(page)
}

#[cfg(test)]
#[path = "metrics_view/tests.rs"]
mod tests;
