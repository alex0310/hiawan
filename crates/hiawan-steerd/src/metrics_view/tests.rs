use super::*;
use crate::control::{FptnStatusView, PluginStatusView, WarpStatusView};

fn view<'a>(
    budget: &'a RssBudgetView,
    plugins: &'a [PluginStatusView],
    fptn: &'a FptnStatusView,
    warp: &'a WarpStatusView,
) -> MetricsView<'a> {
    MetricsView {
        core_rss_bytes: 500_000,
        uptime_seconds: 42,
        budget,
        applies_ok: 3,
        applies_failed: 1,
        applies_rolled_back: 1,
        apply_duration_ms: 1500,
        nft_rules: 30,
        nft_sets: 2,
        nft_batch_failures: 0,
        plugins,
        fptn,
        warp,
        signature_failures: 2,
        ctl_denied: 4,
        dns_cache_entries: 5,
        dns_fakeip_entries: 6,
        dns_reverse_entries: 7,
        active_conns: 8,
        rtt_ms: 9,
        ewma_rtt_ms: 10,
        jitter_ms: 11,
        pressure_level: 0,
        memory_available_bytes: 40_000_000,
        external_desync_present: 1,
    }
}

#[test]
fn renders_every_mandatory_metric_name() {
    let budget = RssBudgetView {
        total_bytes: 2_800_000,
        limit_bytes: 15_900_000,
        rejections: 1,
    };
    let plugins = [PluginStatusView {
        name: "dnsd".into(),
        state: "running".into(),
        pid: Some(10),
        generation: 1,
        failures: 2,
        rss_kb: Some(700),
        ready: true,
    }];
    let fptn = FptnStatusView {
        phase: "connected".into(),
        tun: Some("tun0".into()),
        active_tunnels: 1,
        ..Default::default()
    };
    let warp = WarpStatusView {
        enabled: true,
        state: "up".into(),
        ..Default::default()
    };
    let text = render(&view(&budget, &plugins, &fptn, &warp));
    for name in [
        "hiawan_core_rss_bytes",
        "hiawan_core_uptime_seconds",
        "hiawan_total_rss_bytes",
        "hiawan_rss_budget_bytes",
        "hiawan_rss_budget_rejections_total",
        "hiawan_spec_applies_total",
        "hiawan_spec_apply_duration_seconds",
        "hiawan_nft_rules",
        "hiawan_nft_sets",
        "hiawan_nft_batch_failures_total",
        "hiawan_plugin_up{plugin=\"dnsd\"}",
        "hiawan_plugin_rss_bytes{plugin=\"dnsd\"}",
        "hiawan_plugin_restarts_total{plugin=\"dnsd\"}",
        "hiawan_signature_failures_total",
        "hiawan_ctl_denied_total",
        "hiawan_dns_cache_entries",
        "hiawan_dns_fakeip_entries",
        "hiawan_dns_reverse_entries",
        "hiawan_active_conns",
        "hiawan_rtt_ms",
        "hiawan_ewma_rtt_ms",
        "hiawan_jitter_ms",
        "hiawan_pressure_level",
        "hiawan_memory_available_bytes",
        "hiawan_external_desync_present",
        "hiawan_fptn_tunnel_up",
        "hiawan_fptn_active_tunnels",
        "hiawan_fptn_reconnects_total",
        "hiawan_fptn_rtt_ms",
        "hiawan_fptn_probe_rtt_ms",
        "hiawan_fptn_keepalive_pings_total",
        "hiawan_fptn_bytes_total{dir=\"rx\"}",
        "hiawan_fptn_bytes_total{dir=\"tx\"}",
        "hiawan_fptn_yaff_errors_total",
        "hiawan_fptn_pool_slots",
        "hiawan_fptn_tunnel_lifetime_seconds",
    ] {
        assert!(text.contains(name), "нет метрики {name}");
    }
    assert!(text.contains("hiawan_plugin_up{plugin=\"dnsd\"} 1"));
    assert!(text.contains("hiawan_spec_apply_duration_seconds 1.5"));
    assert!(text.contains("hiawan_spec_applies_total{result=\"failed\"} 1"));
}

#[test]
fn counts_nft_rules_and_sets() {
    let (rules, sets) = nft_counts("add set x\nadd rule y\nadd rule z\n");
    assert_eq!((rules, sets), (2, 1));
}

#[test]
fn self_rss_reads_current_process() {
    assert!(self_rss_bytes() > 0);
}
