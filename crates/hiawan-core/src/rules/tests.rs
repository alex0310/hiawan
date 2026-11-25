//! Unit-тесты генератора `nftables` / `ip rule` (§19).

use super::*;
use alloc::string::ToString;

const TEMPLATE: &str = include_str!("../../../../etc/nftables.d/hiawan.nft");
const C_HEADER: &str = include_str!("../../../../include/hiawan_mark.h");
const UAPI_HEADER: &str = include_str!("../../../../include/hiawan_uapi.h");

fn generated() -> String {
    render_nftables(&DEFAULT_NFT)
}

#[test]
fn default_config_is_mangle_and_nfqueue_zero() {
    assert_eq!(DEFAULT_NFT.table, "hiawan");
    assert_eq!(DEFAULT_NFT.priority, "mangle");
    assert_eq!(
        DEFAULT_NFT.classify,
        ClassifyTarget::NfQueue {
            num: 0,
            bypass: true
        }
    );
}

#[test]
fn classify_target_render_all_variants() {
    assert_eq!(
        ClassifyTarget::NfQueue {
            num: 3,
            bypass: true
        }
        .render(),
        "queue num 3 bypass"
    );
    assert_eq!(
        ClassifyTarget::NfQueue {
            num: 7,
            bypass: false
        }
        .render(),
        "queue num 7"
    );
    assert_eq!(
        ClassifyTarget::KernelModule { name: "hiawan_dpi" }.render(),
        "# kmod hook: hiawan_dpi (iteration C stub, no userspace queue)"
    );
}

#[test]
fn ruleset_contains_both_chains_and_mangle_priority() {
    let g = generated();
    assert!(g.contains("table inet hiawan {"));
    assert!(g.contains("chain prerouting {"));
    assert!(g.contains("chain output {"));
    assert_eq!(g.matches("priority mangle").count(), 2);
    assert!(g.contains("type filter hook prerouting"));
    // type route = повторный routing decision после смены fwmark
    assert!(g.contains("type route hook output"));
    assert!(g.contains("flow offloading MUST be off"));
}

#[test]
fn step1_drop_step2_classify_step3_translate_are_exact() {
    let g = generated();
    assert!(g.contains(&format!(
        "ct mark & {} != 0 drop",
        hex(mark::HIAWAN_DROP_BIT)
    )));
    assert!(g.contains(&format!(
        "ct mark & {} == 0 queue num 0 bypass",
        hex(mark::HIAWAN_BYPASS_BIT)
    )));
    assert_eq!(
        g.matches("ct mark & 0x80000000 != 0 drop").count(),
        2,
        "шаг 1 должен быть в prerouting и output"
    );
    // Шаг 3 (Linux 6.12 / nftables, OpenWrt 25.12): очистить route-биты в
    // fwmark (сохранив 0xFF00FFFF: OpenWrt 0x0000FFFF + tag 0x0F000000), затем
    // перенести каждый route-бит из ctmark отдельно (ct mark в match, meta mark
    // в action). Никакого чтения ct mark и meta mark в одном RHS (EOPNOTSUPP).
    assert_eq!(
        g.matches(&format!(
            "meta mark set meta mark & {}",
            hex(mark::HIAWAN_FWMARK_KEEP_MASK)
        ))
        .count(),
        2
    );
    for bit in 0..8u32 {
        let m = hex(1u32 << (mark::HIAWAN_ROUTE_SHIFT + bit));
        let line = format!("ct mark & {m} != 0 meta mark set meta mark | {m}");
        assert_eq!(
            g.matches(&line).count(),
            2,
            "route bit {m} должен копироваться в prerouting и output"
        );
    }
    assert!(
        !g.contains("meta mark set meta mark | (ct mark &"),
        "нельзя смешивать ct mark и meta mark в одном RHS"
    );
    assert!(
        !g.contains("meta mark set (meta mark & 0xff00ffff) | (ct mark & 0x00ff0000)"),
        "старое комбинированное выражение не должно генерироваться"
    );
}

#[test]
fn tunnel_socket_mark_bypasses_classification_in_both_chains() {
    let g = generated();
    let tunnel = format!(
        "meta mark & {} != 0 accept",
        hex(mark::HIAWAN_TUNNEL_SOCKET_FWMARK)
    );
    let analyzed = format!("meta mark & {} != 0 accept", hex(mark::HIAWAN_BYPASS_BIT));
    let queue = "ct mark & 0x10000000 == 0 queue num 0 bypass";
    assert_eq!(
        g.matches(&tunnel).count(),
        2,
        "SO_MARK 0x8000 в обоих хуках"
    );
    assert_eq!(g.matches(&analyzed).count(), 2, "bypass-бит в обоих хуках");
    // accept обязан стоять ДО queue: иначе QUIC-сокет MASQUE получает
    // route_id=1 и его пакеты уходят в table 101/TUN обратно в туннель.
    for chain in ["prerouting", "output"] {
        let start = g.find(&format!("chain {chain} {{")).unwrap();
        let end = g[start..].find("    }").unwrap() + start;
        let body = &g[start..end];
        let accept = body.find(&tunnel).unwrap();
        assert!(accept < body.find(queue).unwrap(), "chain {chain}");
    }
    assert_eq!(mark::HIAWAN_TUNNEL_SOCKET_FWMARK, 0x0000_8000);
    assert_eq!(
        mark::HIAWAN_TUNNEL_SOCKET_FWMARK & mark::HIAWAN_MARK_MASK,
        0,
        "SO_MARK не должен задевать биты Hiawan/zapret2"
    );
}

#[test]
fn output_chain_bypasses_router_traffic_before_pbr_translation() {
    let g = generated();
    let clear_and_bypass = format!(
        "meta mark set (meta mark & {}) | {}",
        hex(mark::HIAWAN_FWMARK_KEEP_MASK),
        hex(mark::HIAWAN_BYPASS_BIT)
    );
    // Бит Bypass (28) уже входит в keep-маску, OR делает намерение явным.
    assert_eq!(mark::HIAWAN_LOCAL_OUTPUT_FWMARK, 0xFF00_FFFF);
    assert_eq!(
        hex(mark::HIAWAN_LOCAL_OUTPUT_FWMARK),
        hex(mark::HIAWAN_FWMARK_KEEP_MASK | mark::HIAWAN_BYPASS_BIT)
    );
    assert_eq!(
        g.matches(&clear_and_bypass).count(),
        2,
        "prerouting + output"
    );
    let out = g.find("chain output {").unwrap();
    let out_end = g[out..].find("    }").unwrap() + out;
    let out_body = &g[out..out_end];
    let ct_bypass = format!(
        "ct mark set (ct mark & {}) | {}",
        hex(mark::HIAWAN_FWMARK_KEEP_MASK),
        hex(mark::HIAWAN_BYPASS_BIT)
    );
    let ct_guard = out_body.find(&ct_bypass).expect("ct mark bypass в output");
    let meta_guard = out_body.find(&clear_and_bypass).unwrap();
    let accept = out_body[meta_guard..]
        .find("accept")
        .expect("accept после сброса меток")
        + meta_guard;
    let translate = out_body
        .find("meta mark set meta mark & 0xff00ffff")
        .expect("шаг 3");
    assert!(ct_guard < meta_guard, "ct mark до fwmark");
    assert!(accept < out_body.len());
    assert!(g.contains("Step 1d - Router-originated traffic"));
    // Шаг 3 после accept в output — недостижим, но остаётся для prerouting.
    assert!(translate > accept, "accept в output раньше шага 3");
    let queue = out_body.find("queue num 0 bypass").unwrap();
    assert!(translate < queue, "шаг 3 до NFQUEUE и в output");
}

#[test]
fn local_delivery_is_excluded_before_classification() {
    let g = generated();
    let pre = g.find("chain prerouting {").unwrap();
    let pre_end = g[pre..].find("    }").unwrap() + pre;
    let pre_body = &g[pre..pre_end];
    let guard = pre_body
        .find("fib daddr type local")
        .expect("входящий трафик к own IP");
    let queue = pre_body.find("queue num 0 bypass").unwrap();
    let translate = pre_body
        .find("meta mark set meta mark & 0xff00ffff")
        .unwrap();
    assert!(guard < queue, "local delivery до NFQUEUE");
    assert!(guard < translate, "local delivery до шага 3");
    assert!(
        translate < queue,
        "шаг 3 до NFQUEUE (иначе fwmark не ставится)"
    );
    let default_route = pre_body
        .find("Step 3a - default route BEFORE queue")
        .expect("default-route правило");
    assert!(default_route < queue, "default route до NFQUEUE");
    assert!(pre_body.contains("accept"));
    assert_eq!(pre_body.matches("fib daddr type local").count(), 1);
    assert!(g.contains("Step 1e - Local delivery"));
}

#[test]
fn masks_come_from_mark_module_not_hardcoded() {
    let g = generated();
    for value in [
        mark::HIAWAN_DROP_BIT,
        mark::HIAWAN_BYPASS_BIT,
        mark::HIAWAN_FWMARK_KEEP_MASK,
    ] {
        assert!(g.contains(&hex(value)), "{value:#x}");
    }
    // Route mask 0x00ff0000 разбита на 8 per-bit переносов (совместимость 6.12):
    // каждый бит внутри HIAWAN_ROUTE_MASK должен присутствовать.
    for bit in 0..8u32 {
        let b = 1u32 << (mark::HIAWAN_ROUTE_SHIFT + bit);
        assert_eq!(b & mark::HIAWAN_ROUTE_MASK, b);
        assert!(g.contains(&hex(b)), "{b:#x}");
    }
    assert_eq!(hex(mark::HIAWAN_ROUTE_MASK), "0x00ff0000");
    assert_eq!(hex(mark::HIAWAN_FWMARK_KEEP_MASK), "0xff00ffff");
}

#[test]
fn custom_config_changes_table_priority_and_queue() {
    let cfg = NftConfig {
        table: "hiawan_test",
        priority: "mangle",
        classify: ClassifyTarget::NfQueue {
            num: 9,
            bypass: false,
        },
        default_route_id: mark::route_id(mark::fwmark_for_route(1)),
    };
    let g = render_nftables(&cfg);
    assert!(g.contains("table inet hiawan_test {"));
    assert!(g.contains("ct mark & 0x10000000 == 0 queue num 9"));
    assert!(!g.contains("queue num 9 bypass"));
}

#[test]
fn kmod_stub_produces_comment_instead_of_queue() {
    let cfg = NftConfig {
        table: "hiawan",
        priority: "mangle",
        classify: ClassifyTarget::KernelModule { name: "k" },
        default_route_id: 1,
    };
    let g = render_nftables(&cfg);
    assert!(g.contains("kmod hook: k"));
    assert!(!g.contains("queue num"));
}

#[test]
fn pbr_fwmark_uses_route_shift() {
    let r = IpRuleSpec::new(1, 101, 1000);
    assert_eq!(r.fwmark(), 0x0001_0000);
    assert_eq!(IpRuleSpec::new(255, 1, 1).fwmark(), 0x00FF_0000);
    assert_eq!(IpRuleSpec::new(0, 1, 1).fwmark(), 0);
}

#[test]
fn ip_rule_has_mandatory_mask_for_v4_and_v6() {
    let r = IpRuleSpec::new(1, 101, 1000);
    let v4 = render_ip_rule(&r);
    let v6 = render_ip6_rule(&r);
    assert_eq!(
        v4,
        "ip rule add fwmark 0x00010000/0x00ff0000 lookup 101 pref 1000"
    );
    assert_eq!(
        v6,
        "ip -6 rule add fwmark 0x00010000/0x00ff0000 lookup 101 pref 1000"
    );
    assert!(v4.contains("/0x00ff0000"));
    assert!(v6.contains("/0x00ff0000"));
    assert!(!v4.contains("lookup 101 pref 1000/"));
}

#[test]
fn render_ip_rules_emits_v4_then_v6_for_each_route() {
    let rules = [IpRuleSpec::new(1, 101, 1000), IpRuleSpec::new(2, 102, 1010)];
    let out = render_ip_rules(&rules);
    assert_eq!(out.len(), 4);
    assert!(out[0].starts_with("ip rule add fwmark 0x00010000"));
    assert!(out[1].starts_with("ip -6 rule add fwmark 0x00010000"));
    assert!(out[2].starts_with("ip rule add fwmark 0x00020000"));
    assert!(out[3].starts_with("ip -6 rule add fwmark 0x00020000"));
    assert!(out.iter().all(|s| s.contains("/0x00ff0000")));
    assert!(render_ip_rules(&[]).is_empty());
}

#[test]
fn checked_in_template_matches_generator_contract() {
    // Шаблон etc/nftables.d/hiawan.nft — не вторая истина: каждая его
    // значимая строка обязана присутствовать в выводе генератора.
    let g = generated();
    let mut checked = 0;
    for line in TEMPLATE.lines() {
        let t = line.trim();
        let significant = t.starts_with("ct mark")
            || t.starts_with("meta mark")
            || t.starts_with("type filter")
            || t.starts_with("type route")
            || t.starts_with("table inet")
            || t.starts_with("chain ");
        if significant {
            assert!(g.contains(t), "строка шаблона не совпала: {t}");
            checked += 1;
        }
    }
    assert!(checked >= 10, "проверено строк: {checked}");
    assert!(TEMPLATE.contains("priority mangle"));
}

#[test]
fn c_header_constants_match_rust_single_source_of_truth() {
    for (name, value) in [
        ("HIAWAN_MARK_MASK", mark::HIAWAN_MARK_MASK),
        ("HIAWAN_OPENWRT_MASK", mark::HIAWAN_OPENWRT_MASK),
        ("HIAWAN_ROUTE_MASK", mark::HIAWAN_ROUTE_MASK),
        ("HIAWAN_TAG_MASK", mark::HIAWAN_TAG_MASK),
        ("HIAWAN_BYPASS_BIT", mark::HIAWAN_BYPASS_BIT),
        ("HIAWAN_DROP_BIT", mark::HIAWAN_DROP_BIT),
        (
            "HIAWAN_TUNNEL_SOCKET_FWMARK",
            mark::HIAWAN_TUNNEL_SOCKET_FWMARK,
        ),
        (
            "HIAWAN_LOCAL_OUTPUT_FWMARK",
            mark::HIAWAN_LOCAL_OUTPUT_FWMARK,
        ),
    ] {
        let define = format!("#define {} 0x{:08X}u", name, value);
        assert!(C_HEADER.contains(&define), "нет строки: {define}");
    }
    assert!(C_HEADER.contains(&format!(
        "#define HIAWAN_ROUTE_SHIFT {}",
        mark::HIAWAN_ROUTE_SHIFT
    )));
    assert!(C_HEADER.contains(&format!(
        "#define HIAWAN_TAG_SHIFT {}",
        mark::HIAWAN_TAG_SHIFT
    )));
    assert!(C_HEADER.contains("hiawan_apply_mark"));
    assert!(C_HEADER.contains(&"0xFF00FFFFu".to_string()));
    assert!(UAPI_HEADER.contains(&format!(
        "#define HIAWAN_TUNNEL_SOCKET_FWMARK {:#010x}u",
        mark::HIAWAN_TUNNEL_SOCKET_FWMARK
    )));
}

#[test]
fn nft_sets_declare_timeout_for_v4_and_v6() {
    let s = render_nft_sets();
    assert!(s.contains("set hiawan_v4 {"));
    assert!(s.contains("set hiawan_v6 {"));
    assert_eq!(s.matches("type ipv4_addr").count(), 1);
    assert_eq!(s.matches("type ipv6_addr").count(), 1);
    assert_eq!(s.matches("flags timeout").count(), 2);
    assert_eq!(NFT_SET_V4, "hiawan_v4");
    assert_eq!(NFT_SET_V6, "hiawan_v6");
}

#[test]
fn ctmark_keep_mask_preserves_openwrt_and_tag_only() {
    assert_eq!(ctmark_keep_mask(), 0x0F00_FFFF);
    assert_eq!(ctmark_keep_mask() & mark::HIAWAN_ROUTE_MASK, 0);
    assert_eq!(ctmark_keep_mask() & mark::HIAWAN_BYPASS_BIT, 0);
    assert_eq!(ctmark_keep_mask() & mark::HIAWAN_DROP_BIT, 0);
    assert_eq!(
        ctmark_keep_mask() & mark::HIAWAN_OPENWRT_MASK,
        mark::HIAWAN_OPENWRT_MASK
    );
}

#[test]
fn ruleset_with_sets_keeps_original_steps_and_adds_fast_path() {
    let g = render_nftables_with_sets(&DEFAULT_NFT, 1);
    assert!(g.contains("set hiawan_v4 {"));
    assert!(g.contains("ct mark & 0x80000000 != 0 drop"));
    assert!(g.contains("ct mark & 0x10000000 == 0 queue num 0 bypass"));
    assert_eq!(g.matches("# Step 0 - DNS fast-path").count(), 2);
    assert_eq!(g.matches("ip daddr @hiawan_v4").count(), 2);
    assert_eq!(g.matches("ip6 daddr @hiawan_v6").count(), 2);
    assert!(g.contains("ct mark set (ct mark & 0x0f00ffff) | 0x10000000 | 0x00010000"));
}

#[test]
fn fast_path_comes_before_classification_queue() {
    let g = render_nftables_with_sets(&DEFAULT_NFT, 2);
    let a = g.find("# Step 0 - DNS fast-path").unwrap();
    let b = g
        .find("ct mark & 0x10000000 == 0 queue num 0 bypass")
        .unwrap();
    assert!(a < b, "fast-path должен выставить Bypass до NFQUEUE");
    assert!(g.contains("| 0x00020000"));
}

#[test]
fn dnsmasq_nftset_uses_canonical_openwrt_format() {
    let s = render_dnsmasq_nftset(&["example.com", "rutracker.org"], 4, "hiawan", NFT_SET_V4);
    assert_eq!(
        s,
        "nftset=/example.com/4#inet#hiawan#hiawan_v4\nnftset=/rutracker.org/4#inet#hiawan#hiawan_v4"
    );
    let s6 = render_dnsmasq_nftset(&["a.example"], 6, "hiawan", NFT_SET_V6);
    assert_eq!(s6, "nftset=/a.example/6#inet#hiawan#hiawan_v6");
    assert!(render_dnsmasq_nftset(&[], 4, "hiawan", NFT_SET_V4).is_empty());
}

#[test]
fn ip_rule_spec_new_and_mask() {
    let r = IpRuleSpec::new(1, 101, 1000);
    assert_eq!(r.route_id, 1);
    assert_eq!(r.table, 101);
    assert_eq!(r.priority, 1000);
    assert_eq!(r.fwmark_mask, mark::HIAWAN_ROUTE_MASK);
    assert_eq!(r.fwmark(), mark::fwmark_for_route(1));
    let text = render_ip_rule(&r);
    assert!(text.contains("/0x00ff0000"));
}

#[test]
fn route_spec_helpers_and_render() {
    let v4 = RouteSpec::default_v4(101, "wg_warp");
    let v6 = RouteSpec::default_v6(101, "wg_warp");
    assert_eq!(v4.family, RouteFamily::V4);
    assert_eq!(v6.family, RouteFamily::V6);
    assert_eq!(v4.dst, "default");
    assert_eq!(
        render_route(&v4),
        "ip route replace default dev wg_warp table 101"
    );
    assert_eq!(
        render_route(&v6),
        "ip -6 route replace default dev wg_warp table 101"
    );
    let all = render_routes(&[v4, v6]);
    assert_eq!(all.len(), 2);
    assert!(all[0].starts_with("ip route replace"));
    assert!(all[1].starts_with("ip -6 route replace"));
}
