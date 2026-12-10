use super::*;

fn plan(actions: Vec<PlanAction>) -> CompilePlan {
    let mut p = CompilePlan::new(7);
    for a in actions {
        p.push(a);
    }
    p
}

fn base() -> CompilePlan {
    plan(vec![
        PlanAction::NftBatchBegin { generation: 7 },
        PlanAction::NftAddRule {
            table: "hiawan".into(),
            chain: "prerouting".into(),
            expr: "rule#0 all -> direct".into(),
        },
        PlanAction::NftBatchCommit { generation: 7 },
    ])
}

#[test]
fn fingerprint_is_stable_and_ignores_plugin_lifecycle() {
    let a = base();
    let b = base();
    assert_eq!(fingerprint(&a), fingerprint(&b));
    let mut with_plugin = base();
    with_plugin.push(PlanAction::PluginStart {
        name: "dnsd".into(),
    });
    assert_eq!(fingerprint(&a), fingerprint(&with_plugin));
}

#[test]
fn route_tag_and_dns_changes_are_detected() {
    let a = base();
    let mut route = base();
    route.push(PlanAction::RouteAdd {
        table: 101,
        dev: "hiawan-masque0".into(),
        dst: "1.1.1.1/32".into(),
    });
    let mut dns = base();
    dns.push(PlanAction::Dnat {
        from: "198.18.0.0/15".into(),
        to: "dns".into(),
    });
    let mut tag = base();
    tag.push(PlanAction::NftAddRule {
        table: "hiawan".into(),
        chain: "output".into(),
        expr: "meta mark set 0x10000000".into(),
    });
    for changed in [&route, &dns, &tag] {
        assert!(needs_update(Some(fingerprint(&a)), changed));
    }
    assert!(needs_update(None, &a));
    assert!(!needs_update(Some(fingerprint(&a)), &a));
}

#[test]
fn ruleset_comes_from_single_source() {
    let text = render_ruleset();
    assert_eq!(text, rules::render_nftables(&rules::DEFAULT_NFT));
    assert!(text.contains("add table inet hiawan"));
    assert!(text.contains("flush table inet hiawan"));
}

#[test]
fn ruleset_default_route_follows_spec_policy() {
    // Step 3a должен вести в туннель спеки, а не всегда в WARP.
    let fptn = render_ruleset_for(2);
    assert!(fptn.contains("# Step 3a"), "{fptn}");
    assert!(
        fptn.contains("meta mark set meta mark | 0x00020000"),
        "{fptn}"
    );
    let step3a = fptn
        .split("# Step 3a")
        .nth(1)
        .and_then(|rest| rest.lines().nth(1))
        .unwrap_or("");
    assert!(!step3a.contains("0x00010000"), "{step3a}");
    // route_id 0 (direct) не добавляет Step 3a вовсе.
    let direct = render_ruleset_for(0);
    assert!(!direct.contains("# Step 3a"), "{direct}");
    // Без аргумента поведение прежнее (WARP).
    assert_eq!(
        render_ruleset(),
        render_ruleset_for(hiawan_core::dns_cache::ROUTE_ID_WARP)
    );
}

#[test]
fn ruleset_has_per_route_nft_sets() {
    let text = super::render_ruleset_for_routes(&[0, 2], 0);
    assert!(text.contains("set hiawan_direct_v4 {"), "{text}");
    assert!(text.contains("ip daddr @hiawan_direct_v4"), "{text}");
    assert!(text.contains("set hiawan_v4_0 {"), "{text}");
    assert!(text.contains("set hiawan_v6_2 {"), "{text}");
    assert!(text.contains("ip daddr @hiawan_v4_2"), "{text}");
    assert!(
        text.contains("meta mark set (meta mark & 0xff00ffff) | 0x10000000 | 0x00020000"),
        "fast-path должен ставить fwmark в том же правиле: {text}"
    );
    assert!(text.contains("0x00020000"), "{text}");
    assert!(text.contains("timeout 300s"), "{text}");
    assert!(!text.contains("set hiawan_v4 {"), "{text}");
    // Пустой список маршрутов не создаёт наборов.
    let none = super::render_ruleset_for_routes(&[], 0);
    assert!(!none.contains("hiawan_v4_"), "{none}");
}

#[test]
fn ruleset_applies_policy_default_route_before_queue() {
    let text = super::render_ruleset_for_routes(&[0, 1, 2], 1);
    assert!(text.contains("Step 3a"), "{text}");
    assert!(
        text.contains("meta mark set meta mark | 0x00010000"),
        "{text}"
    );
    let direct = super::render_ruleset_for_routes(&[0, 1, 2], 0);
    assert!(!direct.contains("Step 3a"), "{direct}");
}
