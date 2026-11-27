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
