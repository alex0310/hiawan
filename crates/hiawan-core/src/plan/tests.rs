//! Unit-тесты плана: построение, сериализация, детерминизм дайджеста.

use super::*;
use alloc::string::ToString;
use alloc::vec;

fn sample() -> CompilePlan {
    let mut p = CompilePlan::new(7);
    p.push(PlanAction::NftBatchBegin { generation: 7 });
    p.push(PlanAction::NftAddTable {
        name: "hiawan".to_string(),
    });
    p.push(PlanAction::RouteAdd {
        table: 4249,
        dev: "tun0".to_string(),
        dst: "0.0.0.0/0".to_string(),
    });
    p.push(PlanAction::NftBatchCommit { generation: 7 });
    p
}

#[test]
fn new_plan_is_empty_with_generation() {
    let p = CompilePlan::new(42);
    assert_eq!(p.generation, 42);
    assert!(p.actions.is_empty());
}

#[test]
fn push_appends_in_order() {
    let p = sample();
    assert_eq!(p.actions.len(), 4);
    assert_eq!(p.actions[0], PlanAction::NftBatchBegin { generation: 7 });
    assert_eq!(p.actions[3], PlanAction::NftBatchCommit { generation: 7 });
}

#[test]
fn default_plan_is_zero_generation() {
    let p = CompilePlan::default();
    assert_eq!(p.generation, 0);
    assert!(p.actions.is_empty());
}

#[test]
fn to_json_is_stable_and_parseable() {
    let p = sample();
    let json = p.to_json();
    assert!(!json.is_empty());
    assert!(json.contains("nft_batch_begin"));
    assert!(json.contains("\"generation\":7"));
    assert_eq!(json, sample().to_json());
    let back: serde_json::Value = serde_json::from_str(&json).unwrap();
    assert_eq!(back["actions"].as_array().unwrap().len(), 4);
}

#[test]
fn digest_is_deterministic() {
    assert_eq!(sample().digest(), sample().digest());
}

#[test]
fn digest_changes_with_actions() {
    let mut p = sample();
    let before = p.digest();
    p.push(PlanAction::PluginStart {
        name: "dnsd".to_string(),
    });
    assert_ne!(before, p.digest());
}

#[test]
fn digest_differs_for_different_generation() {
    let mut a = sample();
    let mut b = sample();
    b.generation = 8;
    b.actions[0] = PlanAction::NftBatchBegin { generation: 8 };
    a.actions[0] = PlanAction::NftBatchBegin { generation: 7 };
    assert_ne!(a.digest(), b.digest());
}

#[test]
fn all_action_variants_serialize() {
    let variants = vec![
        PlanAction::NftBatchBegin { generation: 1 },
        PlanAction::NftAddTable {
            name: "t".to_string(),
        },
        PlanAction::NftAddChain {
            table: "t".to_string(),
            name: "c".to_string(),
        },
        PlanAction::NftAddSet {
            table: "t".to_string(),
            name: "s".to_string(),
            kind: "ipv4_addr".to_string(),
        },
        PlanAction::NftAddRule {
            table: "t".to_string(),
            chain: "c".to_string(),
            expr: "accept".to_string(),
        },
        PlanAction::NftBatchCommit { generation: 1 },
        PlanAction::NftBatchAbort { generation: 1 },
        PlanAction::RouteAdd {
            table: 1,
            dev: "tun0".to_string(),
            dst: "0.0.0.0/0".to_string(),
        },
        PlanAction::Dnat {
            from: "198.18.0.1".to_string(),
            to: "1.2.3.4".to_string(),
        },
        PlanAction::DnsUpstream {
            address: "udp://1.1.1.1:53".to_string(),
            detour: None,
        },
        PlanAction::PluginStart {
            name: "fptn".to_string(),
        },
        PlanAction::PluginStop {
            name: "fptn".to_string(),
        },
    ];
    for v in variants {
        let json = serde_json::to_string(&v).unwrap();
        assert!(json.starts_with('{'));
        assert!(json.contains("\"op\":"));
    }
}
