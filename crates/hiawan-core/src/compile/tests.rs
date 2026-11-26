//! Unit-тесты компиляции: детерминизм, граф, ошибки и содержимое плана.

use super::*;
use crate::spec::parse_spec;
use alloc::string::ToString;
use alloc::vec;

fn spec(json: &str) -> Spec {
    parse_spec(json).unwrap()
}

fn base() -> Spec {
    spec(
        r#"{
      "version":2,"lan":{"devices":["br-lan"]},
      "outputs":{"direct":{"kind":"direct"}},
      "rules":[{"name":"all","out":"direct"}]
    }"#,
    )
}

#[test]
fn error_display_for_all_variants() {
    assert_eq!(
        CompileError::Cycle(vec!["a".to_string(), "b".to_string(), "a".to_string()]).to_string(),
        "цикл в выходах: a -> b -> a"
    );
    assert_eq!(
        CompileError::DuplicateInterface("tun0".to_string()).to_string(),
        "конфликт интерфейса 'tun0'"
    );
    assert_eq!(
        CompileError::MissingPlugin("vless".to_string()).to_string(),
        "плагин 'vless' отсутствует в plugins.allow"
    );
}

#[test]
fn no_cycle_in_acyclic_graph() {
    assert!(detect_cycle(&base()).is_none());
    let s = spec(
        r#"{"version":2,"lan":{"devices":["br-lan"]},
        "outputs":{"a":{"kind":"direct","over":"b"},"b":{"kind":"direct"}},
        "rules":[{"name":"r","out":"a"}]}"#,
    );
    assert!(detect_cycle(&s).is_none());
}

#[test]
fn detects_self_cycle() {
    let s = spec(
        r#"{"version":2,"lan":{"devices":["br-lan"]},
        "outputs":{"a":{"kind":"group","pick":"order","members":["a"]}},
        "rules":[{"name":"r","out":"a"}]}"#,
    );
    let c = detect_cycle(&s).unwrap();
    assert_eq!(c, vec!["a".to_string(), "a".to_string()]);
}

#[test]
fn detects_two_node_cycle() {
    let s = spec(
        r#"{"version":2,"lan":{"devices":["br-lan"]},
        "outputs":{
          "a":{"kind":"group","pick":"order","members":["b"]},
          "b":{"kind":"group","pick":"order","members":["a"]}
        },
        "rules":[{"name":"r","out":"a"}]}"#,
    );
    let c = detect_cycle(&s).unwrap();
    assert_eq!(c.first().unwrap(), c.last().unwrap());
    assert!(c.len() >= 3);
}

#[test]
fn generation_is_stable_for_same_spec() {
    assert_eq!(generation_for(&base()), generation_for(&base()));
}

#[test]
fn generation_changes_with_outputs() {
    let mut s = base();
    let before = generation_for(&s);
    s.outputs.insert(
        "wg0".to_string(),
        serde_json::from_str(r#"{"kind":"interface","device":"wg0"}"#).unwrap(),
    );
    assert_ne!(before, generation_for(&s));
}

#[test]
fn required_plugins_is_sorted_and_unique() {
    let s = spec(
        r#"{"version":2,"lan":{"devices":["br-lan"]},
        "outputs":{
          "p1":{"kind":"plugin","plugin":"vless"},
          "p2":{"kind":"plugin","plugin":"fptn","access_token":"x"},
          "p3":{"kind":"plugin","plugin":"vless"}
        },
        "plugins":{"allow":["vless","fptn"]},
        "rules":[{"name":"r","out":"p1"}]}"#,
    );
    assert_eq!(
        required_plugins(&s),
        vec!["fptn".to_string(), "vless".to_string()]
    );
}

#[test]
fn resident_plugins_excludes_one_shot_awg() {
    let s = spec(
        r#"{"version":2,"lan":{"devices":["br-lan"]},
        "outputs":{
          "awg":{"kind":"plugin","plugin":"awg","iface":"awg0","driver":"amneziawg","private_key":"yAnz5TF+lXXJte14tji3zlMNq+hd2rYUIgJBgB3fBmk=","peer_public_key":"gI6EdUSYvn8ugXOt8QQD6Yc+JyiZxIhp3GInSWRfWGE=","endpoint":"example.org:51820","address":["10.7.0.2/32"],"allowed_ips":["0.0.0.0/0"],"dns":["1.1.1.1"],"mtu":1280},
          "dnsd":{"kind":"plugin","plugin":"dnsd"},
          "fptn":{"kind":"plugin","plugin":"fptn","access_token":"x"}
        },
        "plugins":{"allow":["awg","dnsd","fptn"]},
        "rules":[{"name":"r","out":"dnsd"}]}"#,
    );
    assert_eq!(
        required_plugins(&s),
        vec!["awg".to_string(), "dnsd".to_string(), "fptn".to_string()]
    );
    assert_eq!(
        resident_plugins(&s),
        vec!["dnsd".to_string(), "fptn".to_string()]
    );
    let plan = compile(&s).unwrap();
    assert!(!plan
        .actions
        .iter()
        .any(|a| matches!(a, PlanAction::PluginStart { name } if name == "awg")));
}

#[test]
fn compile_produces_deterministic_plan() {
    let a = compile(&base()).unwrap();
    let b = compile(&base()).unwrap();
    assert_eq!(a, b);
    assert_eq!(a.digest(), b.digest());
    assert_eq!(a.generation, generation_for(&base()));
}

#[test]
fn compile_starts_and_commits_batch() {
    let p = compile(&base()).unwrap();
    assert_eq!(
        p.actions.first(),
        Some(&PlanAction::NftBatchBegin {
            generation: p.generation
        })
    );
    assert_eq!(
        p.actions.last(),
        Some(&PlanAction::NftBatchCommit {
            generation: p.generation
        })
    );
}

#[test]
fn compile_rejects_cycle() {
    let s = spec(
        r#"{"version":2,"lan":{"devices":["br-lan"]},
        "outputs":{"a":{"kind":"group","pick":"order","members":["a"]}},
        "rules":[{"name":"r","out":"a"}]}"#,
    );
    assert!(matches!(compile(&s), Err(CompileError::Cycle(_))));
}

#[test]
fn compile_rejects_duplicate_interface() {
    let s = spec(
        r#"{"version":2,"lan":{"devices":["br-lan"]},
        "outputs":{
          "a":{"kind":"interface","device":"tun0"},
          "b":{"kind":"plugin","plugin":"fptn","access_token":"x","tun_interface_name":"tun0"}
        },
        "plugins":{"allow":["fptn"]},
        "rules":[{"name":"r","out":"a"}]}"#,
    );
    assert_eq!(
        compile(&s),
        Err(CompileError::DuplicateInterface("tun0".to_string()))
    );
}

#[test]
fn compile_rejects_missing_plugin() {
    // Spec может прийти из кэша/ctl минуя parse_spec, поэтому compile держит
    // собственную защиту инварианта plugins.allow.
    let s: Spec = serde_json::from_str(
        r#"{"version":2,"lan":{"devices":["br-lan"]},
        "outputs":{"p":{"kind":"plugin","plugin":"vless"}},
        "plugins":{"allow":["dnsd"]},
        "rules":[{"name":"r","out":"p"}]}"#,
    )
    .unwrap();
    assert_eq!(
        compile(&s),
        Err(CompileError::MissingPlugin("vless".to_string()))
    );
}

#[test]
fn compile_includes_dns_and_plugin_starts() {
    let s = spec(
        r#"{"version":2,"lan":{"devices":["br-lan"]},
        "outputs":{
          "direct":{"kind":"direct"},
          "f":{"kind":"plugin","plugin":"fptn","access_token":"fptn:abc","vpn_dns":"172.20.0.1"}
        },
        "dns":{"fakeip":"198.18.0.0/15","servers":[{"address":"udp://1.1.1.1:53"}]},
        "plugins":{"allow":["fptn"]},
        "rules":[{"name":"r","out":"f"}]}"#,
    );
    let p = compile(&s).unwrap();
    assert!(p
        .actions
        .iter()
        .any(|a| matches!(a, PlanAction::Dnat { .. })));
    assert!(p
        .actions
        .iter()
        .any(|a| matches!(a, PlanAction::PluginStart { name } if name == "fptn")));
    assert_eq!(
        p.actions
            .iter()
            .filter(|a| matches!(a, PlanAction::DnsUpstream { .. }))
            .count(),
        2
    );
    assert_eq!(p.actions.len(), 9);
}

#[test]
fn compile_adds_one_rule_action_per_rule() {
    let mut s = base();
    s.rules
        .push(serde_json::from_str(r#"{"name":"second","out":"direct"}"#).unwrap());
    let p = compile(&s).unwrap();
    assert_eq!(
        p.actions
            .iter()
            .filter(|a| matches!(a, PlanAction::NftAddRule { .. }))
            .count(),
        2
    );
}
