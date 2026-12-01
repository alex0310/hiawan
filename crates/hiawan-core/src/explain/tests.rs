use super::*;

const SPEC: &str = r#"{
  "version": 2,
  "lan": { "devices": ["br-lan"] },
  "lists": { "example": { "domains_file": "example.dom" } },
  "outputs": {
    "direct": { "kind": "direct" },
    "tun": { "kind": "plugin", "plugin": "fptn", "access_token": "fptn:test" }
  },
  "rules": [
    { "name": "first", "to": "example", "out": "direct", "family": "both" },
    { "name": "all", "out": "tun" }
  ]
}"#;

#[test]
fn first_match_wins() {
    let e = explain(SPEC, "example").unwrap();
    assert_eq!(e.rule.as_deref(), Some("first"));
    assert_eq!(e.output, "direct");
    assert!(e.reason.contains("first"));

    let e = explain(SPEC, "other").unwrap();
    assert_eq!(e.rule.as_deref(), Some("all"));
    assert_eq!(e.output, "tun");
}

#[test]
fn suffix_domain_and_family_filter() {
    assert!(to_matches(&[".example.com"], "www.example.com"));
    assert!(!to_matches(&[".example.com"], "example.org"));

    let text = SPEC.replace(r#""family": "both""#, r#""family": "4""#);
    let e = explain(&text, "example").unwrap();
    assert_eq!(e.rule.as_deref(), Some("first"));
    // IPv6 не проходит через правило family=4, значит побеждает "all".
    let e = explain(&text, "2001:db8::1").unwrap();
    assert_eq!(e.rule.as_deref(), Some("all"));
}

#[test]
fn invalid_inputs_are_rejected() {
    assert_eq!(explain(SPEC, "  ").unwrap_err(), ExplainError::EmptyQuery);
    assert!(matches!(
        explain("{\"version\":2,\"bogus\":1}", "x"),
        Err(ExplainError::BadSpec(_))
    ));
    let err = ExplainError::EmptyQuery.to_string();
    assert!(err.contains("пустой"));
    let err = ExplainError::BadSpec("oops".into()).to_string();
    assert!(err.contains("oops"));
}

#[test]
fn no_rules_means_default() {
    let text =
        r#"{"version":2,"lan":{"devices":["br-lan"]},"outputs":{"direct":{"kind":"direct"}}}"#;
    let e = explain(text, "1.1.1.1").unwrap();
    assert_eq!(e.rule, None);
    assert_eq!(e.output, "default");
    assert!(e.reason.contains("по умолчанию"));
}

#[test]
fn external_lists_and_cidrs_are_matched() {
    let parsed = parse_list_text("# comment\n EXAMPLE.COM. \n10.0.0.0/8\n\n");
    assert_eq!(
        parsed,
        vec!["example.com".to_string(), "10.0.0.0/8".to_string()]
    );
    assert!(entry_matches("example.com", "www.example.com"));
    assert!(entry_matches("10.0.0.0/8", "10.1.2.3"));
    assert!(!entry_matches("10.0.0.0/8", "11.1.2.3"));
    assert!(parse_cidr_v4("10.0.0.0/33").is_none());
    assert!(parse_cidr_v4("bad").is_none());

    let mut lists = alloc::collections::BTreeMap::new();
    lists.insert("example".to_string(), parsed);
    let e = explain_with_lists(SPEC, "www.example.com", &lists).unwrap();
    assert_eq!(e.rule.as_deref(), Some("first"));
    let e = explain_with_lists(SPEC, "10.1.2.3", &lists).unwrap();
    assert_eq!(e.rule.as_deref(), Some("first"));
    let e = explain_with_lists(SPEC, "other.test", &lists).unwrap();
    assert_eq!(e.rule.as_deref(), Some("all"));
    assert_eq!(
        explain_with_lists(SPEC, "", &lists).unwrap_err(),
        ExplainError::EmptyQuery
    );
}

#[test]
fn hint_supplies_route_mark_and_matched_list() {
    let mut lists = alloc::collections::BTreeMap::new();
    lists.insert(
        "example".to_string(),
        parse_list_text("youtube.com\n10.0.0.0/8"),
    );
    let hint = super::RouteHint {
        route_id: 0,
        desync_mark: 0x4000_0000,
        cached_domain: None,
    };
    let e = explain_with_hint(SPEC, "www.youtube.com", &lists, &hint).unwrap();
    assert_eq!(e.rule.as_deref(), Some("first"));
    assert_eq!(e.list.as_deref(), Some("example"));
    assert_eq!(e.output, "direct");
    assert_eq!(e.route_id, 0);
    assert_eq!(e.table, None);
    assert_eq!(e.desync_mark, 0x4000_0000);
    let mark = u32::from_str_radix(e.ctmark.trim_start_matches("0x"), 16).unwrap();
    assert_ne!(mark & 0x4000_0000, 0);
    assert!(e.zapret2_desync);

    let hint = super::RouteHint {
        route_id: 1,
        ..Default::default()
    };
    let e = explain_with_hint(SPEC, "other.test", &lists, &hint).unwrap();
    assert_eq!(e.output, "tun");
    assert_eq!(e.table, Some(101));
    assert!(!hint.zapret2_desync());
}

#[test]
fn verdict_fields_for_masque_fptn_and_direct() {
    let hint = super::RouteHint {
        route_id: 2,
        desync_mark: 0,
        cached_domain: None,
    };
    let e = explain_with_hint(SPEC, "ya.ru", &alloc::collections::BTreeMap::new(), &hint).unwrap();
    assert!(e.route_id >= 1);
    assert_eq!(e.table, Some(102)); // 100 + route_id
    assert_eq!(e.ctmark.len(), 10);
    assert!(!e.zapret2_desync);

    let direct = explain(SPEC, "ya.ru").unwrap();
    assert_eq!(direct.route_id, 0);
    assert_eq!(direct.table, None);
    assert_eq!(direct.ctmark, "0x10000000");
}
