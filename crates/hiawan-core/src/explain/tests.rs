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
