use super::*;
use hiawan_core::explain;
use hiawan_core::logbuf::{LogLevel, LogRing};
use std::collections::BTreeSet;

fn ring_with_events() -> LogRing {
    let mut r = LogRing::new(8 * hiawan_core::logbuf::LOG_SLOT_SIZE).unwrap();
    r.push(LogLevel::Info, 1, b"ordinary message").unwrap();
    r.push(LogLevel::Warn, 2, b"event:apply.failed: bad key")
        .unwrap();
    r.push(LogLevel::Info, 3, b"event:spec.reloaded: ok")
        .unwrap();
    r
}

fn parse(body: &str) -> Option<ExtendedRequest> {
    parse_request(&serde_json::from_str(body).unwrap())
}

#[test]
fn parses_all_documented_methods() {
    assert_eq!(
        parse(r#"{"method":"apply.dryRun"}"#),
        Some(ExtendedRequest::ApplyDryRun { spec: None })
    );
    assert_eq!(
        parse(r#"{"method":"apply.dryRun","params":{"spec":"/tmp/s.json"}}"#),
        Some(ExtendedRequest::ApplyDryRun {
            spec: Some("/tmp/s.json".into())
        })
    );
    assert_eq!(parse(r#"{"method":"diag"}"#), Some(ExtendedRequest::Diag));
    assert_eq!(
        parse(r#"{"method":"explain","params":{"query":" example.com "}}"#),
        Some(ExtendedRequest::Explain {
            query: "example.com".into()
        })
    );
    assert_eq!(
        parse(r#"{"method":"plugin.list"}"#),
        Some(ExtendedRequest::PluginList)
    );
    assert_eq!(
        parse(r#"{"method":"plugin.remove","params":{"name":"dnsd"}}"#),
        Some(ExtendedRequest::PluginRemove {
            name: "dnsd".into()
        })
    );
    assert_eq!(
        parse(r#"{"method":"metrics"}"#),
        Some(ExtendedRequest::Metrics)
    );
    assert_eq!(
        parse(r#"{"method":"snapshot.save"}"#),
        Some(ExtendedRequest::SnapshotSave)
    );
    assert_eq!(
        parse(r#"{"method":"snapshot.restore"}"#),
        Some(ExtendedRequest::SnapshotRestore { name: None })
    );
    assert_eq!(
        parse(r#"{"method":"rollback"}"#),
        Some(ExtendedRequest::Rollback)
    );
    assert_eq!(
        parse(r#"{"method":"shutdown"}"#),
        Some(ExtendedRequest::Shutdown)
    );
    assert_eq!(
        parse(r#"{"method":"events","params":{"limit":7}}"#),
        Some(ExtendedRequest::Events { limit: 7 })
    );
}

#[test]
fn rejects_bad_params_without_falling_through() {
    assert_eq!(parse(r#"{"method":"explain"}"#), None);
    assert_eq!(parse(r#"{"method":"explain","params":{"query":""}}"#), None);
    assert_eq!(
        parse(r#"{"method":"plugin.remove","params":{"name":"../evil"}}"#),
        None
    );
    assert_eq!(parse(r#"{"method":"events","params":{"limit":0}}"#), None);
    assert_eq!(parse(r#"{"method":"unknown"}"#), None);
    assert_eq!(
        parse(r#"{"method":"apply.dryRun","params":{"spec":"../evil"}}"#),
        Some(ExtendedRequest::ApplyDryRun { spec: None })
    );
}

/// §13/§14: `diag` не должен раскрывать данные хоста/сети. Проверяем точный
/// whitelist полей и отсутствие следов /etc/passwd, DHCP, device-tree и HTTP.
#[test]
fn diag_response_exposes_only_whitelisted_fields() {
    let view = DiagView {
        spec_path: "/etc/hiawan/spec.json",
        spec_exists: true,
        genl_ready: true,
        plugins_managed: 0,
        degraded: false,
        coexistence_conflict: false,
    };
    let text = render_diag_response(&view);
    let obj: serde_json::Value = serde_json::from_str(&text).unwrap();
    let keys: BTreeSet<&str> = obj["result"]
        .as_object()
        .unwrap()
        .keys()
        .map(String::as_str)
        .collect();
    let expected: BTreeSet<&str> = [
        "version",
        "spec_path",
        "spec_exists",
        "genl_ready",
        "plugins_managed",
        "degraded",
        "coexistence_conflict",
    ]
    .into_iter()
    .collect();
    assert_eq!(keys, expected);
    assert_eq!(obj["result"]["coexistence_conflict"], false);
    for forbidden in [
        "passwd",
        "leases",
        "board_name",
        "device-tree",
        "http",
        "connect",
    ] {
        assert!(!text.contains(forbidden), "diag утечка: {forbidden}");
    }
}

#[test]
fn list_paths_are_validated() {
    assert!(list_path_is_safe("lists/work.dom"));
    assert!(list_path_is_safe("./work.dom"));
    assert!(list_path_is_safe("/etc/hiawan/lists/domains.txt"));
    assert!(list_path_is_safe(
        "/opt/zapret2/ipset/zapret_hosts_youtube.txt"
    ));
    assert!(!list_path_is_safe(""));
    assert!(!list_path_is_safe("/etc/passwd"));
    assert!(!list_path_is_safe("../work.dom"));
    assert!(!list_path_is_safe("a/../../b"));
}

#[test]
fn renders_diag_explain_and_operation() {
    let diag = DiagView {
        spec_path: "/etc/hiawan/spec.json",
        spec_exists: true,
        genl_ready: false,
        plugins_managed: 2,
        degraded: false,
        coexistence_conflict: false,
    };
    let out: Value = serde_json::from_str(&render_diag_response(&diag)).unwrap();
    assert_eq!(out["result"]["plugins_managed"], 2);
    assert_eq!(out["result"]["spec_exists"], true);

    let text = r#"{"version":2,"lan":{"devices":["br-lan"]},"outputs":{"direct":{"kind":"direct"}},"rules":[{"name":"all","out":"direct"}]}"#;
    let e = explain::explain(text, "1.1.1.1").unwrap();
    let out: Value = serde_json::from_str(&render_explain_response("1.1.1.1", &e)).unwrap();
    assert_eq!(out["result"]["rule"], "all");
    assert_eq!(out["result"]["output"], "direct");
    assert_eq!(out["result"]["target_out"], "direct");
    assert_eq!(out["result"]["query"], "1.1.1.1");
    assert_eq!(out["result"]["route_id"], 0);

    let out: Value = serde_json::from_str(&render_operation_response(true, "ok")).unwrap();
    assert_eq!(out["result"]["ok"], true);
}

#[test]
fn renders_plugin_list_dry_run_and_events() {
    let plugins = vec![PluginStatusView {
        name: "dnsd".into(),
        state: "running".into(),
        pid: Some(12),
        generation: 1,
        failures: 0,
        rss_kb: Some(700),
        ready: true,
    }];
    let out: Value = serde_json::from_str(&render_plugin_list_response(&plugins)).unwrap();
    assert_eq!(out["result"]["plugins"][0]["name"], "dnsd");

    let out: Value = serde_json::from_str(&render_dry_run_response(
        true,
        Some(3),
        &["dnsd".to_string()],
        17,
        "dry-run ok",
    ))
    .unwrap();
    assert_eq!(out["result"]["rules"], 17);
    assert_eq!(out["result"]["plugins"][0], "dnsd");

    let events = ring_events(&ring_with_events(), 8);
    assert_eq!(events.len(), 2);
    assert_eq!(event_kind(&events[0]), Some("apply.failed"));
    assert_eq!(event_kind(&events[1]), Some("spec.reloaded"));
    assert_eq!(event_kind("ordinary"), None);
    let out: Value = serde_json::from_str(&render_events_response(&events)).unwrap();
    assert_eq!(out["result"]["events"].as_array().unwrap().len(), 2);
    assert_eq!(snapshot_path(), SNAPSHOT_PATH);
}

#[test]
fn parses_spec_methods_with_text_or_path() {
    assert_eq!(
        parse(r#"{"method":"spec.validate","params":{"text":"{\"version\":2}"}}"#),
        Some(ExtendedRequest::SpecValidate {
            text: Some("{\"version\":2}".into()),
            path: None,
        })
    );
    assert_eq!(
        parse(r#"{"method":"spec.set","params":{"spec":"/run/hiawan/spec.luci.json"}}"#),
        Some(ExtendedRequest::SpecSet {
            text: None,
            path: Some("/run/hiawan/spec.luci.json".into()),
        })
    );
    assert_eq!(
        parse(r#"{"method":"spec.get"}"#),
        Some(ExtendedRequest::SpecGet)
    );
    assert_eq!(
        parse(r#"{"method":"spec.schema"}"#),
        Some(ExtendedRequest::SpecSchema)
    );
    assert_eq!(parse(r#"{"method":"spec.set"}"#), None);
    assert_eq!(
        parse(r#"{"method":"spec.set","params":{"spec":"../x"}}"#),
        None
    );
}

#[test]
fn redaction_and_secret_restore_are_roundtrip() {
    let spec = r#"{"version":2,"outputs":{"p":{"kind":"plugin","plugin":"fptn","access_token":"SECRET","sni":"google.com"}},"dns":{"servers":[]},"arrays":[{"private_key":"KEY"}]}"#;
    let redacted = super::redact_spec(spec).unwrap();
    assert!(redacted.contains(super::REDACTED));
    assert!(!redacted.contains("SECRET"));
    assert!(!redacted.contains("KEY"));
    assert!(redacted.contains("google.com"));

    let restored = super::restore_secrets(spec, &redacted).unwrap();
    assert!(restored.contains("SECRET"));
    assert!(restored.contains("KEY"));

    // Новый секрет не подменяется старым.
    let changed = redacted.replace(super::REDACTED, "NEW");
    let restored = super::restore_secrets(spec, &changed).unwrap();
    assert!(restored.contains("NEW"));
    assert!(super::redact_spec("not json").is_err());
    assert!(super::restore_secrets(spec, "not json").is_err());
}

#[test]
fn spec_responses_have_documented_shape() {
    let get = serde_json::from_str::<serde_json::Value>(&super::render_spec_get_response(
        "/etc/hiawan/spec.json",
        "{}",
    ))
    .unwrap();
    assert_eq!(get["result"]["redacted"], true);
    assert_eq!(get["result"]["placeholder"], super::REDACTED);

    let schema =
        serde_json::from_str::<serde_json::Value>(&super::render_spec_schema_response()).unwrap();
    assert_eq!(
        schema["result"]["schema"]["properties"]["version"]["const"],
        2
    );

    let ok = serde_json::from_str::<serde_json::Value>(&super::render_spec_validate_response(
        true, "ok",
    ))
    .unwrap();
    assert_eq!(ok["result"]["ok"], true);
}

#[test]
fn secret_marker_and_snapshot_names_are_checked() {
    assert_eq!(super::REDACTED, "***REDACTED***");
    assert!(super::is_redacted(super::REDACTED));
    assert!(super::is_redacted(super::LEGACY_REDACTED));
    assert!(!super::is_redacted("real-secret"));
    assert!(super::snapshot_name_is_safe("snapshot-1732506547000.json"));
    assert!(super::snapshot_name_is_safe("snap_v1-2.json"));
    assert!(!super::snapshot_name_is_safe(""));
    assert!(!super::snapshot_name_is_safe("../etc/passwd"));
    assert!(!super::snapshot_name_is_safe("a/b"));
    assert!(!super::snapshot_name_is_safe("x..y"));
    assert!(!super::snapshot_name_is_safe(&"x".repeat(65)));
}

#[test]
fn new_rpc_methods_are_parsed_and_rendered() {
    assert_eq!(
        parse(r#"{"method":"spec.apply","params":{"text":"{}"}}"#),
        Some(ExtendedRequest::SpecApply {
            text: Some("{}".into()),
            path: None,
        })
    );
    assert_eq!(
        parse(r#"{"method":"snapshot.list"}"#),
        Some(ExtendedRequest::SnapshotList)
    );
    assert_eq!(
        parse(r#"{"method":"snapshot.restore","params":{"name":"snapshot-1.json"}}"#),
        Some(ExtendedRequest::SnapshotRestore {
            name: Some("snapshot-1.json".into())
        })
    );
    let list = serde_json::from_str::<serde_json::Value>(&super::render_snapshot_list_response(&[
        "snapshot-1.json".into(),
    ]))
    .unwrap();
    assert_eq!(list["result"]["snapshots"][0], "snapshot-1.json");
}

#[test]
fn both_redaction_markers_restore_the_original_secret() {
    let old = r#"{"outputs":{"p":{"access_token":"SECRET","private_key":"KEY","sni":"x"}}}"#;
    for marker in [super::REDACTED, super::LEGACY_REDACTED] {
        let masked = format!(
            r#"{{"outputs":{{"p":{{"access_token":"{marker}","private_key":"{marker}","sni":"x"}}}}}}"#
        );
        let merged = super::restore_secrets(old, &masked).unwrap();
        assert!(merged.contains("SECRET"));
        assert!(merged.contains("KEY"));
    }
    let new_secret = super::restore_secrets(
        old,
        r#"{"outputs":{"p":{"access_token":"NEW","private_key":"***REDACTED***","sni":"x"}}}"#,
    )
    .unwrap();
    assert!(new_secret.contains("NEW"));
    assert!(new_secret.contains("KEY"));
}

#[test]
fn list_rpc_methods_are_parsed_and_rendered() {
    assert_eq!(
        parse(r#"{"method":"list.get","params":{"name":"ai"}}"#),
        Some(ExtendedRequest::ListGet { name: "ai".into() })
    );
    assert_eq!(
        parse(
            r#"{"method":"list.save","params":{"name":"ai","content":"a.example","apply":true}}"#
        ),
        Some(ExtendedRequest::ListSave {
            name: "ai".into(),
            content: Some("a.example".into()),
            path: None,
            apply: true,
            target_out: None,
        })
    );
    assert_eq!(
        parse(
            r#"{"method":"list.fetch_url","params":{"url":"https://github.com/itdoginfo/allow-domains/blob/main/Services/youtube.lst"}}"#
        ),
        Some(ExtendedRequest::ListFetchUrl {
            url: "https://github.com/itdoginfo/allow-domains/blob/main/Services/youtube.lst".into()
        })
    );
    assert_eq!(
        parse(r#"{"method":"list.get","params":{"name":"../etc/passwd"}}"#),
        None
    );
    assert_eq!(
        parse(r#"{"method":"list.get","params":{"name":"a/b"}}"#),
        None
    );
    assert_eq!(
        parse(r#"{"method":"list.fetch_url","params":{"url":"ftp://x"}}"#),
        None
    );

    let got = serde_json::from_str::<serde_json::Value>(&super::render_list_get_response(
        "/etc/hiawan/lists/ai.txt",
        "a.example\n",
        1,
    ))
    .unwrap();
    assert_eq!(got["result"]["name"], "ai");
    assert_eq!(got["result"]["domain_count"], 1);

    let fetched = serde_json::from_str::<serde_json::Value>(&super::render_list_fetch_response(
        "https://raw.githubusercontent.com/itdoginfo/allow-domains/main/Services/youtube.lst",
        "youtube.com\n",
        1,
    ))
    .unwrap();
    assert_eq!(fetched["result"]["domain_count"], 1);
    assert!(fetched["result"]["resolved_url"]
        .as_str()
        .unwrap()
        .contains("raw.githubusercontent.com"));
}

#[test]
fn list_delete_and_path_based_save_are_parsed() {
    assert_eq!(
        parse(r#"{"method":"list.delete","params":{"name":"domains"}}"#),
        Some(ExtendedRequest::ListDelete {
            name: "domains".into()
        })
    );
    assert_eq!(
        parse(r#"{"method":"list.delete","params":{"name":"../x"}}"#),
        None
    );
    assert_eq!(
        parse(
            r#"{"method":"list.save","params":{"name":"domains","spec":"/run/hiawan/spec.luci.list.txt","apply":false}}"#
        ),
        Some(ExtendedRequest::ListSave {
            name: "domains".into(),
            content: None,
            path: Some("/run/hiawan/spec.luci.list.txt".into()),
            apply: false,
            target_out: None,
        })
    );
    assert_eq!(
        parse(r#"{"method":"list.save","params":{"name":"domains"}}"#),
        None
    );
}

#[test]
fn targets_and_route_binding_are_parsed() {
    assert_eq!(
        parse(r#"{"method":"targets.list"}"#),
        Some(ExtendedRequest::TargetsList)
    );
    assert_eq!(
        parse(
            r#"{"method":"list.save","params":{"name":"youtube","content":"youtube.com","target_out":"zapret2"}}"#
        ),
        Some(ExtendedRequest::ListSave {
            name: "youtube".into(),
            content: Some("youtube.com".into()),
            path: None,
            apply: false,
            target_out: Some("zapret2".into()),
        })
    );
    assert_eq!(
        parse(
            r#"{"method":"list.save","params":{"name":"youtube","content":"youtube.com","target_out":"evil"}}"#
        ),
        Some(ExtendedRequest::ListSave {
            name: "youtube".into(),
            content: Some("youtube.com".into()),
            path: None,
            apply: false,
            target_out: None,
        })
    );
    let out = serde_json::from_str::<serde_json::Value>(&super::render_targets_response(
        &serde_json::json!({"fptn":{"installed":true}}),
    ))
    .unwrap();
    assert_eq!(
        out["result"]["available_targets"]["fptn"]["installed"],
        true
    );
}
