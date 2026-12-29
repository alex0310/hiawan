//! Тесты новых RPC: explain/awg (вынесены ради лимита 500 строк).

use super::*;

fn parse(body: &str) -> Option<ExtendedRequest> {
    let v: Value = serde_json::from_str(body).unwrap();
    parse_request(&v)
}
#[test]
fn awg_responses_render_structured_config() {
    let cfg = serde_json::json!({ "plugin": "awg", "private_key": super::REDACTED });
    let out: Value = serde_json::from_str(&render_awg_parse_response(&cfg)).unwrap();
    assert_eq!(out["result"]["ok"], true);
    assert_eq!(out["result"]["config"]["plugin"], "awg");

    let out: Value = serde_json::from_str(&render_awg_import_response("awg0", &cfg)).unwrap();
    assert_eq!(out["result"]["name"], "awg0");
    assert_eq!(out["result"]["output"]["private_key"], super::REDACTED);
}

#[test]
fn explain_alias_and_awg_methods_are_parsed() {
    // Имя RPC фиксировано: spec.explain не должно приниматься.
    assert_eq!(
        parse(r#"{"method":"spec.explain","params":{"query":"ya.ru"}}"#),
        None
    );
    assert_eq!(
        parse(r#"{"method":"explain","params":{"query":"ya.ru"}}"#),
        Some(ExtendedRequest::Explain {
            query: "ya.ru".into()
        })
    );
    assert_eq!(
        parse(r#"{"method":"awg.parse_conf","params":{"text":"[Interface]"}}"#),
        Some(ExtendedRequest::AwgParseConf {
            text: Some("[Interface]".into()),
            path: None,
        })
    );
    assert_eq!(
        parse(r#"{"method":"awg.import","params":{"name":"awg0","text":"x"}}"#),
        Some(ExtendedRequest::AwgImport {
            name: "awg0".into(),
            text: Some("x".into()),
            path: None,
            apply: false,
        })
    );
    assert_eq!(
        parse(r#"{"method":"awg.import","params":{"name":"../bad","text":"x"}}"#),
        None
    );
}

#[test]
fn awg_conf_param_and_apply_flag_are_parsed() {
    let req = parse(
        r#"{"method":"awg.import","params":{"name":"awg0","conf":"[Interface]","apply":true}}"#,
    );
    assert_eq!(
        req,
        Some(ExtendedRequest::AwgImport {
            name: "awg0".into(),
            text: Some("[Interface]".into()),
            path: None,
            apply: true,
        })
    );
    let preview = parse(r#"{"method":"awg.parse_conf","params":{"conf":"[Interface]"}}"#);
    assert_eq!(
        preview,
        Some(ExtendedRequest::AwgParseConf {
            text: Some("[Interface]".into()),
            path: None,
        })
    );
    assert_eq!(
        parse(r#"{"method":"awg.import","params":{"name":"awg0"}}"#),
        None
    );
}

#[test]
fn file_ref_secrets_are_redacted_and_restored() {
    let spec = r#"{"outputs":{"f":{"plugin":"fptn","access_token":"file:/etc/hiawan/secrets/fptn-f.token"}}}"#;
    let masked = redact_spec(spec).unwrap();
    assert!(!masked.contains("/etc/hiawan/secrets"));
    assert!(masked.contains(REDACTED));
    let restored = restore_secrets(spec, &masked).unwrap();
    assert!(restored.contains("file:/etc/hiawan/secrets/fptn-f.token"));
}

#[test]
fn zapret2_methods_are_parsed_without_parameters() {
    assert_eq!(
        parse(r#"{"method":"zapret2.install"}"#),
        Some(ExtendedRequest::Zapret2Install)
    );
    assert_eq!(
        parse(r#"{"method":"zapret2.remove"}"#),
        Some(ExtendedRequest::Zapret2Remove)
    );
    assert_eq!(
        parse(r#"{"method":"zapret2.status"}"#),
        Some(ExtendedRequest::Zapret2Status)
    );
}

#[test]
fn list_save_accepts_warp_target() {
    let v = parse(
        r#"{"method":"list.save","params":{"name":"domains","spec":"/tmp/l.txt","apply":true,"target_out":"warp"}}"#,
    );
    match v {
        Some(ExtendedRequest::ListSave { target_out, .. }) => {
            assert_eq!(target_out.as_deref(), Some("warp"));
        }
        _ => panic!("warp target must be accepted"),
    }
    assert_eq!(
        parse(
            r#"{"method":"list.save","params":{"name":"domains","spec":"/tmp/l.txt","target_out":"evil"}}"#
        ),
        Some(ExtendedRequest::ListSave {
            name: "domains".into(),
            content: None,
            path: Some("/tmp/l.txt".into()),
            apply: false,
            target_out: None,
        })
    );
}

#[test]
fn warp_profile_create_is_parsed() {
    assert_eq!(
        parse(r#"{"method":"warp.profile_create"}"#),
        Some(ExtendedRequest::WarpProfileCreate)
    );
    assert_eq!(
        parse(r#"{"method":"warp.profile_delete"}"#),
        Some(ExtendedRequest::WarpProfileDelete)
    );
}

#[test]
fn secret_refs_are_resolved_for_edit() {
    let mut v = serde_json::json!({
        "private_key": "file:/etc/hiawan/secrets/test-edit.key",
        "endpoint": "1.2.3.4:51820"
    });
    let key = "TEST_EDIT_KEY_VALUE";
    let dir = "/tmp/opencode";
    let path = format!("{dir}/test-edit.key");
    std::fs::write(&path, key).unwrap();
    v["private_key"] = format!("file:{path}").into();
    let resolver = |s: &str| {
        std::fs::read_to_string(s.strip_prefix("file:").unwrap()).map_err(|e| e.to_string())
    };
    resolve_secret_refs(&mut v, resolver).unwrap();
    assert_eq!(v["private_key"], key);
    assert_eq!(v["endpoint"], "1.2.3.4:51820");
    std::fs::remove_file(&path).unwrap();
    assert!(resolve_secret_refs(
        &mut serde_json::json!({"private_key": format!("file:{path}")}),
        resolver
    )
    .is_err());
}

#[test]
fn warp_profile_secrets_are_redacted() {
    let mut p = serde_json::json!({
        "access_token": "secret", "client_key_b64": "key",
        "server_spki_b64": "spki", "private_key": "priv",
        "token": "tok", "license": "lic", "device_id": "dev", "ipv4": "172.16.0.2"
    });
    redact_warp_profile(&mut p);
    for k in [
        "access_token",
        "client_key_b64",
        "server_spki_b64",
        "private_key",
        "token",
        "license",
    ] {
        assert_eq!(p[k], "<redacted>", "key {k} leaked");
    }
    assert_eq!(p["device_id"], "dev");
    assert_eq!(p["ipv4"], "172.16.0.2");
}

#[test]
fn warp_profile_merge_restores_redacted_secrets() {
    let old = serde_json::json!({"access_token": "real", "endpoint_host": "1.2.3.4"});
    let merged = merge_warp_profile(
        &old,
        r#"{"access_token":"<redacted>","endpoint_host":"5.6.7.8","mtu":1280}"#,
    )
    .unwrap();
    assert_eq!(merged["access_token"], "real");
    assert_eq!(merged["endpoint_host"], "5.6.7.8");
    assert_eq!(merged["mtu"], 1280);
    let replaced = merge_warp_profile(&old, r#"{"access_token":"new"}"#).unwrap();
    assert_eq!(replaced["access_token"], "new");
    assert!(merge_warp_profile(&old, "[]").is_err());
    assert!(merge_warp_profile(&old, "{bad").is_err());
}

#[test]
fn warp_config_method_is_parsed() {
    assert_eq!(
        parse(r#"{"method":"warp.config"}"#),
        Some(ExtendedRequest::WarpConfig)
    );
    assert_eq!(
        parse(r#"{"method":"warp.config_save","params":{"text":"{}"}}"#),
        Some(ExtendedRequest::WarpConfigSave { text: "{}".into() })
    );
    assert_eq!(
        parse(r#"{"method":"warp.config_edit"}"#),
        Some(ExtendedRequest::WarpConfigEdit)
    );
    assert_eq!(
        parse(r#"{"method":"awg.config_edit"}"#),
        Some(ExtendedRequest::AwgConfigEdit)
    );
}

#[test]
fn awg_control_methods_are_parsed() {
    assert_eq!(
        parse(r#"{"method":"awg.up"}"#),
        Some(ExtendedRequest::AwgUp)
    );
    assert_eq!(
        parse(r#"{"method":"awg.down"}"#),
        Some(ExtendedRequest::AwgDown)
    );
    assert_eq!(
        parse(r#"{"method":"awg.status"}"#),
        Some(ExtendedRequest::AwgStatus)
    );
}

#[test]
fn awg_delete_is_validated() {
    assert_eq!(
        parse(r#"{"method":"awg.delete","params":{"name":"awg0"}}"#),
        Some(ExtendedRequest::AwgDelete {
            name: "awg0".into()
        })
    );
    assert_eq!(
        parse(r#"{"method":"awg.delete","params":{"name":"../x"}}"#),
        None
    );
    assert_eq!(parse(r#"{"method":"awg.delete"}"#), None);
}

#[test]
fn list_save_accepts_awg_target() {
    let v = parse(
        r#"{"method":"list.save","params":{"name":"domains","spec":"/tmp/l.txt","apply":true,"target_out":"awg"}}"#,
    );
    match v {
        Some(ExtendedRequest::ListSave { target_out, .. }) => {
            assert_eq!(target_out.as_deref(), Some("awg"));
        }
        _ => panic!("awg target must be accepted"),
    }
}

#[test]
fn logs_methods_are_parsed() {
    assert_eq!(
        parse(r#"{"method":"logs.save"}"#),
        Some(ExtendedRequest::LogsSave)
    );
    assert_eq!(
        parse(r#"{"method":"logs.clear"}"#),
        Some(ExtendedRequest::LogsClear)
    );
}

#[test]
fn route_test_request_is_validated() {
    assert_eq!(
        parse(r#"{"method":"route.test","params":{"query":"adguard-vpn.com"}}"#),
        Some(ExtendedRequest::RouteTest {
            query: "adguard-vpn.com".into()
        })
    );
    assert_eq!(
        parse(r#"{"method":"route.test","params":{"query":""}}"#),
        None
    );
    assert_eq!(
        parse(r#"{"method":"route.test","params":{"query":"a b"}}"#),
        None
    );
}

#[test]
fn fptn_admin_methods_are_parsed() {
    assert_eq!(
        parse(r#"{"method":"fptn.up"}"#),
        Some(ExtendedRequest::FptnUp)
    );
    assert_eq!(
        parse(r#"{"method":"fptn.down"}"#),
        Some(ExtendedRequest::FptnDown)
    );
    assert_eq!(
        parse(r#"{"method":"fptn.install"}"#),
        Some(ExtendedRequest::FptnInstall)
    );
    assert_eq!(
        parse(r#"{"method":"fptn.remove"}"#),
        Some(ExtendedRequest::FptnRemove)
    );
    assert_eq!(
        parse(r#"{"method":"fptn.pkg_status"}"#),
        Some(ExtendedRequest::FptnPkgStatus)
    );
    assert_eq!(
        parse(r#"{"method":"warp.install"}"#),
        Some(ExtendedRequest::WarpInstall)
    );
    assert_eq!(
        parse(r#"{"method":"warp.remove"}"#),
        Some(ExtendedRequest::WarpRemove)
    );
    assert_eq!(
        parse(r#"{"method":"warp.pkg_status"}"#),
        Some(ExtendedRequest::WarpPkgStatus)
    );
    assert_eq!(
        parse(r#"{"method":"warp.profile_status"}"#),
        Some(ExtendedRequest::WarpProfileStatus)
    );
    assert_eq!(
        parse(r#"{"method":"awg.install"}"#),
        Some(ExtendedRequest::AwgInstall)
    );
    assert_eq!(
        parse(r#"{"method":"awg.remove"}"#),
        Some(ExtendedRequest::AwgRemove)
    );
    assert_eq!(
        parse(r#"{"method":"awg.pkg_status"}"#),
        Some(ExtendedRequest::AwgPkgStatus)
    );
    assert_eq!(
        parse(
            r#"{"method":"fptn.check_network","params":{"sni":"google.com","bypass_method":"obfuscation","preferred_server":"Turkey-1","timeout_ms":5000}}"#
        ),
        Some(ExtendedRequest::FptnCheckNet {
            sni: "google.com".into(),
            bypass_method: "obfuscation".into(),
            preferred_server: "Turkey-1".into(),
            timeout_ms: 5000,
        })
    );
    // Параметры необязательны: эталонные значения задаёт сам плагин.
    assert_eq!(
        parse(r#"{"method":"fptn.check_network"}"#),
        Some(ExtendedRequest::FptnCheckNet {
            sni: String::new(),
            bypass_method: String::new(),
            preferred_server: String::new(),
            timeout_ms: 8000,
        })
    );
    assert_eq!(
        parse(r#"{"method":"fptn.token_delete","params":{"name":"fptn0"}}"#),
        Some(ExtendedRequest::FptnTokenDelete {
            name: "fptn0".into()
        })
    );
    // Имя выхода с путём и неизвестный fptn-метод отвергаются.
    assert_eq!(
        parse(r#"{"method":"fptn.token_delete","params":{"name":"../x"}}"#),
        None
    );
    assert_eq!(parse(r#"{"method":"fptn.unknown"}"#), None);
}

#[test]
fn dns_test_parses_index_only() {
    let v = parse(r#"{"method":"dns.test","params":{"index":2}}"#);
    match v {
        Some(ExtendedRequest::DnsTest { index, address }) => {
            assert_eq!(index, 2);
            assert_eq!(address.as_deref(), None);
        }
        _ => panic!("dns.test index must be parsed"),
    }
    match parse(
        r#"{"method":"dns.test","params":{"index":1,"address":"https://dns.google/dns-query"}}"#,
    ) {
        Some(ExtendedRequest::DnsTest { index, address }) => {
            assert_eq!(index, 1);
            assert_eq!(address.as_deref(), Some("https://dns.google/dns-query"));
        }
        _ => panic!("address must be accepted"),
    }
    assert_eq!(
        parse(r#"{"method":"dns.test","params":{"address":"http://evil"}}"#),
        None
    );
}

#[test]
fn zapret2_list_methods_are_parsed() {
    assert_eq!(
        parse(r#"{"method":"zapret2.list_files"}"#),
        Some(ExtendedRequest::Zapret2ListFiles)
    );
    assert_eq!(
        parse(r#"{"method":"zapret2.list_get","params":{"name":"zapret_hosts_youtube.txt"}}"#),
        Some(ExtendedRequest::Zapret2ListGet {
            name: "zapret_hosts_youtube.txt".into()
        })
    );
    assert_eq!(
        parse(
            r#"{"method":"zapret2.list_save","params":{"name":"zapret_hosts_youtube.txt","text":"youtube.com"}}"#
        ),
        Some(ExtendedRequest::Zapret2ListSave {
            name: "zapret_hosts_youtube.txt".into(),
            text: "youtube.com".into()
        })
    );
}

#[test]
fn zapret_autolists_methods_are_parsed() {
    assert_eq!(
        parse(r#"{"method":"zapret2.autolists_get"}"#),
        Some(ExtendedRequest::ZapretAutoGet)
    );
    assert_eq!(
        parse(r#"{"method":"zapret2.autolists_set","params":{"enabled":true}}"#),
        Some(ExtendedRequest::ZapretAutoSet { enabled: true })
    );
    assert_eq!(
        parse(r#"{"method":"zapret2.autolists_remove","params":{"name":"zapret_auto_youtube"}}"#),
        Some(ExtendedRequest::ZapretAutoRemove {
            name: "zapret_auto_youtube".into()
        })
    );
}

#[test]
fn list_exists_is_parsed_with_valid_name() {
    assert_eq!(
        parse(r#"{"method":"list.exists","params":{"name":"youtube"}}"#),
        Some(ExtendedRequest::ListExists {
            name: "youtube".into()
        })
    );
    assert_eq!(
        parse(r#"{"method":"list.exists","params":{"name":"../evil"}}"#),
        None
    );
}
