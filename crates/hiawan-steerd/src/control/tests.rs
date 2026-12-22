//! Unit-тесты control-plane (§26).

use super::*;
use hiawan_core::logbuf::{LogLevel, LogRing};
use std::io::Cursor;

fn ring() -> LogRing {
    let mut r = LogRing::new(4 * hiawan_core::logbuf::LOG_SLOT_SIZE).unwrap();
    r.push(LogLevel::Error, 10, b"boom").unwrap();
    r.push(LogLevel::Info, 20, b"note").unwrap();
    r.push(LogLevel::Debug, 30, b"trace").unwrap();
    r
}

#[test]
fn parses_get_logs_with_explicit_params() {
    let req = parse_request(
        r#"{"jsonrpc":"2.0","id":1,"method":"get_logs","params":{"min_level":2,"limit":50}}"#,
    )
    .unwrap();
    assert_eq!(
        req,
        ControlRequest::GetLogs {
            min_level: 2,
            limit: 50
        }
    );
}

#[test]
fn parses_defaults_and_status() {
    let req = parse_request(r#"{"method":"get_logs"}"#).unwrap();
    assert_eq!(
        req,
        ControlRequest::GetLogs {
            min_level: DEFAULT_MIN_LEVEL,
            limit: DEFAULT_LOG_LIMIT
        }
    );
    assert_eq!(
        parse_request(r#"{"method":"status"}"#).unwrap(),
        ControlRequest::Status
    );
    assert_eq!(
        parse_request(r#"{"method":"apply"}"#).unwrap(),
        ControlRequest::Apply { spec: None }
    );
    assert_eq!(
        parse_request(r#"{"method":"apply","params":{"spec":"/etc/hiawan/spec.json"}}"#).unwrap(),
        ControlRequest::Apply {
            spec: Some("/etc/hiawan/spec.json".to_string())
        }
    );
    assert_eq!(
        parse_request(r#"{"method":"warp.up"}"#).unwrap(),
        ControlRequest::WarpUp
    );
    assert_eq!(
        parse_request(r#"{"method":"warp.down"}"#).unwrap(),
        ControlRequest::WarpDown
    );
    assert_eq!(
        parse_request(r#"{"method":"diag"}"#).unwrap(),
        ControlRequest::Extended(crate::control_ext::ExtendedRequest::Diag)
    );
    let req = parse_request(r#"{"method":"get_logs","params":{"min_level":0}}"#).unwrap();
    assert_eq!(
        req,
        ControlRequest::GetLogs {
            min_level: 0,
            limit: DEFAULT_LOG_LIMIT
        }
    );
}

#[test]
fn parses_plugin_install_with_name_whitelist() {
    let req = parse_request(r#"{"method":"plugin.install","params":{"name":"dnsd"}}"#).unwrap();
    assert_eq!(
        req,
        ControlRequest::PluginInstall {
            name: "dnsd".to_string()
        }
    );
    for body in [
        r#"{"method":"plugin.install"}"#,
        r#"{"method":"plugin.install","params":{}}"#,
        r#"{"method":"plugin.install","params":{"name":"../../evil"}}"#,
        r#"{"method":"plugin.install","params":{"name":7}}"#,
    ] {
        assert_eq!(parse_request(body), Err(ControlError::BadParams), "{body}");
    }
    let text = render_plugin_install_response(false, "подпись не совпала");
    assert!(text.contains("\"ok\":false"));
    assert!(text.contains("подпись не совпала"));
}

#[test]
fn rejects_bad_frames() {
    let big = "x".repeat(MAX_CONTROL_FRAME + 1);
    assert_eq!(parse_request(&big), Err(ControlError::TooLong(big.len())));
    assert_eq!(parse_request("not json"), Err(ControlError::BadJson));
    assert_eq!(parse_request("{}"), Err(ControlError::BadMethod));
    assert_eq!(
        parse_request(r#"{"method":"nope"}"#),
        Err(ControlError::BadMethod)
    );
    for body in [
        r#"{"method":"get_logs","params":{"min_level":9}}"#,
        r#"{"method":"get_logs","params":{"limit":0}}"#,
        r#"{"method":"get_logs","params":{"limit":1001}}"#,
    ] {
        assert_eq!(parse_request(body), Err(ControlError::BadParams));
    }
}

#[test]
fn bounded_line_read_stops_at_newline_and_limit() {
    let mut cursor = Cursor::new(b"{\"method\":\"status\"}\nextra".to_vec());
    let line = read_bounded_line(&mut cursor, 64).unwrap().unwrap();
    assert_eq!(line, r#"{"method":"status"}"#);
    assert_eq!(cursor.position(), 20);

    let mut cursor = Cursor::new(vec![b'x'; 16]);
    assert_eq!(
        read_bounded_line(&mut cursor, 5),
        Err(ControlError::TooLong(6))
    );
    // Ограничение reads: после отказа из сокета прочитано не больше limit+1 байт.
    assert_eq!(cursor.position(), 6);
}

#[test]
fn bounded_line_read_handles_eof_and_bad_utf8() {
    let mut cursor = Cursor::new(Vec::new());
    assert_eq!(read_bounded_line(&mut cursor, 8).unwrap(), None);

    let mut cursor = Cursor::new(vec![b'x'; 4]);
    assert_eq!(
        read_bounded_line(&mut cursor, 8).unwrap().as_deref(),
        Some("xxxx")
    );

    let mut cursor = Cursor::new(vec![0xff, b'\n']);
    assert_eq!(
        read_bounded_line(&mut cursor, 8),
        Err(ControlError::BadJson)
    );

    let mut cursor = Cursor::new(vec![b'x'; 8]);
    assert_eq!(
        read_bounded_line(&mut cursor, 8).unwrap().as_deref(),
        Some("xxxxxxxx")
    );
}

#[test]
fn logs_response_is_valid_json_and_filtered() {
    let r = ring();
    let text = render_logs_response(&r, 2, 10);
    let v: Value = serde_json::from_str(&text).unwrap();
    assert_eq!(v["jsonrpc"], "2.0");
    assert_eq!(v["result"]["buffered"], 3);
    // ERROR + INFO, DEBUG отфильтрован.
    assert_eq!(v["result"]["entries"].as_array().unwrap().len(), 2);
    assert_eq!(v["result"]["entries"][0]["level"], "ERROR");
    assert_eq!(v["result"]["entries"][0]["message"], "boom");
    assert_eq!(v["result"]["entries"][1]["ts_ms"], 20);

    let all = render_logs_response(&r, 9, 10); // невалидный уровень → INFO
    let v: Value = serde_json::from_str(&all).unwrap();
    assert_eq!(v["result"]["entries"].as_array().unwrap().len(), 2);
}

#[test]
fn status_and_error_responses_are_json_rpc() {
    let plugins = vec![PluginStatusView {
        name: "dnsd".into(),
        state: "running".into(),
        pid: Some(42),
        generation: 3,
        failures: 0,
        rss_kb: Some(680),
        ready: true,
    }];
    let fptn = FptnStatusView {
        phase: "connected".into(),
        tun: Some("fptn0".into()),
        ..Default::default()
    };
    let warp = WarpStatusView {
        enabled: true,
        transport: "masque".into(),
        config: "/run/hiawan/mq.json".into(),
        state: "up".into(),
        error: String::new(),
        updated_ms: 15,
    };
    let s = render_status_response(&StatusView {
        genl_ready: true,
        dns_cache_len: 7,
        metrics_listen: "127.0.0.1:9842",
        log_dropped: 2,
        generation: Some(3),
        degraded: false,
        plugins: &plugins,
        fptn: &fptn,
        warp: &warp,
    });
    let v: Value = serde_json::from_str(&s).unwrap();
    assert_eq!(v["result"]["genl_ready"], true);
    assert_eq!(v["result"]["dns_cache_entries"], 7);
    assert_eq!(v["result"]["metrics_listen"], "127.0.0.1:9842");
    assert_eq!(v["result"]["logs_dropped"], 2);
    assert_eq!(v["result"]["version"], env!("CARGO_PKG_VERSION"));
    assert_eq!(v["result"]["generation"], 3);
    assert_eq!(v["result"]["degraded"], false);
    assert_eq!(v["result"]["plugins"][0]["ready"], true);
    assert_eq!(v["result"]["fptn"]["phase"], "connected");
    assert_eq!(v["result"]["warp"]["state"], "up");
    assert_eq!(v["result"]["warp"]["transport"], "masque");
    assert!(v["result"]["warp"]["config"]
        .as_str()
        .unwrap()
        .contains("/run/"));

    let wr = render_warp_response(true, "up", "applied");
    let v: Value = serde_json::from_str(&wr).unwrap();
    assert_eq!(v["result"]["ok"], true);
    assert_eq!(v["result"]["state"], "up");

    let a = render_apply_response(true, Some(42), false, "applied");
    let v: Value = serde_json::from_str(&a).unwrap();
    assert_eq!(v["result"]["ok"], true);
    assert_eq!(v["result"]["generation"], 42);
    assert_eq!(v["result"]["degraded"], false);
    assert_eq!(v["result"]["message"], "applied");
    let a = render_apply_response(false, None, true, "bad spec");
    let v: Value = serde_json::from_str(&a).unwrap();
    assert_eq!(v["result"]["ok"], false);
    assert!(v["result"]["generation"].is_null());
    assert_eq!(v["result"]["degraded"], true);

    let e = render_error(ControlError::BadJson);
    let v: Value = serde_json::from_str(&e).unwrap();
    assert_eq!(v["error"]["code"], -32600);
    assert!(v["error"]["message"].as_str().unwrap().contains("JSON"));
}

#[test]
fn runtime_metrics_expose_process_state_without_secrets() {
    let plugins = vec![
        PluginStatusView {
            name: "dnsd\" /x".into(),
            state: "running".into(),
            pid: Some(42),
            generation: 1,
            failures: 2,
            rss_kb: None,
            ready: true,
        },
        PluginStatusView {
            name: "fptn".into(),
            state: "backoff".into(),
            pid: None,
            generation: 1,
            failures: 3,
            rss_kb: None,
            ready: false,
        },
    ];
    let fptn = FptnStatusView {
        phase: "failed".into(),
        tun: None,
        ..Default::default()
    };
    let warp = WarpStatusView {
        enabled: true,
        transport: "masque".into(),
        config: "/run/private/profile.json".into(),
        state: "up".into(),
        error: "token=SECRET".into(),
        updated_ms: 1,
    };
    let budget = RssBudgetView {
        total_bytes: 2_876_000,
        limit_bytes: 15_900_000,
        rejections: 2,
    };
    let text = render_runtime_metrics(&plugins, &fptn, &warp, &budget, 3);
    assert!(text.contains("hiawan_plugin_running{name=\"dnsd___x\"} 1"));
    assert!(text.contains("hiawan_plugin_ready{name=\"fptn\"} 0"));
    assert!(text.contains("hiawan_plugin_failures{name=\"fptn\"} 3"));
    assert!(text.contains("hiawan_fptn_running 0"));
    assert!(text.contains("hiawan_warp_enabled 1"));
    assert!(text.contains("hiawan_warp_up 1"));
    assert!(text.contains("hiawan_total_rss_bytes 2876000"));
    assert!(text.contains("hiawan_rss_budget_bytes 15900000"));
    assert!(text.contains("hiawan_rss_budget_rejections_total 2"));
    assert!(text.contains("hiawan_signature_failures_total 3"));
    assert!(text.contains("# TYPE hiawan_plugin_running gauge"));
    assert!(!text.contains("SECRET"));
    assert!(!text.contains("/run/private"));
}

#[test]
fn error_display_covers_every_variant() {
    for e in [
        ControlError::TooLong(1),
        ControlError::BadJson,
        ControlError::BadMethod,
        ControlError::BadParams,
    ] {
        assert!(!e.to_string().is_empty());
        let boxed: Box<dyn std::error::Error> = Box::new(e);
        assert!(!boxed.to_string().is_empty());
    }
}

#[test]
fn log_timestamps_are_converted_to_unix_epoch() {
    assert_eq!(wall_ts(1000, 1_700_000_000_000), 1_700_000_001_000);
    assert_eq!(wall_ts(1000, 0), 1000);
    assert_eq!(wall_ts(0, -10), 0);
    // На реальной машине смещение должно быть около текущего Unix времени.
    assert!(log_epoch_offset_ms() > 1_600_000_000_000);
}
