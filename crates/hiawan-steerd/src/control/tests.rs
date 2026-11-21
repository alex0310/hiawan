//! Unit-тесты control-plane (§26).

use super::*;
use hiawan_core::logbuf::{LogLevel, LogRing};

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
        ControlRequest::Apply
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
    let s = render_status_response(true, 7, "127.0.0.1:9842", 2);
    let v: Value = serde_json::from_str(&s).unwrap();
    assert_eq!(v["result"]["genl_ready"], true);
    assert_eq!(v["result"]["dns_cache_entries"], 7);
    assert_eq!(v["result"]["metrics_listen"], "127.0.0.1:9842");
    assert_eq!(v["result"]["logs_dropped"], 2);
    assert_eq!(v["result"]["version"], env!("CARGO_PKG_VERSION"));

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
