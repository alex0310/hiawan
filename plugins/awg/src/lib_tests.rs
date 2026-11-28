use super::*;
use hiawan_plugin_sdk::json::{self, JVal};

fn tmp(name: &str) -> PathBuf {
    let p = std::env::temp_dir().join(format!("hiawan-awg-cfg-{name}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&p);
    std::fs::create_dir_all(&p).unwrap();
    p
}

#[test]
fn encode_covers_all_json_variants() {
    assert_eq!(encode(&JVal::Null), "null");
    assert_eq!(encode(&JVal::Bool(true)), "true");
    assert_eq!(encode(&JVal::Num(-3)), "-3");
    assert_eq!(encode(&JVal::Str("a\"b".into())), "\"a\\\"b\"");
    assert_eq!(
        encode(&JVal::Arr(vec![JVal::Num(1), JVal::Null])),
        "[1,null]"
    );
    let obj = json::parse(r#"{"a":1,"b":[true,"x"]}"#).unwrap();
    assert_eq!(encode(&obj), r#"{"a":1,"b":[true,"x"]}"#);
}

#[test]
fn bootstrap_reads_config_or_wrapper() {
    let dir = tmp("bootstrap");
    let plain = dir.join("plain.json");
    let wrapped = dir.join("wrapped.json");
    let bad = dir.join("bad.json");
    let cfg = crate::config::config_tests::base();
    std::fs::write(&plain, &cfg).unwrap();
    std::fs::write(&wrapped, format!(r#"{{"config":{cfg}}}"#)).unwrap();
    std::fs::write(&bad, "not json").unwrap();

    let p = read_bootstrap_config(&plain).unwrap();
    assert!(p.contains("\"iface\":\"awg0\""));
    let p = read_bootstrap_config(&wrapped).unwrap();
    assert!(p.contains("\"iface\":\"awg0\""));
    assert!(read_bootstrap_config(&bad).is_none());
    assert!(read_bootstrap_config(&dir.join("missing.json")).is_none());
    let unrelated = dir.join("unrelated.json");
    std::fs::write(&unrelated, r#"{"foo":1}"#).unwrap();
    assert!(read_bootstrap_config(&unrelated).is_none());
}

#[test]
fn bootstrap_request_supports_up_and_down() {
    let dir = tmp("request");
    let cfg = crate::config::config_tests::base();

    let up = dir.join("up.json");
    std::fs::write(&up, &cfg).unwrap();
    let request = read_bootstrap_request(&up).unwrap();
    assert!(request.contains("\"method\":\"awg.up\""));
    assert!(request.contains("\"iface\":\"awg0\""));

    let down = dir.join("down.json");
    std::fs::write(&down, r#"{"down":"awg0"}"#).unwrap();
    let request = read_bootstrap_request(&down).unwrap();
    assert!(request.contains("\"method\":\"awg.down\""));
    assert!(request.contains("\"iface\":\"awg0\""));

    let bad = dir.join("bad.json");
    std::fs::write(&bad, "not json").unwrap();
    assert!(read_bootstrap_request(&bad).is_none());
    assert!(read_bootstrap_request(&dir.join("missing.json")).is_none());
}

#[test]
fn run_returns_error_without_environment() {
    for key in [
        "HIAWAN_CTL_SOCK",
        "HIAWAN_DNS_SOCK",
        "HIAWAN_PLUGIN_SOCK",
        "HIAWAN_PLUGIN_NAME",
    ] {
        std::env::remove_var(key);
    }
    assert_eq!(run(), 1);
}

#[test]
fn run_with_serves_and_stops_on_injected_shutdown() {
    let dir = tmp("run");
    let sock = dir.join("awg.sock");
    let env = PluginEnv {
        ctl_sock: dir.join("ctl.sock").to_string_lossy().into_owned(),
        dns_sock: dir.join("dns.sock").to_string_lossy().into_owned(),
        plugin_sock: sock.to_string_lossy().into_owned(),
        plugin_name: "awg".to_string(),
    };
    run_with(&env, &dir, &|| true).unwrap();
    assert!(!sock.exists()); // serve_with снимает ready-маркер и закрывает сокет
    let _ = std::fs::remove_dir_all(dir);
}
