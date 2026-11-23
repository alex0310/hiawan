//! Spec-patching tests with injected resolution/probing (no network traffic).

use super::*;
use serde_json::json;
use std::fs;
use std::path::PathBuf;
use std::time::{SystemTime, UNIX_EPOCH};

const ORIGIN: &str = "https://dns.example/dns-query";

fn tmp(name: &str) -> PathBuf {
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    std::env::temp_dir().join(format!("hiawan-ctl-injected-{name}-{nanos}.json"))
}

fn mock_resolve(
    _host: &str,
    _port: u16,
    _bootstrap: Option<IpAddr>,
    filter: FamilyFilter,
) -> Result<Vec<IpAddr>, String> {
    let ips = ["1.2.3.4", "5.6.7.8"]
        .into_iter()
        .map(|s| s.parse().unwrap())
        .filter(|ip| filter.allows(*ip))
        .collect();
    Ok(ips)
}

fn mock_probe_ok(
    _spec: &UpstreamSpec,
    ip: IpAddr,
    _timeout: Duration,
) -> Result<probe::ProbeOk, probe::ProbeErr> {
    Ok(probe::ProbeOk { ip, rtt_ms: 5 })
}

fn mock_probe_mixed(
    _spec: &UpstreamSpec,
    ip: IpAddr,
    _timeout: Duration,
) -> Result<probe::ProbeOk, probe::ProbeErr> {
    if ip.to_string() == "5.6.7.8" {
        Err(probe::ProbeErr {
            ip,
            stage: "dns",
            detail: "synthetic failure".into(),
        })
    } else {
        Ok(probe::ProbeOk { ip, rtt_ms: 7 })
    }
}

#[test]
fn add_to_spec_with_injected_pipeline_records_probes() {
    let p = tmp("add");
    fs::write(&p, r#"{"version":2,"rules":[]}"#).unwrap();

    let out = add_to_spec_with(
        &p,
        ORIGIN,
        &AddOptions::default(),
        mock_resolve,
        mock_probe_mixed,
    )
    .unwrap();
    assert_eq!(out["ok"], true);
    assert_eq!(out["changed"], true);
    assert_eq!(out["added"].as_array().unwrap().len(), 1);
    let errors = out["probe_errors"].as_array().unwrap();
    assert_eq!(errors.len(), 1);
    assert_eq!(errors[0]["ip"], "5.6.7.8");
    assert_eq!(errors[0]["detail"], "synthetic failure");

    let root: Value = serde_json::from_str(&fs::read_to_string(&p).unwrap()).unwrap();
    let servers = root["dns"]["servers"].as_array().unwrap();
    assert_eq!(servers.len(), 1);
    assert_eq!(servers[0]["address"], "1.2.3.4");
    assert_eq!(servers[0]["origin_url"], ORIGIN);
    let _ = fs::remove_file(&p);
}

#[test]
fn refresh_spec_with_injected_pipeline_updates_origin_group() {
    let p = tmp("refresh");
    let initial = json!({
        "version": 2,
        "dns": {
            "fakeip": "198.18.0.0/15",
            "cache": true,
            "servers": [
                {"protocol":"doh","address":"9.9.9.9","port":443,"sni":"dns.example","path":"/dns-query","detour":"wg0","origin_url":ORIGIN},
                {"protocol":"doh","address":"8.8.8.8","port":443,"sni":"other.example","path":"/dns-query"}
            ]
        }
    });
    fs::write(&p, initial.to_string()).unwrap();

    let out =
        refresh_spec_with(&p, &RefreshOptions::default(), mock_resolve, mock_probe_ok).unwrap();
    assert_eq!(out["ok"], true);
    assert_eq!(out["changed"], true);
    let results = out["results"].as_array().unwrap();
    assert_eq!(results.len(), 1);
    assert_eq!(results[0]["ips"].as_array().unwrap().len(), 2);

    let root: Value = serde_json::from_str(&fs::read_to_string(&p).unwrap()).unwrap();
    let servers = root["dns"]["servers"].as_array().unwrap();
    assert_eq!(servers.len(), 3);
    assert_eq!(
        servers
            .iter()
            .filter(|s| s["origin_url"] == ORIGIN && s["detour"] == "wg0")
            .count(),
        2
    );
    assert!(servers.iter().any(|s| s["address"] == "8.8.8.8"));
    let _ = fs::remove_file(&p);
}

#[test]
fn candidate_ip_parse_error_is_rendered() {
    assert_eq!(
        parse_candidate_ip("not-an-ip"),
        Err("некорректный IP".to_string())
    );
    assert_eq!(
        parse_candidate_ip("1.2.3.4").unwrap(),
        "1.2.3.4".parse::<IpAddr>().unwrap()
    );
}

#[test]
fn find_detour_preserves_only_matching_entries() {
    let root = json!({"dns": {"servers": [
        {"origin_url":"https://other","detour":"ignored"},
        {"origin_url":ORIGIN,"detour":"wg0"},
        {"origin_url":ORIGIN}
    ]}});
    assert_eq!(find_detour(&root, ORIGIN).as_deref(), Some("wg0"));
    assert_eq!(find_detour(&root, "https://missing"), None);
    assert_eq!(find_detour(&json!({"dns": 5}), ORIGIN), None);
}
