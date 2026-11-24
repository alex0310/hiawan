//! Тесты register/enable/probe: форма запросов и разбор ответов Cloudflare.

use super::tests::profile;
use super::*;

#[test]
fn register_prefix_is_extracted_from_request_url() {
    assert_eq!(
        register_prefix_from_url("https://cloudflareclient.com/v0a4005/reg"),
        Some("/v0a4005/reg".to_string())
    );
    assert_eq!(
        register_prefix_from_url("https://cloudflareclient.com/v0a2158/reg/account"),
        Some("/v0a2158/reg".to_string())
    );
    assert_eq!(register_prefix_from_url("https://example.com/reg"), None);
}

#[test]
fn empty_ipv6_is_skipped_in_interface_commands() {
    let mut p = profile();
    p.ipv6.clear();
    let cmds = render_interface_commands(&p, WarpDriver::Wireguard);
    assert!(cmds
        .iter()
        .any(|c| c.contains("ip address add 172.16.0.2/32")));
    assert!(!cmds.iter().any(|c| c.contains("ip -6 address add")));
}

#[test]
fn register_request_carries_client_version_and_model() {
    let r = build_register_request_for_prefix("/v0a4005/reg", "PUBKEY", "2026-01-01T00:00:00Z");
    assert!(r
        .headers
        .iter()
        .any(|(k, v)| k == "CF-Client-Version" && v == "a-6.11-2223"));
    assert!(r
        .headers
        .iter()
        .any(|(k, v)| k == "Host" && v == WARP_API_HOST));
    assert!(r.body.contains("\"model\":\"PC\""));
}

#[test]
fn enable_request_shape() {
    let p = profile();
    let r = build_enable_request("/v0a4005/reg", &p);
    assert_eq!(r.method, "PATCH");
    assert_eq!(r.url, "https://cloudflareclient.com/v0a4005/reg/dev-123");
    assert_eq!(r.body, "{\"warp_enabled\":true}");
    assert!(r
        .headers
        .iter()
        .any(|(k, v)| k == "Authorization" && v == "Bearer tok-456"));
    assert!(r.headers.iter().any(|(k, _)| k == "CF-Client-Version"));
    assert!(r
        .headers
        .iter()
        .any(|(k, v)| k == "Host" && v == WARP_API_HOST));
}

#[test]
fn enable_response_requires_success_and_flag() {
    assert!(parse_enable_response("{\"warp_enabled\":true}", Some(200)));
    assert!(parse_enable_response(
        "{\"result\":{\"warp_enabled\":true}}",
        Some(204)
    ));
    assert!(parse_enable_response(
        "{\"result\":{\"warp_enabled\":\"true\"}}",
        Some(200)
    ));
    assert!(!parse_enable_response(
        "{\"warp_enabled\":false}",
        Some(200)
    ));
    assert!(!parse_enable_response("{\"warp_enabled\":true}", Some(403)));
    assert!(!parse_enable_response("garbage", Some(200)));
}

#[test]
fn register_response_accepts_result_wrapper_and_optional_fields() {
    let text = r#"{"result":{"id":"dev","token":"tok","config":{
        "peers":[{"public_key":"PEER","endpoint":{"v4":"162.159.192.1:500"}}],
        "interface":{"addresses":{"v4":"172.16.0.2"}}}}}"#;
    let p = parse_register_response(text).unwrap();
    assert_eq!(p.device_id, "dev");
    assert_eq!(p.ipv6, "");
    assert_eq!(p.client_id, "");
    assert_eq!(p.endpoints[0].address(), "162.159.192.1:500");
}

#[test]
fn register_response_uses_ports_when_endpoint_port_is_zero() {
    // Реальный ответ Cloudflare: v4/v6 с портом 0, порты — в `ports`, хост — в `host`.
    let text = r#"{"id":"dev","token":"tok","config":{
        "peers":[{"public_key":"PEER","endpoint":{
            "v4":"162.159.192.9:0","v6":"[2606:4700:d0::a29f:c009]:0",
            "host":"engage.cloudflareclient.com:2408","ports":[2408,500,1701,4500]}}],
        "interface":{"addresses":{"v4":"172.16.0.2","v6":"2606:4700:110::2"}}}}"#;
    let p = parse_register_response(text).unwrap();
    let addrs: Vec<String> = p.endpoints.iter().map(|e| e.address()).collect();
    // Назначенный v4-адрес с портами идёт раньше hostname.
    assert_eq!(addrs[0], "162.159.192.9:2408");
    assert!(addrs.contains(&"engage.cloudflareclient.com:2408".to_string()));
    assert!(addrs.contains(&"162.159.192.9:500".to_string()));
    assert!(addrs.contains(&"[2606:4700:d0::a29f:c009]:2408".to_string()));
    assert!(addrs.iter().all(|a| !a.ends_with(":0")));
    assert_eq!(p.ipv6, "2606:4700:110::2");
}

#[test]
fn trace_probe_requires_enabled_warp() {
    let cmd = render_probe_cmd();
    assert!(cmd.contains("one.one.one.one/cdn-cgi/trace"));
    assert!(cmd.contains("--resolve one.one.one.one:443:1.1.1.1"));
    let trace = "fl=123\ncolo=FRA\nloc=DE\nwarp=on\n";
    assert_eq!(trace_field(trace, "colo"), "FRA");
    assert_eq!(trace_field(trace, "missing"), "");
    assert!(probe_ok(
        &std::format!("{trace}\n__HIAWAN_HTTP_STATUS:200__\n"),
        0
    ));
    assert!(!probe_ok(
        "colo=FRA\nwarp=off\n__HIAWAN_HTTP_STATUS:200__\n",
        0
    ));
    assert!(!probe_ok("warp=on\n__HIAWAN_HTTP_STATUS:503__\n", 0));
}
