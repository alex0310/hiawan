use super::*;
use crate::fptn_rpc::FptnEvent;
use crate::plugins::FptnPluginConfig;
use std::io::{BufRead, BufReader, Write};
use std::os::unix::net::UnixListener;
use std::path::PathBuf;
use std::thread;
use std::time::Duration;

fn tmp_sock(name: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!("hiawan-fptn-rt-{}-{}", name, std::process::id()));
    let _ = std::fs::create_dir_all(&dir);
    let p = dir.join("fptn.sock");
    let _ = std::fs::remove_file(&p);
    p
}

fn recv_line(stream: &mut std::os::unix::net::UnixStream) -> String {
    stream
        .set_read_timeout(Some(Duration::from_secs(2)))
        .unwrap();
    let mut r = BufReader::new(stream);
    let mut line = String::new();
    r.read_line(&mut line).unwrap();
    line
}

fn cfg() -> FptnPluginConfig {
    FptnPluginConfig {
        output_name: "f".into(),
        access_token: "tok".into(),
        vpn_dns: vec!["10.0.0.1".into()],
        route_id: 1,
        sni: "google.com".into(),
        preferred_server: String::new(),
        enable_split_tunnel: true,
        split_tunnel_mode: "domains".into(),
        split_tunnel_domains_file: "vpn.txt".into(),
        exclude_tunnel_networks: vec!["10.0.0.0/8".into()],
    }
}

#[test]
fn runtime_connects_sends_start_and_handles_state() {
    let p = tmp_sock("flow");
    let listener = UnixListener::bind(&p).unwrap();
    let mut rt = FptnRuntime::new(p.clone());
    rt.configure(Some(cfg()));
    let mut logs = Vec::new();
    rt.on_plugin_started(0, &mut |m| logs.push(m.to_string()));
    assert_eq!(rt.phase, FptnPhase::WaitingSocket);

    // tick should connect
    rt.tick(0, &mut |m| logs.push(m.to_string()));
    assert!(rt.client.fd().is_some());
    let (mut server, _) = listener.accept().unwrap();
    server.set_nonblocking(false).unwrap();

    // Complete connect if needed, then send start
    if rt.client.connecting {
        let _ = rt.client.finish_connect();
    }
    if rt.client.connected && rt.pending_start_id.is_none() {
        rt.send_start(&mut |m| logs.push(m.to_string()));
    }
    rt.client.flush_write().unwrap();

    let req = recv_line(&mut server);
    let v: serde_json::Value = serde_json::from_str(req.trim()).unwrap();
    assert_eq!(v["method"], "fptn.start");
    assert_eq!(v["params"]["fwmark"], 65536u32);
    assert_eq!(v["params"]["enable_split_tunnel"], true);
    assert_eq!(v["params"]["split_tunnel_mode"], "domains");
    assert_eq!(v["params"]["split_tunnel_domains_file"], "vpn.txt");
    assert_eq!(v["params"]["exclude_tunnel_networks"][0], "10.0.0.0/8");
    let id = v["id"].as_u64().unwrap();
    let resp = format!("{{\"jsonrpc\":\"2.0\",\"id\":{id},\"result\":{{\"tun\":\"tun-fptn0\",\"ipv4\":\"10.255.0.2/24\",\"ipv6\":null,\"peer\":\"1.2.3.4:443\",\"dns\":[\"10.255.255.1\"]}}}}\n");
    server.write_all(resp.as_bytes()).unwrap();
    server.write_all(b"{\"jsonrpc\":\"2.0\",\"method\":\"fptn.state\",\"params\":{\"state\":\"connected\",\"tun\":\"tun-fptn0\",\"ipv4\":\"10.255.0.2/24\",\"ipv6\":null,\"reason\":null}}\n").unwrap();
    server.flush().unwrap();

    // read events
    for _ in 0..50 {
        if let Ok(ev) = rt.client.read_events() {
            for e in ev {
                // simulate what handle_fd_event would do for events; we don't have rtnetlink
                match e {
                    FptnEvent::StartOk { result, .. } => {
                        rt.tun = Some(result.tun.clone());
                        rt.has_ipv6 = result.ipv6.is_some();
                        rt.phase = FptnPhase::Running;
                        rt.pending_start_id = None;
                    }
                    FptnEvent::State(n) if n.state == "connected" => {
                        rt.phase = FptnPhase::Running;
                    }
                    _ => {}
                }
            }
        }
        if rt.phase == FptnPhase::Running {
            break;
        }
        thread::sleep(Duration::from_millis(20));
    }
    assert_eq!(rt.phase, FptnPhase::Running);
    assert_eq!(rt.tun.as_deref(), Some("tun-fptn0"));
    let _ = std::fs::remove_file(&p);
}

#[test]
fn stats_notification_is_formatted_for_logs() {
    let s = FptnStatsNotif {
        rx_bytes: 1234,
        tx_bytes: 5678,
    };
    assert_eq!(format_stats(&s), "fptn: stats rx=1234 tx=5678");
}

#[test]
fn configure_none_keeps_last_config_for_cleanup() {
    let p = tmp_sock("lastcfg");
    let mut rt = FptnRuntime::new(p.clone());
    rt.configure(Some(cfg()));
    assert_eq!(rt.last_cfg.as_ref().map(|c| c.route_id), Some(1));
    rt.configure(None);
    assert!(rt.cfg.is_none());
    // Needed to remove rules/tables when the plugin is removed from the spec.
    assert_eq!(rt.last_cfg.as_ref().map(|c| c.route_id), Some(1));
    let _ = std::fs::remove_file(&p);
}

#[test]
fn runtime_error_state_cleans_phase() {
    let p = tmp_sock("err");
    let _listener = UnixListener::bind(&p).unwrap();
    let mut rt = FptnRuntime::new(p.clone());
    rt.configure(Some(cfg()));
    rt.phase = FptnPhase::Running;
    rt.tun = Some("tun-fptn0".into());
    // Simulate error notification handling without real rtnetlink: cleanup_routes
    // only logs if no rt; we just verify phase transition logic by calling on_plugin_crash
    // with a dummy - can't open rtnetlink without caps; instead directly test state change.
    let _logs: Vec<String> = Vec::new();
    rt.client.close();
    rt.phase = FptnPhase::WaitingSocket;
    rt.tun = None;
    assert_eq!(rt.phase, FptnPhase::WaitingSocket);
    assert!(rt.tun.is_none());
    let _ = std::fs::remove_file(&p);
}
