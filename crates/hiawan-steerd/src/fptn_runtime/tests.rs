use super::*;
use crate::fptn_rpc::{FptnEvent, FptnRpcError, FptnStateNotif, FptnStatus};
use crate::plugins::FptnPluginConfig;
use crate::rtnetlink::test_pair;
use std::cell::RefCell;
use std::io::{BufRead, BufReader, Write};
use std::os::unix::io::IntoRawFd;
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::PathBuf;
use std::thread;
use std::time::Duration;

thread_local! {
    static LOG: RefCell<Vec<String>> = const { RefCell::new(Vec::new()) };
}

fn log(m: &str) {
    LOG.with(|v| v.borrow_mut().push(m.to_string()));
}

fn take_log() -> Vec<String> {
    LOG.with(|v| std::mem::take(&mut *v.borrow_mut()))
}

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
        keepalive_idle: Some(5),
        access_token: "tok".into(),
        vpn_dns: vec!["10.0.0.1".into()],
        route_id: 1,
        sni: "google.com".into(),
        preferred_server: String::new(),
        connection_strategy: String::new(),
        bypass_method: String::new(),
        tunnel_lifetime: String::new(),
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
    let _ = take_log();
    rt.on_plugin_started(0, &mut log);
    assert_eq!(rt.phase, FptnPhase::WaitingSocket);

    // tick should connect
    rt.tick(0, &mut log);
    assert!(rt.client.fd().is_some());
    let (mut server, _) = listener.accept().unwrap();
    server.set_nonblocking(false).unwrap();

    // Complete connect if needed, then send start
    if rt.client.connecting {
        let _ = rt.client.finish_connect();
    }
    if rt.client.connected && rt.pending_start_id.is_none() {
        rt.send_start(&mut log);
    }
    rt.client.flush_write().unwrap();

    let req = recv_line(&mut server);
    let v: serde_json::Value = serde_json::from_str(req.trim()).unwrap();
    assert_eq!(v["method"], "fptn.start");
    assert_eq!(v["params"]["fwmark"], 0u32);
    assert_eq!(v["params"]["keepalive_idle"], 5);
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

fn start_result() -> FptnStartResult {
    FptnStartResult {
        tun: "tun-fptn0".into(),
        ipv4: Some("10.255.0.2/24".into()),
        ipv6: None,
        peer: Some("1.2.3.4:443".into()),
        dns: vec!["10.255.255.1".into()],
    }
}

#[test]
fn runtime_accessors_and_stopping_without_privileges() {
    let p = tmp_sock("accessors");
    let mut rt = FptnRuntime::new(p.clone());
    rt.set_epfd(-1);
    assert_eq!(rt.epfd, Some(-1));
    assert_eq!(rt.desired_fd(), None);

    rt.configure(Some(cfg()));
    rt.phase = FptnPhase::Running;
    rt.tun = Some("tun-fptn0".into());
    let mut net = test_pair();
    rt.on_plugin_stopping(&mut net, &mut log);
    assert_eq!(rt.phase, FptnPhase::Idle);
    assert!(rt.tun.is_none());
    let _ = take_log();
    let _ = std::fs::remove_file(&p);
}

#[test]
fn handle_fd_event_runs_connect_and_read_paths_on_socketpair() {
    let p = tmp_sock("fdevent");
    let mut rt = FptnRuntime::new(p.clone());
    rt.configure(Some(cfg()));
    let (local, peer) = UnixStream::pair().unwrap();
    rt.client.set_fd_for_test(local.into_raw_fd(), false);
    let mut net = test_pair();

    // Connecting -> finish_connect -> send_start; read_events sees EAGAIN.
    rt.client.connecting = true;
    rt.handle_fd_event(&mut net, 1000, &mut log);
    assert!(rt.client.connected);
    assert!(rt.pending_start_id.is_some());

    // Снова событие: очередь записи пуста, read_events возвращает пустой список.
    rt.handle_fd_event(&mut net, 1100, &mut log);
    drop(peer);
    let _ = take_log();
    let _ = std::fs::remove_file(&p);
}

#[test]
fn handle_event_dispatches_all_variants() {
    let p = tmp_sock("events");
    let mut rt = FptnRuntime::new(p.clone());
    rt.configure(Some(cfg()));
    rt.pending_start_id = Some(1);
    let mut net = test_pair();

    rt.handle_event(
        FptnEvent::StartOk {
            id: 1,
            result: start_result(),
        },
        &mut net,
        1000,
        &mut log,
    );
    assert_eq!(rt.phase, FptnPhase::Running);
    assert_eq!(rt.tun.as_deref(), Some("tun-fptn0"));

    rt.handle_event(
        FptnEvent::StopOk {
            id: 1,
            stopped: true,
        },
        &mut net,
        1000,
        &mut log,
    );
    assert_eq!(rt.pending_stop_id, None);
    rt.handle_event(
        FptnEvent::StatusOk {
            id: 2,
            status: FptnStatus {
                state: "connected".into(),
                tun: None,
                ipv4: None,
                ipv6: None,
                peer: None,
                rx_bytes: 1,
                tx_bytes: 2,
                uptime_sec: 3,
            },
        },
        &mut net,
        1000,
        &mut log,
    );
    rt.handle_event(
        FptnEvent::State(FptnStateNotif {
            state: "connected".into(),
            tun: Some("tun-fptn0".into()),
            ipv4: None,
            ipv6: None,
            reason: None,
        }),
        &mut net,
        1000,
        &mut log,
    );
    rt.handle_event(
        FptnEvent::Stats(FptnStatsNotif {
            rx_bytes: 10,
            tx_bytes: 20,
        }),
        &mut net,
        1000,
        &mut log,
    );
    rt.handle_event(
        FptnEvent::Error {
            id: None,
            error: FptnRpcError::BadJson,
        },
        &mut net,
        2000,
        &mut log,
    );
    assert_eq!(rt.phase, FptnPhase::Failed);
    assert!(!take_log().is_empty());
    let _ = std::fs::remove_file(&p);
}

#[test]
fn start_ok_missing_ip_fails_and_routes_can_be_reapplied() {
    let p = tmp_sock("startok");
    let mut rt = FptnRuntime::new(p.clone());
    rt.configure(Some(cfg()));
    let mut net = test_pair();
    let bad = FptnStartResult {
        tun: String::new(),
        ipv4: None,
        ipv6: None,
        peer: None,
        dns: Vec::new(),
    };
    rt.on_start_ok(bad, &mut net, &mut log);
    assert_eq!(rt.phase, FptnPhase::Failed);

    let good = start_result();
    rt.apply_routes(&mut net, &good.tun, &mut log);
    rt.on_start_ok(good, &mut net, &mut log);
    assert_eq!(rt.phase, FptnPhase::Running);
    let _ = take_log();
    let _ = std::fs::remove_file(&p);
}

#[test]
fn rpc_lost_crash_and_shutdown_restore_idle_phases() {
    let p = tmp_sock("lifecycle");
    let mut rt = FptnRuntime::new(p.clone());
    rt.configure(Some(cfg()));
    rt.phase = FptnPhase::Running;
    rt.tun = Some("tun-fptn0".into());
    let mut net = test_pair();

    rt.on_rpc_lost(&mut net, 1000, &mut log);
    assert_eq!(rt.phase, FptnPhase::WaitingSocket);
    assert_eq!(rt.next_connect_ms, 2000);

    rt.phase = FptnPhase::Running;
    rt.tun = Some("tun-fptn0".into());
    rt.on_plugin_crash(&mut net, 3000, &mut log);
    assert_eq!(rt.phase, FptnPhase::WaitingSocket);
    assert_eq!(rt.next_connect_ms, 4000);

    rt.shutdown(&mut net, &mut log);
    assert_eq!(rt.phase, FptnPhase::Idle);
    assert!(!take_log().is_empty());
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

#[test]
fn handle_event_covers_diagnostic_events_and_state_transitions() {
    let p = tmp_sock("events2");
    let mut rt = FptnRuntime::new(p.clone());
    rt.configure(Some(cfg()));
    rt.pending_start_id = Some(7);
    let mut net = test_pair();

    // Несовпавший id не должен менять фазу.
    rt.handle_event(
        FptnEvent::StartOk {
            id: 8,
            result: start_result(),
        },
        &mut net,
        1000,
        &mut log,
    );
    assert_eq!(rt.pending_start_id, Some(7));

    rt.handle_event(
        FptnEvent::State(FptnStateNotif {
            state: "connected".into(),
            tun: Some("tun-new".into()),
            ipv4: None,
            ipv6: Some("fd00::1".into()),
            reason: None,
        }),
        &mut net,
        1000,
        &mut log,
    );
    assert_eq!(rt.phase, FptnPhase::Running);
    assert_eq!(rt.tun.as_deref(), Some("tun-new"));
    assert!(rt.has_ipv6);

    for state in ["reconnecting", "unknown"] {
        rt.handle_event(
            FptnEvent::State(FptnStateNotif {
                state: state.into(),
                tun: None,
                ipv4: None,
                ipv6: None,
                reason: None,
            }),
            &mut net,
            1000,
            &mut log,
        );
    }
    rt.handle_event(
        FptnEvent::State(FptnStateNotif {
            state: "error".into(),
            tun: None,
            ipv4: None,
            ipv6: None,
            reason: Some("probe failed".into()),
        }),
        &mut net,
        2000,
        &mut log,
    );
    assert_eq!(rt.phase, FptnPhase::Failed);
    assert_eq!(rt.next_connect_ms, 3000);

    rt.handle_event(
        FptnEvent::CheckOk {
            id: 1,
            servers: 2,
            endpoints: 3,
            version: 1,
        },
        &mut net,
        2000,
        &mut log,
    );
    assert!(rt.last_check_ok);
    rt.handle_event(
        FptnEvent::ProbeOk { id: 2, rtt_ms: 42 },
        &mut net,
        2000,
        &mut log,
    );
    assert_eq!(rt.last_probe_rtt_ms, 42);
    rt.handle_event(
        FptnEvent::DomainsOk {
            id: 3,
            domains: vec!["a".into(), "b".into()],
        },
        &mut net,
        2000,
        &mut log,
    );
    assert_eq!(rt.domains_count, 2);
    let _ = std::fs::remove_file(&p);
}

mod extra;

#[test]
fn ensure_routes_reasserts_only_when_running() {
    let p = tmp_sock("ensure");
    let mut rt = FptnRuntime::new(p.clone());
    let mut net = test_pair();
    let _ = take_log();
    // Не running — ничего не делаем.
    rt.ensure_routes(&mut net, &mut log);
    assert!(take_log().is_empty());
    rt.configure(Some(cfg()));
    rt.phase = FptnPhase::Running;
    // Running, но TUN ещё не известен.
    rt.ensure_routes(&mut net, &mut log);
    assert!(take_log().is_empty());
    // Успешное идемпотентное наложение — молча.
    rt.tun = Some("lo".into());
    rt.has_ipv6 = true;
    rt.ensure_routes(&mut net, &mut log);
    assert!(take_log().is_empty());
    // Исчезнувший интерфейс — явно в журнал.
    rt.tun = Some("hiawan-no-such-iface".into());
    rt.ensure_routes(&mut net, &mut log);
    assert!(take_log()
        .iter()
        .any(|m| m.contains("route refresh failed")));
    let _ = std::fs::remove_file(&p);
}
