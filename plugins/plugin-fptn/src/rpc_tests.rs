use super::*;
use std::io::{BufRead, BufReader, Write};
use std::os::unix::net::UnixStream;
use std::sync::atomic::Ordering;
use std::sync::mpsc;
use std::thread;
use std::time::Duration;

fn tmp(name: &str) -> String {
    let d = std::env::temp_dir().join(format!("hiawan-fptn-rpc-{}-{}", name, std::process::id()));
    let _ = std::fs::remove_dir_all(&d);
    std::fs::create_dir_all(&d).unwrap();
    d.join("fptn.sock").to_string_lossy().to_string()
}

struct TestBackend {
    started: bool,
}
impl FptnBackend for TestBackend {
    fn start(&mut self, params: StartParams) -> Result<StartResult, String> {
        if params.access_token.is_empty() {
            return Err("empty token".into());
        }
        self.started = true;
        Ok(StartResult {
            tun: "tun-fptn0".into(),
            ipv4: Some("10.255.0.2/24".into()),
            ipv6: None,
            peer: Some("203.0.113.10:443".into()),
            dns: params.vpn_dns,
        })
    }
    fn stop(&mut self) -> Result<bool, String> {
        self.started = false;
        Ok(true)
    }
    fn status(&mut self) -> StatusResult {
        StatusResult {
            state: if self.started {
                "connected".into()
            } else {
                "down".into()
            },
            tun: if self.started {
                Some("tun-fptn0".into())
            } else {
                None
            },
            ipv4: if self.started {
                Some("10.255.0.2/24".into())
            } else {
                None
            },
            ipv6: None,
            peer: None,
            rx_bytes: 1,
            tx_bytes: 2,
            uptime_sec: 3,
        }
    }
    fn poll_state(&mut self) -> Option<StateNotif> {
        None
    }
    fn poll_stats(&mut self) -> Option<StatsNotif> {
        None
    }
}

#[test]
fn rpc_check_probe_domains() {
    use base64::Engine;
    let cfg = r#"{"version":1,"servers":[{"host":"127.0.0.1","port":443}]}"#;
    let token = format!(
        "fptn:{}",
        base64::engine::general_purpose::STANDARD.encode(cfg)
    );
    let v = json::parse(&format!("{{\"access_token\":\"{token}\"}}")).unwrap();
    let out = handle_check(Some(7), &v);
    assert!(out.contains("\"ok\":true"), "{out}");
    assert!(out.contains("\"endpoints\":1"));
    let bad = json::parse(r#"{"access_token":""}"#).unwrap();
    assert!(handle_check(None, &bad).contains("\"error\""));
    // network=true: сетевая проверка с невалидным токеном останавливается
    // на stage token и не утекает в сеть.
    let deep = json::parse(
        r#"{"access_token":"fptn:!!!","network":true,"sni":"x","bypass_method":"sni","preferred_server":"a","timeout_ms":10,"fwmark":0}"#,
    )
    .unwrap();
    let out = handle_check(Some(9), &deep);
    assert!(out.contains("\"stage\":\"token\""), "{out}");

    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    let v = json::parse(&format!(
        "{{\"host\":\"127.0.0.1\",\"port\":{port},\"timeout_ms\":1000}}"
    ))
    .unwrap();
    let out = handle_probe(Some(8), &v);
    assert!(out.contains("\"ok\":true"), "{out}");
    let bad = json::parse(r#"{"host":"","port":443}"#).unwrap();
    assert!(handle_probe(None, &bad).contains("\"error\""));

    let dir = std::env::temp_dir().join(format!("hiawan-rpc-domains-{}", std::process::id()));
    let _ = std::fs::create_dir_all(&dir);
    let file = dir.join("domains.txt");
    std::fs::write(&file, "# test\nexample.com\ntest.org\nother.net\n").unwrap();
    let v = json::parse(&format!(
        "{{\"path\":\"{}\",\"limit\":2}}",
        file.to_string_lossy()
    ))
    .unwrap();
    let out = handle_domains(Some(9), &v);
    assert!(out.contains("example.com"), "{out}");
    assert!(out.contains("test.org"));
    assert!(!out.contains("other.net"));
    let bad = json::parse(r#"{"path":"/no/such/domains.txt"}"#).unwrap();
    assert!(handle_domains(None, &bad).contains("\"error\""));
    let _ = std::fs::remove_dir_all(dir);
}

#[test]
fn rpc_start_stop_status() {
    let path = tmp("basic");
    let mut srv =
        RpcServer::bind_with_backend(&path, Box::new(TestBackend { started: false })).unwrap();
    let stop = srv.stop_handle();
    let h = thread::spawn(move || {
        srv.run().unwrap();
    });
    // wait for bind
    for _ in 0..50 {
        if std::path::Path::new(&path).exists() {
            break;
        }
        std::thread::sleep(Duration::from_millis(20));
    }
    let mut c = UnixStream::connect(&path).unwrap();
    c.set_read_timeout(Some(Duration::from_secs(2))).unwrap();
    let mut r = std::io::BufReader::new(c.try_clone().unwrap());
    let mut line = String::new();
    let req = "{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"fptn.start\",\"params\":{\"access_token\":\"tok\",\"vpn_dns\":[\"10.255.255.1\"],\"fwmark\":65536}}\n";
    c.write_all(req.as_bytes()).unwrap();
    line.clear();
    r.read_line(&mut line).unwrap();
    assert!(line.contains("\"tun\":\"tun-fptn0\""));
    assert!(line.contains("\"ipv4\":\"10.255.0.2/24\""));

    let req2 = "{\"jsonrpc\":\"2.0\",\"id\":2,\"method\":\"fptn.status\",\"params\":{}}\n";
    c.write_all(req2.as_bytes()).unwrap();
    line.clear();
    r.read_line(&mut line).unwrap();
    assert!(line.contains("\"state\":\"connected\""));

    let req3 = "{\"jsonrpc\":\"2.0\",\"id\":3,\"method\":\"fptn.stop\",\"params\":{}}\n";
    c.write_all(req3.as_bytes()).unwrap();
    line.clear();
    r.read_line(&mut line).unwrap();
    assert!(line.contains("\"stopped\":true"));

    // Per-instance stop: не зависим от глобального signal::SHUTDOWN, который
    // параллельные тесты могут сбросить через install_default_handlers().
    stop.store(true, Ordering::Relaxed);
    drop(c);
    h.join().unwrap();
    let _ = std::fs::remove_file(&path);
}

/// Регрессия: `run()` должен завершаться по per-instance stop_handle, даже если
/// параллельный тест сбросил глобальный `signal::SHUTDOWN`. Ожидание ограничено
/// по времени, чтобы поломка снова не повесила весь test-бинарь.
#[test]
fn stop_handle_ends_run_without_global_signal() {
    signal::reset_shutdown_flag();
    let path = tmp("stop-handle");
    let mut srv =
        RpcServer::bind_with_backend(&path, Box::new(TestBackend { started: false })).unwrap();
    let stop = srv.stop_handle();
    let (tx, rx) = mpsc::channel();
    let h = thread::spawn(move || {
        srv.run().unwrap();
        let _ = tx.send(());
    });
    // Гарантируем, что сервер уже вошёл в цикл, прежде чем останавливать.
    thread::sleep(Duration::from_millis(100));
    stop.store(true, Ordering::Relaxed);
    assert!(
        rx.recv_timeout(Duration::from_secs(5)).is_ok(),
        "run() не завершился по stop_handle"
    );
    h.join().unwrap();
    signal::reset_shutdown_flag();
    let _ = std::fs::remove_file(&path);
}

#[test]
fn parse_start_params_defaults_optional_fields() {
    let p = json::parse("{\"access_token\":\"a\"}").unwrap();
    let sp = parse_start_params(&p).unwrap();
    assert_eq!(sp.access_token, "a");
    assert_eq!(sp.keepalive_idle, None);
    assert_eq!(sp.sni, "");
    assert_eq!(sp.preferred_server, "");
    assert!(sp.vpn_dns.is_empty());
    assert_eq!(sp.fwmark, 0);
}

#[test]
fn zero_keepalive_idle_disables_it() {
    let p = json::parse("{\"keepalive_idle\":0}").unwrap();
    let sp = parse_start_params(&p).unwrap();
    assert_eq!(sp.keepalive_idle, Some(0));
    // Значение вне u32 не должно молча обрезаться до 0 и отключать keep-alive.
    let big = json::parse("{\"keepalive_idle\":4294967296}").unwrap();
    assert_eq!(parse_start_params(&big).unwrap().keepalive_idle, None);
}

#[test]
fn parse_and_encode_helpers() {
    let p = json::parse(
        "{\"access_token\":\"a\",\"keepalive_idle\":5,\"vpn_dns\":[\"1.1.1.1\"],\"fwmark\":65536,\"sni\":\"google.com\",\"preferred_server\":\"Germany-1\"}",
    )
    .unwrap();
    let sp = parse_start_params(&p).unwrap();
    assert_eq!(sp.access_token, "a");
    assert_eq!(sp.keepalive_idle, Some(5));
    assert_eq!(sp.fwmark, 65536);
    assert_eq!(sp.vpn_dns, vec!["1.1.1.1"]);
    assert_eq!(sp.sni, "google.com");
    assert_eq!(sp.preferred_server, "Germany-1");
    let r = StartResult {
        tun: "tun0".into(),
        ipv4: Some("10.0.0.1/24".into()),
        ipv6: None,
        peer: Some("1.2.3.4:443".into()),
        dns: vec!["10.0.0.1".into()],
    };
    let s = encode_start_result(&r);
    assert!(s.contains("\"tun\":\"tun0\""));
    let st = StatusResult {
        state: "down".into(),
        tun: None,
        ipv4: None,
        ipv6: None,
        peer: None,
        rx_bytes: 0,
        tx_bytes: 0,
        uptime_sec: 0,
    };
    assert!(encode_status(&st).contains("\"state\":\"down\""));
    let sn = StateNotif {
        state: "error".into(),
        tun: None,
        ipv4: None,
        ipv6: None,
        reason: Some("x".into()),
    };
    assert!(encode_state_notif(&sn).contains("\"method\":\"fptn.state\""));
    let stats = StatsNotif {
        rx_bytes: 10,
        tx_bytes: 20,
    };
    assert!(encode_stats_notif(&stats).contains("\"rx_bytes\":10"));
    assert!(ok_resp(Some(1), "{\"ok\":true}").contains("\"id\":1"));
    assert!(err_resp(None, -32601, "no").contains("\"id\":null"));
}

#[test]
fn stub_backend_covers_trait_methods() {
    let empty = StartParams {
        keepalive_idle: None,
        access_token: String::new(),
        vpn_dns: Vec::new(),
        fwmark: 0,
        sni: String::new(),
        preferred_server: String::new(),
        connection_strategy: String::new(),
        bypass_method: String::new(),
        tunnel_lifetime: String::new(),
    };
    let mut b = StubBackend::default();
    assert_eq!(StubBackend::new().status().state, "down");
    assert_eq!(b.status().state, "down");
    assert!(b.poll_state().is_none());
    assert!(b.poll_stats().is_none());
    assert!(b.stop().unwrap());
    let mut token_params = empty.clone();
    token_params.access_token = "tok".into();
    assert!(b.start(token_params).is_err());
    assert_eq!(b.status().state, "error");
    assert!(b.stop().unwrap());
    assert!(b.start(empty).unwrap_err().contains("access_token"));

    let mut started = StubBackend::new();
    started.started = Some(Instant::now() - Duration::from_secs(2));
    assert!(started.status().uptime_sec >= 2);
}

#[test]
fn rpc_bind_uses_the_real_backend() {
    let path = tmp("bind");
    let srv = RpcServer::bind(&path).unwrap();
    assert!(std::path::Path::new(&path).exists());
    drop(srv);
    let _ = std::fs::remove_file(&path);
}

#[test]
fn real_backend_status_through_rpc_server() {
    let path = tmp("real-status");
    let mut srv =
        RpcServer::bind_with_backend(&path, Box::new(crate::backend::RealFptnBackend::new()))
            .unwrap();
    let resp = srv.handle_status(Some(9));
    assert!(resp.contains("\"state\":\"down\""), "{resp}");
    drop(srv);
    let _ = std::fs::remove_file(&path);
}

#[test]
fn test_backend_notification_polls() {
    let mut b = TestBackend { started: false };
    assert!(b.poll_state().is_none());
    assert!(b.poll_stats().is_none());
}

#[test]
fn handle_line_covers_parse_dispatch_and_parameter_errors() {
    let path = tmp("line-errors");
    let mut srv =
        RpcServer::bind_with_backend(&path, Box::new(TestBackend { started: false })).unwrap();
    let req = |id: u64, method: &str, params: &str| {
        format!("{{\"jsonrpc\":\"2.0\",\"id\":{id},\"method\":\"{method}\",\"params\":{params}}}")
    };
    assert!(srv.handle_line("not json").unwrap().contains("-32700"));
    assert!(srv.handle_line("{}").unwrap().contains("-32600"));
    assert!(srv
        .handle_line(&req(1, "fptn.start", "{}"))
        .unwrap()
        .contains("-32000"));
    assert!(srv
        .handle_line(&req(2, "fptn.check", "{}"))
        .unwrap()
        .contains("\"error\""));
    assert!(srv
        .handle_line(&req(3, "fptn.probe", "{}"))
        .unwrap()
        .contains("-32602"));
    assert!(srv
        .handle_line(&req(4, "fptn.domains", "{\"path\":\"/no/such/file\"}"))
        .unwrap()
        .contains("-32000"));
    assert!(srv
        .handle_line(&req(5, "fptn.unknown", "{}"))
        .unwrap()
        .contains("-32601"));
    drop(srv);
    let _ = std::fs::remove_file(&path);
}

struct NotifyingBackend;

impl FptnBackend for NotifyingBackend {
    fn start(&mut self, _: StartParams) -> Result<StartResult, String> {
        Err("not implemented".into())
    }
    fn stop(&mut self) -> Result<bool, String> {
        Ok(false)
    }
    fn status(&mut self) -> StatusResult {
        StatusResult {
            state: "connected".into(),
            tun: None,
            ipv4: None,
            ipv6: None,
            peer: None,
            rx_bytes: 0,
            tx_bytes: 0,
            uptime_sec: 0,
        }
    }
    fn poll_state(&mut self) -> Option<StateNotif> {
        Some(StateNotif {
            state: "connected".into(),
            tun: Some("tun-fptn0".into()),
            ipv4: None,
            ipv6: None,
            reason: None,
        })
    }
    fn poll_stats(&mut self) -> Option<StatsNotif> {
        Some(StatsNotif {
            rx_bytes: 11,
            tx_bytes: 22,
        })
    }
}

#[test]
fn emit_notifications_sends_state_and_stats_and_clears_failed_conn() {
    let path = tmp("notifications");
    let mut srv = RpcServer::bind_with_backend(&path, Box::new(NotifyingBackend)).unwrap();
    srv.last_stats = Instant::now() - Duration::from_secs(6);

    // Без соединения обе ветви просто проверяют наличие conn.
    srv.emit_notifications(&mut None);
    srv.last_stats = Instant::now() - Duration::from_secs(6);

    let client = UnixStream::connect(&path).unwrap();
    let mut conn = Some(srv.srv.accept().unwrap());
    srv.emit_notifications(&mut conn);
    assert!(conn.is_some());
    let peer = client.try_clone().unwrap();
    peer.set_read_timeout(Some(Duration::from_secs(2))).unwrap();
    let mut reader = BufReader::new(peer);
    let mut line = String::new();
    reader.read_line(&mut line).unwrap();
    assert!(line.contains("connected"), "{line}");
    line.clear();
    reader.read_line(&mut line).unwrap();
    assert!(line.contains("rx_bytes"), "{line}");

    // Закрытый peer: send_line падает, соединение сбрасывается.
    drop(reader);
    let dying = UnixStream::connect(&path).unwrap();
    let mut dead = Some(srv.srv.accept().unwrap());
    drop(dying);
    srv.emit_notifications(&mut dead);
    assert!(dead.is_none());
    drop(srv);
    let _ = std::fs::remove_file(&path);
}

#[test]
fn run_closes_connection_on_eof_and_read_timeout() {
    let path = tmp("eof");
    let mut srv =
        RpcServer::bind_with_backend(&path, Box::new(TestBackend { started: false })).unwrap();
    let stop = srv.stop_handle();
    let h = thread::spawn(move || srv.run().unwrap());
    for _ in 0..50 {
        if std::path::Path::new(&path).exists() {
            break;
        }
        thread::sleep(Duration::from_millis(20));
    }
    let c = UnixStream::connect(&path).unwrap();
    thread::sleep(Duration::from_millis(350)); // read timeout -> WouldBlock/TimedOut
    drop(c);
    thread::sleep(Duration::from_millis(350)); // EOF -> conn=None
    stop.store(true, Ordering::Relaxed);
    h.join().unwrap();
    let _ = std::fs::remove_file(&path);
}
