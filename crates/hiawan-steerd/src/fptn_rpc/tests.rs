use super::*;
use std::io::{BufRead, BufReader, Write};
use std::os::unix::net::UnixListener;
use std::thread;
use std::time::Duration;

fn tmp_sock(name: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!("hiawan-fptn-rpc-{}-{}", name, std::process::id()));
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

fn start_params() -> FptnStartParams {
    FptnStartParams {
        keepalive_idle: Some(5),
        access_token: "tok".into(),
        vpn_dns: vec!["10.0.0.1".into()],
        fwmark: 0x0001_0000,
        sni: "google.com".into(),
        preferred_server: "Germany-1".into(),
        connection_strategy: "rolling-tunnel".into(),
        bypass_method: "obfuscation".into(),
        tunnel_lifetime: String::new(),
    }
}

#[test]
fn check_probe_domains_requests_and_responses() {
    let p = tmp_sock("ext");
    let listener = UnixListener::bind(&p).unwrap();
    let mut client = FptnRpcClient::new(&p);
    assert!(client.try_connect().unwrap());
    let (mut server, _) = listener.accept().unwrap();

    let id = client.send_check("fptn:token").unwrap();
    client.flush_write().unwrap();
    let v: Value = serde_json::from_str(recv_line(&mut server).trim()).unwrap();
    assert_eq!(v["method"], "fptn.check");
    assert_eq!(v["id"], id);
    assert_eq!(
        parse_event(
            r#"{"jsonrpc":"2.0","id":1,"result":{"ok":true,"servers":2,"endpoints":3,"version":1}}"#
        ),
        FptnEvent::CheckOk {
            id: 1,
            servers: 2,
            endpoints: 3,
            version: 1
        }
    );

    client.send_probe("127.0.0.1", 443, 1000).unwrap();
    client.flush_write().unwrap();
    let v: Value = serde_json::from_str(recv_line(&mut server).trim()).unwrap();
    assert_eq!(v["method"], "fptn.probe");
    assert_eq!(v["params"]["port"], 443);
    assert_eq!(
        parse_event(r#"{"jsonrpc":"2.0","id":2,"result":{"ok":true,"rtt_ms":12}}"#),
        FptnEvent::ProbeOk { id: 2, rtt_ms: 12 }
    );

    client
        .send_domains("/etc/hiawan/fptn-split-domains.txt")
        .unwrap();
    client.flush_write().unwrap();
    let v: Value = serde_json::from_str(recv_line(&mut server).trim()).unwrap();
    assert_eq!(v["method"], "fptn.domains");
    assert_eq!(
        parse_event(r#"{"jsonrpc":"2.0","id":3,"result":{"domains":["a.com","b.com"]}}"#),
        FptnEvent::DomainsOk {
            id: 3,
            domains: vec!["a.com".into(), "b.com".into()]
        }
    );
}

#[test]
fn connect_missing_returns_false() {
    let p = tmp_sock("missing");
    let mut c = FptnRpcClient::new(&p);
    assert!(!c.try_connect().unwrap());
    assert!(c.fd().is_none());
    assert!(!c.connected);
}

#[test]
fn start_stop_status_roundtrip_and_notifications() {
    let p = tmp_sock("rt");
    let listener = UnixListener::bind(&p).unwrap();
    let mut client = FptnRpcClient::new(&p);
    assert!(client.try_connect().unwrap());
    assert!(client.connected);

    let (mut server, _) = listener.accept().unwrap();
    server.set_nonblocking(false).unwrap();

    // start
    let id = client.send_start(&start_params()).unwrap();
    client.flush_write().unwrap();
    let req = recv_line(&mut server);
    let v: Value = serde_json::from_str(req.trim()).unwrap();
    assert_eq!(v["method"], "fptn.start");
    assert_eq!(v["id"], id);
    assert_eq!(v["params"]["keepalive_idle"], 5);
    assert_eq!(v["params"]["access_token"], "tok");
    assert_eq!(v["params"]["fwmark"], 65536);
    assert_eq!(v["params"]["sni"], "google.com");
    assert_eq!(v["params"]["preferred_server"], "Germany-1");
    assert_eq!(v["params"]["bypass_method"], "obfuscation");
    let resp = format!("{{\"jsonrpc\":\"2.0\",\"id\":{id},\"result\":{{\"tun\":\"tun-fptn0\",\"ipv4\":\"10.255.0.2/24\",\"ipv6\":null,\"peer\":\"203.0.113.10:443\",\"dns\":[\"10.255.255.1\"]}}}}\n");
    server.write_all(resp.as_bytes()).unwrap();
    // notifications
    server.write_all(b"{\"jsonrpc\":\"2.0\",\"method\":\"fptn.state\",\"params\":{\"state\":\"connected\",\"tun\":\"tun-fptn0\",\"ipv4\":\"10.255.0.2/24\",\"ipv6\":null,\"reason\":null}}\n").unwrap();
    server.write_all(b"{\"jsonrpc\":\"2.0\",\"method\":\"fptn.stats\",\"params\":{\"rx_bytes\":1024,\"tx_bytes\":512}}\n").unwrap();
    server.flush().unwrap();

    // read events (may need retry for non-blocking)
    let mut events = Vec::new();
    for _ in 0..50 {
        match client.read_events() {
            Ok(mut ev) => events.append(&mut ev),
            Err(FptnRpcError::Io(_)) => break,
            Err(e) => panic!("{e}"),
        }
        if events.len() >= 3 {
            break;
        }
        thread::sleep(Duration::from_millis(20));
    }
    assert!(events.iter().any(|e| matches!(e, FptnEvent::StartOk { result, .. } if result.tun == "tun-fptn0" && result.ipv4.as_deref() == Some("10.255.0.2/24"))));
    assert!(events
        .iter()
        .any(|e| matches!(e, FptnEvent::State(s) if s.state == "connected")));
    assert!(events
        .iter()
        .any(|e| matches!(e, FptnEvent::Stats(s) if s.rx_bytes == 1024 && s.tx_bytes == 512)));

    // stop
    let id2 = client.send_stop().unwrap();
    client.flush_write().unwrap();
    let req2 = recv_line(&mut server);
    let v2: Value = serde_json::from_str(req2.trim()).unwrap();
    assert_eq!(v2["method"], "fptn.stop");
    let resp2 = format!("{{\"jsonrpc\":\"2.0\",\"id\":{id2},\"result\":{{\"stopped\":true}}}}\n");
    server.write_all(resp2.as_bytes()).unwrap();
    server.flush().unwrap();
    let mut stop_ok = false;
    for _ in 0..50 {
        if let Ok(ev) = client.read_events() {
            if ev
                .iter()
                .any(|e| matches!(e, FptnEvent::StopOk { stopped: true, .. }))
            {
                stop_ok = true;
                break;
            }
        }
        thread::sleep(Duration::from_millis(20));
    }
    assert!(stop_ok);

    // status
    let id3 = client.send_status().unwrap();
    client.flush_write().unwrap();
    let _ = recv_line(&mut server);
    let resp3 = format!("{{\"jsonrpc\":\"2.0\",\"id\":{id3},\"result\":{{\"state\":\"connected\",\"tun\":\"tun-fptn0\",\"ipv4\":\"10.255.0.2/24\",\"ipv6\":null,\"peer\":\"203.0.113.10:443\",\"rx_bytes\":1,\"tx_bytes\":2,\"uptime_sec\":42}}}}\n");
    server.write_all(resp3.as_bytes()).unwrap();
    server.flush().unwrap();
    let mut status_ok = false;
    for _ in 0..50 {
        if let Ok(ev) = client.read_events() {
            if ev
                .iter()
                .any(|e| matches!(e, FptnEvent::StatusOk { status, .. } if status.uptime_sec == 42))
            {
                status_ok = true;
                break;
            }
        }
        thread::sleep(Duration::from_millis(20));
    }
    assert!(status_ok);
    let _ = std::fs::remove_file(&p);
}

#[test]
fn parse_errors_and_unknown() {
    let e = parse_event("not json");
    assert!(matches!(
        e,
        FptnEvent::Error {
            error: FptnRpcError::BadJson,
            ..
        }
    ));
    let e = parse_event("{\"jsonrpc\":\"2.0\",\"id\":1,\"error\":{\"code\":-1,\"message\":\"x\"}}");
    assert!(matches!(
        e,
        FptnEvent::Error {
            id: Some(1),
            error: FptnRpcError::Remote { .. }
        }
    ));
    let e = parse_event("{\"jsonrpc\":\"2.0\",\"method\":\"fptn.unknown\",\"params\":{}}");
    assert!(matches!(e, FptnEvent::Error { .. }));
}

#[test]
fn error_display_covers_all_variants() {
    assert!(FptnRpcError::Io("x".into())
        .to_string()
        .contains("fptn rpc io"));
    assert!(!FptnRpcError::BadJson.to_string().is_empty());
    assert!(FptnRpcError::FrameTooLarge.to_string().contains("16384"));
    assert!(!FptnRpcError::NotConnected.to_string().is_empty());
    assert!(FptnRpcError::Remote {
        code: 7,
        message: "m".into()
    }
    .to_string()
    .contains('7'));
    assert!(FptnRpcError::BadResponse("b".into())
        .to_string()
        .contains('b'));
}

#[test]
fn accessors_and_finish_connect_without_network() {
    use std::os::unix::io::IntoRawFd;
    let p = tmp_sock("accessors");
    let mut c = FptnRpcClient::new(&p);
    assert_eq!(c.path(), p.as_path());
    assert!(!c.wants_write());
    // Не в процессе соединения: возвращает текущий флаг без syscall.
    assert!(!c.finish_connect().unwrap());

    // Реальный fd без сервера: SO_ERROR == 0 завершает соединение успешно.
    let (local, _peer) = std::os::unix::net::UnixStream::pair().unwrap();
    c.fd = Some(local.into_raw_fd());
    c.connecting = true;
    assert!(c.finish_connect().unwrap());
    assert!(c.connected);
    assert!(!c.connecting);

    // Очередь записи видна через wants_write.
    c.send_stop().unwrap();
    assert!(c.wants_write());
}

#[test]
fn result_parsers_report_missing_fields() {
    let v = serde_json::json!({});
    assert!(matches!(
        parse_start_result(&v),
        Err(FptnRpcError::BadResponse(_))
    ));
    assert!(matches!(
        parse_status(&v),
        Err(FptnRpcError::BadResponse(_))
    ));
    assert!(matches!(
        parse_state_notif(&v),
        Err(FptnRpcError::BadResponse(_))
    ));
}

#[test]
fn send_when_not_connected_fails() {
    let mut c = FptnRpcClient::new("/tmp/nope-fptn.sock");
    assert!(matches!(
        c.send_start(&FptnStartParams {
            keepalive_idle: None,
            access_token: "t".into(),
            vpn_dns: Vec::new(),
            fwmark: 0,
            sni: String::new(),
            preferred_server: String::new(),
            connection_strategy: String::new(),
            bypass_method: String::new(),
            tunnel_lifetime: String::new(),
        }),
        Err(FptnRpcError::NotConnected)
    ));
    assert!(matches!(c.send_stop(), Err(FptnRpcError::NotConnected)));
    assert!(matches!(c.send_status(), Err(FptnRpcError::NotConnected)));
    assert!(matches!(
        c.send_check("token"),
        Err(FptnRpcError::NotConnected)
    ));
    assert!(matches!(
        c.send_probe("localhost", 443, 100),
        Err(FptnRpcError::NotConnected)
    ));
    assert!(matches!(
        c.send_domains("/tmp/domains.txt"),
        Err(FptnRpcError::NotConnected)
    ));
}

#[test]
fn drain_events_skips_whitespace_and_reports_bad_frames() {
    let mut c = FptnRpcClient::new("/tmp/nope-fptn.sock");
    c.read_buf.extend_from_slice(b"  \t \n");
    c.read_buf
        .extend_from_slice(&vec![b'x'; MAX_FRAME_BYTES + 1]);
    c.read_buf.push(b'\n');
    c.read_buf.extend_from_slice(&[0xff, 0xfe, b'\n']);
    let events = c.drain_events().unwrap();
    assert!(events.iter().any(|e| matches!(
        e,
        FptnEvent::Error {
            error: FptnRpcError::FrameTooLarge,
            ..
        }
    )));
    assert!(events.iter().any(|e| matches!(
        e,
        FptnEvent::Error {
            error: FptnRpcError::BadJson,
            ..
        }
    )));
}

#[test]
fn finish_connect_reports_refused_from_async_socket() {
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    drop(listener);
    let fd = unsafe {
        libc::socket(
            libc::AF_INET,
            libc::SOCK_STREAM | libc::SOCK_NONBLOCK | libc::SOCK_CLOEXEC,
            0,
        )
    };
    assert!(fd >= 0);
    let sa = libc::sockaddr_in {
        sin_family: libc::AF_INET as _,
        sin_port: port.to_be(),
        sin_addr: libc::in_addr {
            s_addr: u32::from(std::net::Ipv4Addr::LOCALHOST).to_be(),
        },
        sin_zero: [0; 8],
    };
    let rc = unsafe {
        libc::connect(
            fd,
            &sa as *const libc::sockaddr_in as *const libc::sockaddr,
            std::mem::size_of::<libc::sockaddr_in>() as libc::socklen_t,
        )
    };
    let _ = rc; // EINPROGRESS ожидаемо для неблокирующего сокета

    // Даем ядру время перевести сокет в ECONNREFUSED.
    thread::sleep(Duration::from_millis(20));
    let mut c = FptnRpcClient::new("/tmp/nope-fptn.sock");
    c.fd = Some(fd);
    c.connecting = true;
    match c.finish_connect() {
        Ok(false) => {}
        Ok(true) => panic!("refused connect must not succeed"),
        Err(e) => panic!("refused connect must not be an IO error: {e}"),
    }
}

#[test]
fn parse_event_covers_all_error_branches() {
    let events = [
        parse_event(r#"{"jsonrpc":"2.0","id":1,"method":"fptn.state","params":{}}"#),
        parse_event(r#"{"jsonrpc":"2.0","id":2,"method":"fptn.unknown","params":{}}"#),
        parse_event(r#"{"jsonrpc":"2.0","id":3}"#),
        parse_event(r#"{"jsonrpc":"2.0","result":{"rtt_ms":1}}"#),
        parse_event(r#"{"jsonrpc":"2.0","id":4,"result":{"rx_bytes":1,"state":5}}"#),
        parse_event(r#"{"jsonrpc":"2.0","id":5,"result":{"tun":5}}"#),
        parse_event(r#"{"jsonrpc":"2.0","id":6,"result":{"unknown":true}}"#),
    ];
    assert!(events.iter().all(|e| matches!(e, FptnEvent::Error { .. })));
    for needle in [
        "no result",
        "result without id",
        "unknown result",
        "missing state",
    ] {
        assert!(
            events.iter().any(|e| matches!(
                e,
                FptnEvent::Error {
                    error: FptnRpcError::BadResponse(m),
                    ..
                } if m.contains(needle)
            )),
            "missing {needle}"
        );
    }
}
