//! Тесты forwarding-логики dnsd.

use super::*;
use crate::config::DnsdConfig;
use hiawan_plugin_sdk::signal;
use std::net::UdpSocket as StdUdp;
use std::sync::Mutex;
use std::thread;

static SIG_LOCK: Mutex<()> = Mutex::new(());

fn sample_resp(id: u16) -> Vec<u8> {
    // minimal response: header + question + 1 A answer
    let mut p = vec![0u8; 12];
    p[0] = (id >> 8) as u8;
    p[1] = id as u8;
    p[2] = 0x81;
    p[3] = 0x00;
    p[4] = 0;
    p[5] = 1;
    p[6] = 0;
    p[7] = 1;
    // question: example.com A IN
    for l in ["example", "com"] {
        p.push(l.len() as u8);
        p.extend_from_slice(l.as_bytes());
    }
    p.push(0);
    p.extend_from_slice(&1u16.to_be_bytes());
    p.extend_from_slice(&1u16.to_be_bytes());
    // answer: pointer to 12
    p.extend_from_slice(&[0xC0, 12]);
    p.extend_from_slice(&1u16.to_be_bytes());
    p.extend_from_slice(&1u16.to_be_bytes());
    p.extend_from_slice(&60u32.to_be_bytes());
    p.extend_from_slice(&4u16.to_be_bytes());
    p.extend_from_slice(&[1, 2, 3, 4]);
    p
}

#[test]
fn forward_upstream_dispatches_dot_and_doh_variants() {
    use crate::config::Upstream;

    let addr: SocketAddr = "127.0.0.1:1".parse().unwrap();
    for upstream in [
        Upstream::Dot {
            addr,
            sni: "localhost".into(),
        },
        Upstream::Doh {
            addr,
            host: "example.com".into(),
            path: "/dns-query".into(),
            sni: "localhost".into(),
        },
    ] {
        let cfg = DnsdConfig {
            listen: "127.0.0.1:0".parse().unwrap(),
            upstreams: vec![upstream],
            fakeip: None,
        };
        let fwd = Forwarder::new(cfg, "/tmp/no-such-dns.sock".into());
        // Нет сервера: ветви选择 dispatch достигаются, ошибка ожидаема.
        let _ = fwd.forward_upstream(&[0u8; 12]);
    }
}

#[test]
fn bind_any_for_family() {
    let v4: SocketAddr = "1.2.3.4:53".parse().unwrap();
    let v6: SocketAddr = "[::1]:53".parse().unwrap();
    assert!(bind_any_for(v4).is_ipv4());
    assert!(bind_any_for(v6).is_ipv6());
}

#[test]
fn run_error_display() {
    let io_err = RunError::Io(io::Error::other("boom"));
    assert_eq!(io_err.to_string(), "io: boom");
    let cfg_err = RunError::Config("bad".into());
    assert_eq!(cfg_err.to_string(), "config: bad");
}

#[test]
fn dot_and_doh_cached_paths_with_local_listener() {
    crate::upstream_tls::seed_test_roots();
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    let server = thread::spawn(move || {
        for _ in 0..2 {
            if let Ok((sock, _)) = listener.accept() {
                drop(sock);
            }
        }
    });
    let cfg = DnsdConfig {
        listen: "127.0.0.1:0".parse().unwrap(),
        upstreams: Vec::new(),
        fakeip: None,
    };
    let fwd = Forwarder::new(cfg, "/tmp/no-such-dns.sock".into());
    let query = [0u8; 12];
    let _ = fwd.forward_dot_cached(addr, "localhost", &query);
    let _ = fwd.forward_doh_cached(addr, "example.com", "/dns-query", "localhost", &query);
    server.join().unwrap();
}

#[test]
fn forwarder_forwards_and_reports() {
    let _g = SIG_LOCK.lock().unwrap();
    hiawan_plugin_sdk::signal::install_default_handlers();
    let upstream = StdUdp::bind("127.0.0.1:0").unwrap();
    let up_addr = upstream.local_addr().unwrap();
    upstream
        .set_read_timeout(Some(Duration::from_secs(2)))
        .unwrap();
    let up = thread::spawn(move || {
        let mut b = [0u8; 1500];
        let (_n, src) = upstream.recv_from(&mut b).unwrap();
        upstream.send_to(&sample_resp(0x1234), src).unwrap();
    });

    let tmp = std::env::temp_dir().join(format!("hiawan-dnsd-fwd-{}-{}", std::process::id(), 1));
    let _ = std::fs::remove_dir_all(&tmp);
    std::fs::create_dir_all(&tmp).unwrap();
    let dns_path = tmp.join("dns.sock");
    let dns_listener = std::os::unix::net::UnixListener::bind(&dns_path).unwrap();
    dns_listener.set_nonblocking(true).unwrap();
    let dns_collect = thread::spawn(move || {
        let mut got = Vec::new();
        let deadline = std::time::Instant::now() + Duration::from_secs(2);
        while std::time::Instant::now() < deadline {
            match dns_listener.accept() {
                Ok((mut s, _)) => {
                    use std::io::Read;
                    let mut b = [0u8; 1024];
                    let _ = s.set_read_timeout(Some(Duration::from_millis(200)));
                    if let Ok(n) = s.read(&mut b) {
                        got.extend_from_slice(&b[..n]);
                    }
                    if got.windows(1).any(|_| got.contains(&b'\n')) {
                        break;
                    }
                }
                Err(e) if e.kind() == io::ErrorKind::WouldBlock => {
                    std::thread::sleep(Duration::from_millis(20));
                }
                Err(_) => break,
            }
        }
        got
    });

    let cfg = DnsdConfig {
        listen: "127.0.0.1:0".parse().unwrap(),
        upstreams: vec![Upstream::Udp(up_addr)],
        fakeip: None,
    };
    let fwd = Forwarder::new(cfg, dns_path.to_string_lossy().to_string());
    let sock = fwd.bind().unwrap();

    let client = StdUdp::bind("127.0.0.1:0").unwrap();
    client
        .set_read_timeout(Some(Duration::from_secs(2)))
        .unwrap();
    let mut q = vec![0u8; 12];
    q[5] = 1;
    for l in ["example", "com"] {
        q.push(l.len() as u8);
        q.extend_from_slice(l.as_bytes());
    }
    q.push(0);
    q.extend_from_slice(&1u16.to_be_bytes());
    q.extend_from_slice(&1u16.to_be_bytes());
    client.send_to(&q, sock.local_addr().unwrap()).unwrap();

    let mut buf = [0u8; 1500];
    let (n, src) = sock.recv_from(&mut buf).unwrap();
    let mut dns_client = UdsNdjsonClient::new(dns_path.to_string_lossy().to_string());
    fwd.handle_query(&sock, &buf[..n], src, &mut dns_client)
        .unwrap();

    let mut rbuf = [0u8; 1500];
    let (rn, _) = client.recv_from(&mut rbuf).unwrap();
    assert!(rn > 0);
    let got = dns_collect.join().unwrap();
    let got_s = String::from_utf8_lossy(&got);
    assert!(got_s.contains("\"domain\":\"example.com\""));
    assert!(got_s.contains("\"1.2.3.4\""));
    let _ = up.join();
    let _ = std::fs::remove_dir_all(&tmp);
}

#[test]
fn run_loop_stops_on_shutdown() {
    let _g = SIG_LOCK.lock().unwrap();
    signal::reset_shutdown_flag();
    let cfg = DnsdConfig {
        listen: "127.0.0.1:0".parse().unwrap(),
        upstreams: vec![Upstream::Udp("127.0.0.1:53".parse().unwrap())],
        fakeip: None,
    };
    let fwd = Forwarder::new(cfg, "/tmp/no-such-dns.sock".into());
    let sock = fwd.bind().unwrap();
    sock.set_read_timeout(Some(Duration::from_millis(50)))
        .unwrap();
    let h = thread::spawn(|| {
        std::thread::sleep(Duration::from_millis(80));
        signal::request_shutdown();
    });
    run_loop(&fwd, &sock, &signal::shutdown_requested).unwrap();
    let _ = h.join();
    signal::reset_shutdown_flag();
}

#[test]
fn cached_tls_connection_mismatch_is_discarded() {
    use crate::config::Upstream;
    use std::net::TcpListener;

    crate::upstream_tls::seed_test_roots();
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    let server = thread::spawn(move || {
        for _ in 0..6 {
            if let Ok((sock, _)) = listener.accept() {
                let _ = sock.set_read_timeout(Some(Duration::from_millis(50)));
            }
        }
    });
    let timeout = Duration::from_millis(200);
    let cfg = DnsdConfig {
        listen: "127.0.0.1:0".parse().unwrap(),
        upstreams: vec![Upstream::Dot {
            addr,
            sni: "localhost".into(),
        }],
        fakeip: None,
    };
    let fwd = Forwarder::new(cfg, "/tmp/no-such-dns.sock".into());
    let conn = crate::upstream_tls::connect_tls(addr, "localhost", timeout).unwrap();
    *fwd.dot_conn.borrow_mut() = Some(conn);

    let other: SocketAddr = "127.0.0.1:2".parse().unwrap();
    assert!(fwd
        .try_dot_cached(other, "localhost", &[0u8; 12], timeout)
        .unwrap()
        .is_none());
    assert!(fwd.dot_conn.borrow().is_none());

    let conn = crate::upstream_tls::connect_tls(addr, "localhost", timeout).unwrap();
    *fwd.dot_conn.borrow_mut() = Some(conn);
    assert!(fwd
        .try_dot_cached(addr, "other.example", &[0u8; 12], timeout)
        .unwrap()
        .is_none());
    assert!(fwd.dot_conn.borrow().is_none());

    let conn = crate::upstream_tls::connect_tls(addr, "localhost", timeout).unwrap();
    *fwd.dot_conn.borrow_mut() = Some(conn);
    assert!(fwd
        .try_doh_cached(other, "localhost", "example.com", "/dns-query", &[0u8; 12])
        .unwrap()
        .is_none());
    let conn = crate::upstream_tls::connect_tls(addr, "localhost", timeout).unwrap();
    *fwd.dot_conn.borrow_mut() = Some(conn);
    assert!(fwd
        .try_doh_cached(
            addr,
            "other.example",
            "example.com",
            "/dns-query",
            &[0u8; 12]
        )
        .unwrap()
        .is_none());
    assert!(fwd.dot_conn.borrow().is_none());
    drop(server);
}

#[test]
fn forward_upstream_falls_back_to_second_server() {
    // Порт 0 немаршрутизируем: send_to сразу вернёт ошибку без таймаута.
    let dead_addr: SocketAddr = "127.0.0.1:0".parse().unwrap();
    let live = StdUdp::bind("127.0.0.1:0").unwrap();
    let live_addr = live.local_addr().unwrap();
    live.set_read_timeout(Some(Duration::from_secs(2))).unwrap();
    let server = thread::spawn(move || {
        let mut buf = [0u8; 1500];
        let (n, src) = live.recv_from(&mut buf).unwrap();
        assert!(n >= 12);
        live.send_to(&sample_resp(0x4242), src).unwrap();
    });

    let cfg = DnsdConfig {
        listen: "127.0.0.1:0".parse().unwrap(),
        upstreams: vec![
            crate::config::Upstream::Udp(dead_addr),
            crate::config::Upstream::Udp(live_addr),
        ],
        fakeip: None,
    };
    let fwd = Forwarder::new(cfg, "/tmp/no-such-dns.sock".into());
    let resp = fwd.forward_upstream(&[0u8; 12]).unwrap().unwrap();
    assert_eq!(&resp[..2], &[0x42, 0x42]);
    server.join().unwrap();
}

#[test]
fn forward_upstream_reports_empty_pool() {
    let cfg = DnsdConfig {
        listen: "127.0.0.1:0".parse().unwrap(),
        upstreams: Vec::new(),
        fakeip: None,
    };
    let fwd = Forwarder::new(cfg, "/tmp/no-such-dns.sock".into());
    assert_eq!(fwd.forward_upstream(&[0u8; 12]).unwrap(), None);
}

fn resp_with_rcode(id: u16, rcode: u8) -> Vec<u8> {
    let mut p = sample_resp(id);
    p[3] = (p[3] & 0xF0) | (rcode & 0x0F);
    p
}

#[test]
fn forward_upstream_skips_error_rcode_response() {
    let bad = StdUdp::bind("127.0.0.1:0").unwrap();
    let bad_addr = bad.local_addr().unwrap();
    bad.set_read_timeout(Some(Duration::from_secs(2))).unwrap();
    let bad_srv = thread::spawn(move || {
        let mut buf = [0u8; 1500];
        let (_n, src) = bad.recv_from(&mut buf).unwrap();
        bad.send_to(&resp_with_rcode(0x1111, 3), src).unwrap();
    });
    let good = StdUdp::bind("127.0.0.1:0").unwrap();
    let good_addr = good.local_addr().unwrap();
    good.set_read_timeout(Some(Duration::from_secs(2))).unwrap();
    let good_srv = thread::spawn(move || {
        let mut buf = [0u8; 1500];
        let (_n, src) = good.recv_from(&mut buf).unwrap();
        good.send_to(&sample_resp(0x2222), src).unwrap();
    });

    let cfg = DnsdConfig {
        listen: "127.0.0.1:0".parse().unwrap(),
        upstreams: vec![
            crate::config::Upstream::Udp(bad_addr),
            crate::config::Upstream::Udp(good_addr),
        ],
        fakeip: None,
    };
    let fwd = Forwarder::new(cfg, "/tmp/no-such-dns.sock".into());
    let resp = fwd.forward_upstream(&[0u8; 12]).unwrap().unwrap();
    assert_eq!(&resp[..2], &[0x22, 0x22]);
    assert_eq!(dns_wire::rcode(&resp), 0);
    bad_srv.join().unwrap();
    good_srv.join().unwrap();
}

#[test]
fn forward_upstream_returns_error_response_when_all_fail_with_rcode() {
    let bad = StdUdp::bind("127.0.0.1:0").unwrap();
    let bad_addr = bad.local_addr().unwrap();
    bad.set_read_timeout(Some(Duration::from_secs(2))).unwrap();
    let srv = thread::spawn(move || {
        for _ in 0..2 {
            let mut buf = [0u8; 1500];
            let (_n, src) = bad.recv_from(&mut buf).unwrap();
            bad.send_to(&resp_with_rcode(0x3333, 3), src).unwrap();
        }
    });
    let cfg = DnsdConfig {
        listen: "127.0.0.1:0".parse().unwrap(),
        upstreams: vec![
            crate::config::Upstream::Udp(bad_addr),
            crate::config::Upstream::Udp(bad_addr),
        ],
        fakeip: None,
    };
    let fwd = Forwarder::new(cfg, "/tmp/no-such-dns.sock".into());
    let resp = fwd.forward_upstream(&[0u8; 12]).unwrap().unwrap();
    assert_eq!(dns_wire::rcode(&resp), 3);
    srv.join().unwrap();
}
