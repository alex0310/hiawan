use super::*;

#[test]
fn parse_cidr_cases() {
    assert_eq!(
        parse_cidr("10.0.0.1/24", 24),
        Some(("10.0.0.1".parse().unwrap(), 24))
    );
    assert_eq!(
        parse_cidr("10.0.0.1", 24),
        Some(("10.0.0.1".parse().unwrap(), 24))
    );
    assert_eq!(parse_cidr("", 24), None);
    assert_eq!(
        parse_cidr_v6("fd00::1/64", 64),
        Some(("fd00::1".parse().unwrap(), 64))
    );
    assert_eq!(parse_cidr_v6("", 64), None);
}

fn test_cfg() -> crate::config::ClientConfig {
    let json = r#"{"version":1,"service_name":"s","username":"u","password":"p","servers":[{"name":"A","host":"1.2.3.4","port":443},{"name":"B","host":"5.6.7.8","port":443}]}"#;
    let token = format!("fptn://{}", crate::util::base64_encode(json.as_bytes()));
    crate::config::ClientConfig::parse_token(&token).unwrap()
}

#[test]
fn select_login_target_defaults_to_google_com_sni() {
    let cfg = test_cfg();
    let (servers, sni) =
        select_login_target_with_strategy(&cfg, "", "", crate::strategy::Strategy::Rolling, 0)
            .unwrap();
    // В гонке участвуют все серверы токена, decoy — DNS-имя (никогда IP).
    assert_eq!(servers.len(), 2);
    assert_eq!(servers[0].host, "1.2.3.4");
    assert_eq!(servers[1].host, "5.6.7.8");
    assert_eq!(sni, "google.com");
}

#[test]
fn select_login_target_honours_preferences() {
    let cfg = test_cfg();
    let (servers, sni) = select_login_target_with_strategy(
        &cfg,
        "  b ",
        "decoy.example",
        crate::strategy::Strategy::Rolling,
        0,
    )
    .unwrap();
    assert_eq!(servers.len(), 1);
    assert_eq!(servers[0].host, "5.6.7.8");
    assert_eq!(sni, "decoy.example");
    assert!(select_login_target_with_strategy(
        &cfg,
        "missing",
        "",
        crate::strategy::Strategy::Rolling,
        0
    )
    .is_err());
}

#[test]
fn login_race_reports_empty_and_unreachable() {
    let sni = "google.com";
    assert!(login_race(&[], sni, "u", "p", true, Duration::from_millis(50), 0).is_err());

    let cfg = test_cfg();
    let (servers, _) =
        select_login_target_with_strategy(&cfg, "", "", crate::strategy::Strategy::Rolling, 0)
            .unwrap();
    // 127.0.0.1:1 refuses connections immediately; all workers fail fast.
    let down: Vec<crate::config::ServerInfo> = servers
        .into_iter()
        .map(|mut s| {
            s.host = "127.0.0.1".into();
            s.port = 1;
            s
        })
        .collect();
    assert!(login_race(&down, sni, "u", "p", true, Duration::from_millis(50), 0).is_err());
}

#[test]
fn snapshot_defaults_and_poll() {
    let mut b = RealFptnBackend::new();
    let s = b.status();
    assert_eq!(s.state, "down");
    let st = b.poll_state();
    assert_eq!(st.as_ref().map(|n| n.state.as_str()), Some("down"));
    assert!(b.poll_state().is_none());
    assert!(b.poll_stats().is_none());
}

fn empty_params() -> StartParams {
    StartParams {
        keepalive_idle: None,
        access_token: String::new(),
        vpn_dns: Vec::new(),
        fwmark: 0,
        sni: String::new(),
        preferred_server: String::new(),
        connection_strategy: String::new(),
        bypass_method: String::new(),
        tunnel_lifetime: String::new(),
    }
}

#[test]
fn default_backend_and_stop() {
    let mut b = RealFptnBackend::default();
    assert_eq!(b.status().state, "down");
    assert!(b.stop().unwrap());
    assert_eq!(b.status().state, "down");
    assert!(b.poll_state().is_some());
}

#[test]
fn start_reports_bad_token_from_worker() {
    let mut b = RealFptnBackend::new();
    let err = b.start(empty_params()).unwrap_err();
    assert!(err.starts_with("token: "), "{err}");
    assert_eq!(b.status().state, "error");
}

#[test]
fn start_reports_poisoned_snapshot() {
    let mut b = RealFptnBackend::new();
    let snap = Mutex::new(TunnelSnapshot::default());
    let _ = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        let _guard = snap.lock().unwrap();
        panic!("poison the snapshot lock");
    }));
    b.snap = Arc::new(snap);
    let err = b.start(empty_params()).unwrap_err();
    assert!(err.contains("poisoned"), "{err}");
}

#[test]
fn status_uses_started_at_and_counters() {
    let mut b = RealFptnBackend::new();
    {
        let mut g = b.snap.lock().unwrap();
        g.started_at = Some(Instant::now() - Duration::from_secs(3));
        g.rx_bytes = 7;
        g.tx_bytes = 8;
    }
    let s = b.status();
    assert_eq!(s.uptime_sec, 3);
    assert_eq!((s.rx_bytes, s.tx_bytes), (7, 8));
}

#[test]
fn setup_error_and_format_helpers() {
    assert_eq!(
        ctx("tun", Err::<(), _>(io::Error::other("boom"))).unwrap_err(),
        "tun: boom"
    );
    assert_eq!(ctx("x", Ok::<_, io::Error>(5)).unwrap(), 5);
    assert_eq!(ctx("x", Ok::<(), io::Error>(())).unwrap(), ());
    assert_eq!(
        ctx("tun", Err::<crate::tun::Tun, _>(io::Error::other("boom")))
            .err()
            .unwrap(),
        "tun: boom"
    );
    assert_eq!(
        ctx(
            "ws",
            Err::<crate::transport::ws::WsClient, _>(io::Error::other("boom"))
        )
        .err()
        .unwrap(),
        "ws: boom"
    );
    assert_eq!(
        ctx("dns", Err::<(String, String), _>(io::Error::other("boom"))).unwrap_err(),
        "dns: boom"
    );
    assert_eq!(
        ctx("cfg", Err::<String, _>(io::Error::other("boom"))).unwrap_err(),
        "cfg: boom"
    );
    assert_eq!(
        cidr_str(Some((std::net::Ipv4Addr::new(10, 0, 0, 1), 24))).as_deref(),
        Some("10.0.0.1/24")
    );
    assert_eq!(
        cidr_str(Some((std::net::Ipv6Addr::LOCALHOST, 64))).as_deref(),
        Some("::1/64")
    );
    assert_eq!(cidr_str(None::<(std::net::Ipv6Addr, u8)>), None);
    assert_eq!(spawn_error(io::Error::other("nope")), "nope");
}

#[test]
fn status_through_trait_object() {
    use crate::rpc::{FptnBackend, RpcServer};
    let mut backend = RealFptnBackend::new();
    let dyn_backend: &mut dyn FptnBackend = &mut backend;
    assert_eq!(dyn_backend.status().state, "down");
    let mut boxed: Box<dyn FptnBackend + Send> = Box::new(RealFptnBackend::new());
    assert_eq!(boxed.status().state, "down");
    let mut plain: Box<dyn FptnBackend> = Box::new(RealFptnBackend::new());
    assert_eq!(plain.status().state, "down");
    let with_send: &mut (dyn FptnBackend + Send) = &mut backend;
    assert_eq!(with_send.status().state, "down");
    let mut send_sync: Box<dyn FptnBackend + Send + Sync> = Box::new(RealFptnBackend::new());
    assert_eq!(send_sync.status().state, "down");

    // Poisoned snapshot: `status()` recovers via `PoisonError::into_inner`.
    let mut poisoned = RealFptnBackend::new();
    let snap = Mutex::new(TunnelSnapshot::default());
    let _ = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        let _guard = snap.lock().unwrap();
        panic!("poison the status snapshot");
    }));
    poisoned.snap = Arc::new(snap);
    assert_eq!(poisoned.status().state, "down");

    // Also instantiate the boxed trait-object vtable used by the real RPC server.
    let path = std::env::temp_dir().join(format!(
        "hiawan-fptn-backend-test-{}.sock",
        std::process::id()
    ));
    let path = path.to_string_lossy().to_string();
    let srv = RpcServer::bind_with_backend(&path, Box::new(RealFptnBackend::new())).unwrap();
    drop(srv);
    let _ = std::fs::remove_file(path);
}

// --- relay helpers (no TUN device / socket needed) ---

use std::collections::VecDeque;
use std::io;
use std::os::fd::RawFd;

use crate::transport::ws::Frame;

#[derive(Default)]
struct MockTun {
    packets: VecDeque<Vec<u8>>,
    written: Vec<Vec<u8>>,
}

impl RelayTun for MockTun {
    fn raw_fd(&self) -> RawFd {
        -1
    }
    fn read_packet(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        let Some(p) = self.packets.pop_front() else {
            return Ok(0);
        };
        let n = p.len().min(buf.len());
        buf[..n].copy_from_slice(&p[..n]);
        Ok(n)
    }
    fn write_packet(&mut self, buf: &[u8]) -> io::Result<usize> {
        self.written.push(buf.to_vec());
        Ok(buf.len())
    }
}

#[derive(Default)]
struct MockWs {
    sent: Vec<Vec<u8>>,
    frames: VecDeque<Frame>,
}

impl RelayWs for MockWs {
    fn raw_fd(&self) -> RawFd {
        -1
    }
    fn wants_write(&self) -> bool {
        false
    }
    fn read_tls_from_socket(&mut self) -> io::Result<usize> {
        Ok(0)
    }
    fn pull_plaintext(&mut self) -> io::Result<()> {
        Ok(())
    }
    fn flush_tls(&mut self) -> io::Result<()> {
        Ok(())
    }
    fn next_frame(&mut self) -> io::Result<Option<Frame>> {
        Ok(self.frames.pop_front())
    }
    fn send_binary(&mut self, data: &[u8]) -> io::Result<()> {
        self.sent.push(data.to_vec());
        Ok(())
    }
    fn send_ping(&mut self, _data: &[u8]) -> io::Result<()> {
        Ok(())
    }
    fn send_pong(&mut self, _data: &[u8]) -> std::io::Result<()> {
        Ok(())
    }
}

fn test_assigned() -> Assigned {
    Assigned {
        ip4: Some("10.8.0.2".parse().unwrap()),
        ip6: Some("fd00::2".parse().unwrap()),
    }
}

fn sample_v4() -> Vec<u8> {
    let mut p = vec![0u8; 20];
    p[0] = 0x45;
    p[2..4].copy_from_slice(&20u16.to_be_bytes());
    p[8] = 64;
    p[9] = 17;
    p[12..16].copy_from_slice(&[1, 2, 3, 4]);
    p[16..20].copy_from_slice(&[5, 6, 7, 8]);
    p
}

#[test]
fn set_state_and_rewrite_helpers() {
    let snap = Arc::new(Mutex::new(TunnelSnapshot::default()));
    set_state_simple(&snap, "reconnecting");
    assert_eq!(snap.lock().unwrap().state, "reconnecting");

    let a = test_assigned();
    let mut out4 = sample_v4();
    rewrite_outgoing(&mut out4, &a);
    assert_eq!(&out4[12..16], &[10, 8, 0, 2]);
    let mut in4 = sample_v4();
    rewrite_incoming(&mut in4, &a);
    assert_eq!(&in4[16..20], &[10, 8, 0, 2]);

    let mut out6 = vec![0u8; 40];
    out6[0] = 0x60;
    out6[6] = 17;
    rewrite_outgoing(&mut out6, &a);
    assert_eq!(&out6[8..24], &a.ip6.unwrap().octets());
    let mut in6 = vec![0u8; 40];
    in6[0] = 0x60;
    in6[6] = 17;
    rewrite_incoming(&mut in6, &a);
    assert_eq!(&in6[24..40], &a.ip6.unwrap().octets());

    rewrite_outgoing(&mut [], &a);
    rewrite_incoming(&mut [], &a);
    let mut v6 = vec![0u8; 40];
    v6[0] = 0x60;
    rewrite_outgoing(
        &mut v6,
        &Assigned {
            ip4: None,
            ip6: None,
        },
    );
    rewrite_incoming(
        &mut v6,
        &Assigned {
            ip4: None,
            ip6: None,
        },
    );
    let mut unknown = [0xf0u8; 2];
    rewrite_outgoing(&mut unknown, &a);
    rewrite_incoming(&mut unknown, &a);
}

#[test]
fn handle_ws_frame_covers_frame_kinds() {
    let a = test_assigned();
    let mut tun = MockTun::default();
    assert!(handle_ws_frame(&mut tun, Frame::Close, &a));
    assert!(!handle_ws_frame(&mut tun, Frame::Ping(vec![]), &a));
    assert!(!handle_ws_frame(&mut tun, Frame::Pong(vec![]), &a));
    assert!(!handle_ws_frame(&mut tun, Frame::Text(vec![]), &a));
    assert!(!handle_ws_frame(&mut tun, Frame::Binary(vec![0xff]), &a));

    let assign = crate::protocol::yaff::serialize_ip_assignment_message(b"10.8.0.2", b"fd00::2");
    assert!(!handle_ws_frame(&mut tun, Frame::Binary(assign), &a));
    let one = crate::protocol::yaff::serialize_ip_packet_message(&sample_v4(), None);
    assert!(!handle_ws_frame(&mut tun, Frame::Binary(one), &a));
    let payload = sample_v4();
    let batch =
        crate::protocol::yaff::serialize_batch_message(&[crate::protocol::yaff::IpPacketData {
            payload: &payload,
            padding_data: None,
        }])
        .unwrap();
    assert!(!handle_ws_frame(&mut tun, Frame::Binary(batch), &a));
    assert_eq!(tun.written.len(), 2);
}

#[test]
fn drain_and_flush_packet_batches() {
    let a = test_assigned();
    let mut tun = MockTun::default();
    tun.packets.push_back(sample_v4());
    let mut batch = Vec::new();
    let mut spare = Vec::new();
    let mut rbuf = [0u8; 2048];
    drain_tun(&mut tun, &mut batch, &mut spare, &mut rbuf, &a);
    assert_eq!(batch.len(), 1);
    assert_eq!(&batch[0][12..16], &[10, 8, 0, 2]);

    let mut ws = MockWs::default();
    flush_batch(&mut ws, &mut batch, &mut spare).unwrap();
    assert_eq!(ws.sent.len(), 1);
    assert_eq!(spare.len(), 1);
    assert!(batch.is_empty());

    let mut empty = Vec::new();
    let err = flush_batch(&mut ws, &mut empty, &mut spare).unwrap_err();
    assert!(err.to_string().contains("yaff serialize"));
}

#[test]
fn concrete_relay_paths() {
    use std::net::{TcpListener, TcpStream};

    let path = std::env::temp_dir().join(format!("hiawan-tun-relay-{}.bin", std::process::id()));
    let file = std::fs::OpenOptions::new()
        .read(true)
        .write(true)
        .create(true)
        .truncate(true)
        .open(&path)
        .unwrap();
    let mut tun = crate::tun::Tun::for_tests(file, "relay-test").unwrap();

    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let client = TcpStream::connect(listener.local_addr().unwrap()).unwrap();
    client.set_nonblocking(true).unwrap();
    let (server, _) = listener.accept().unwrap();
    let tls = crate::transport::tls::TlsStream::from_test_socket(client, "localhost").unwrap();
    let mut ws = crate::transport::ws::WsClient::from_stream(tls, Vec::new());

    // Exercise every concrete adapter method used by the relay.
    let _ = RelayTun::raw_fd(&tun);
    let mut buf = [0u8; 16];
    let _ = RelayTun::read_packet(&mut tun, &mut buf);
    let _ = RelayTun::write_packet(&mut tun, b"x");
    let _ = RelayWs::raw_fd(&ws);
    let _ = RelayWs::wants_write(&ws);
    let _ = RelayWs::read_tls_from_socket(&mut ws);
    let _ = RelayWs::pull_plaintext(&mut ws);
    let _ = RelayWs::flush_tls(&mut ws);
    let _ = RelayWs::next_frame(&mut ws);
    let _ = RelayWs::send_binary(&mut ws, b"x");
    let _ = RelayWs::send_ping(&mut ws, b"x");
    let _ = RelayWs::send_pong(&mut ws, b"x");

    let assigned = test_assigned();
    assert!(handle_ws_frame(&mut tun, Frame::Close, &assigned));
    let mut batch = Vec::new();
    let mut spare = Vec::new();
    drain_tun(
        &mut tun,
        &mut batch,
        &mut spare,
        &mut [0u8; 2048],
        &assigned,
    );
    let _ = flush_batch(&mut ws, &mut batch, &mut spare);

    let stop = Arc::new(AtomicBool::new(true));
    let snap = Arc::new(Mutex::new(TunnelSnapshot::default()));
    relay_loop(tun, ws, assigned, None, None, &stop, &snap);

    drop(server);
    let _ = std::fs::remove_file(path);
}

#[test]
fn relay_loop_exits_when_stopped() {
    let snap = Arc::new(Mutex::new(TunnelSnapshot::default()));
    let stop = Arc::new(AtomicBool::new(true));
    relay_loop(
        MockTun::default(),
        MockWs::default(),
        test_assigned(),
        None,
        None,
        &stop,
        &snap,
    );
}

#[path = "backend_extra_tests.rs"]
mod extra_tests;

#[test]
fn relay_answers_ws_ping_and_closes_on_close() {
    let a = test_assigned();
    let mut tun = MockTun::default();
    let mut ws = MockWs::default();
    assert!(!handle_ws_frame_pong(&mut tun, &mut ws, Frame::Ping(vec![]), &a).unwrap());
    assert!(handle_ws_frame_pong(&mut tun, &mut ws, Frame::Close, &a).unwrap());
}
