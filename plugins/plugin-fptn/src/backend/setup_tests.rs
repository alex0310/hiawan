//! Тесты настройки туннеля с инъецированными зависимостями.
//! Моки реализуют трейты транспорта/TUN здесь, не раздувая `backend.rs`.

use super::deps::{TunnelDeps, TunnelTun};
use super::*;
use crate::ctrl::AssignedIps;
use crate::transport::ws::Frame;
use std::cell::Cell;
use std::collections::VecDeque;
use std::io;
use std::net::{Ipv4Addr, Ipv6Addr};
use std::os::fd::RawFd;
use std::sync::mpsc;
use std::time::Duration;

#[derive(Clone, Copy, Default)]
struct Failures {
    login: bool,
    dns: bool,
    ws: bool,
    tun: bool,
    mtu: bool,
    ipv4: bool,
    up: bool,
}

struct FakeTun {
    failures: Failures,
}

impl RelayTun for FakeTun {
    fn raw_fd(&self) -> RawFd {
        -1
    }
    fn read_packet(&mut self, _buf: &mut [u8]) -> io::Result<usize> {
        Ok(0)
    }
    fn write_packet(&mut self, buf: &[u8]) -> io::Result<usize> {
        Ok(buf.len())
    }
}

impl TunnelTun for FakeTun {
    fn set_mtu(&mut self, _mtu: i32) -> io::Result<()> {
        if self.failures.mtu {
            return Err(io::Error::other("fake mtu failure"));
        }
        Ok(())
    }
    fn set_ipv4(&mut self, _addr: Ipv4Addr, _prefix: u8) -> io::Result<()> {
        if self.failures.ipv4 {
            return Err(io::Error::other("fake ipv4 failure"));
        }
        Ok(())
    }
    fn set_ipv6(&mut self, _addr: Ipv6Addr, _prefix: u8) -> io::Result<()> {
        Ok(())
    }
    fn set_up(&mut self) -> io::Result<()> {
        if self.failures.up {
            return Err(io::Error::other("fake up failure"));
        }
        Ok(())
    }
}

struct FakeWs {
    frames: VecDeque<Frame>,
}

impl RelayWs for FakeWs {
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
    fn send_binary(&mut self, _data: &[u8]) -> io::Result<()> {
        Ok(())
    }
    fn send_ping(&mut self, _data: &[u8]) -> io::Result<()> {
        Ok(())
    }
    fn send_pong(&mut self, _data: &[u8]) -> std::io::Result<()> {
        Ok(())
    }
}

#[derive(Clone)]
struct FakeDeps {
    failures: Failures,
    /// Пустые строки включают fallback DNS и IPv6-ветви.
    empty_dns: bool,
    assigned_v6: bool,
    reality: Cell<bool>,
}

impl FakeDeps {
    fn new() -> Self {
        Self {
            failures: Failures::default(),
            empty_dns: false,
            assigned_v6: false,
            reality: Cell::new(true),
        }
    }
}

impl TunnelDeps for FakeDeps {
    type Tun = FakeTun;
    type Ws = FakeWs;

    fn login(
        &self,
        _candidates: &[crate::config::ServerInfo],
        _sni: &str,
        _username: &str,
        _password: &str,
        reality: bool,
        _timeout: Duration,
        _fwmark: u32,
    ) -> Result<(crate::config::ServerInfo, String), String> {
        self.reality.set(reality);
        if self.failures.login {
            return Err("fake login failure".into());
        }
        let server = crate::config::ServerInfo {
            name: "fake".into(),
            host: "127.0.0.1".into(),
            port: 443,
            md5_fingerprint: String::new(),
            username: String::new(),
            password: String::new(),
        };
        Ok((server, "fake-token".into()))
    }

    fn dns(
        &self,
        _host: &str,
        _port: u16,
        _sni: &str,
        _token: &str,
        _reality: bool,
        _timeout: Duration,
        _fwmark: u32,
    ) -> io::Result<(String, String)> {
        if self.failures.dns {
            return Err(io::Error::other("fake dns failure"));
        }
        if self.empty_dns {
            return Ok((String::new(), String::new()));
        }
        Ok(("10.0.0.1".into(), "fd00::1".into()))
    }

    fn ws(
        &self,
        _host: &str,
        _port: u16,
        _sni: &str,
        _token: &str,
        _reality: bool,
        _fwmark: u32,
        _timeout: Duration,
    ) -> io::Result<(Self::Ws, AssignedIps)> {
        if self.failures.ws {
            return Err(io::Error::other("fake ws failure"));
        }
        let mut frames = VecDeque::new();
        frames.push_back(Frame::Close);
        let ips = if self.assigned_v6 {
            AssignedIps {
                ipv4: "10.9.0.2/24".into(),
                ipv6: "fd00::2/64".into(),
            }
        } else {
            AssignedIps {
                ipv4: "10.9.0.2".into(),
                ipv6: String::new(),
            }
        };
        Ok((FakeWs { frames }, ips))
    }

    fn open_tun(&self, _name: &str) -> io::Result<Self::Tun> {
        if self.failures.tun {
            return Err(io::Error::other("fake tun failure"));
        }
        Ok(FakeTun {
            failures: self.failures,
        })
    }
}

fn setup_err<D: TunnelDeps>(
    deps: &D,
    p: &StartParams,
    snap: &Arc<Mutex<TunnelSnapshot>>,
) -> String {
    match setup_tunnel_with(deps, p, snap) {
        Ok(_) => panic!("expected setup failure"),
        Err(e) => e,
    }
}

fn params() -> StartParams {
    StartParams {
        keepalive_idle: None,
        access_token: "fptn://eyJ2ZXJzaW9uIjoxLCJ1c2VybmFtZSI6InUiLCJwYXNzd29yZCI6InAiLCJzZXJ2ZXJzIjpbeyJuYW1lIjoiQSIsImhvc3QiOiIxLjIuMy40IiwicG9ydCI6NDQzfV19".into(),
        vpn_dns: Vec::new(),
        fwmark: 0x1000_0000,
        sni: String::new(),
        preferred_server: String::new(),
        connection_strategy: String::new(),
        bypass_method: String::new(),
        tunnel_lifetime: String::new(),
    }
}

#[test]
fn setup_with_injected_deps_reaches_every_stage() {
    let snap = Arc::new(Mutex::new(TunnelSnapshot::default()));
    let (result, _tun, _ws, assigned) =
        setup_tunnel_with(&FakeDeps::new(), &params(), &snap).unwrap();
    assert_eq!(result.tun, "tun-fptn0");
    assert_eq!(result.ipv4.as_deref(), Some("10.9.0.2/24"));
    assert_eq!(assigned.ip4, Some("10.9.0.2".parse().unwrap()));
    assert!(assigned.ip6.is_none());
    assert_eq!(result.dns, vec!["10.0.0.1", "fd00::1"]);
    assert_eq!(snap.lock().unwrap().state, "connected");

    // fallback DNS и IPv6-адрес назначения.
    let mut deps = FakeDeps::new();
    deps.empty_dns = true;
    deps.assigned_v6 = true;
    let (result, _, _, assigned) = setup_tunnel_with(&deps, &params(), &snap).unwrap();
    assert!(result.dns.is_empty());
    assert_eq!(result.ipv6.as_deref(), Some("fd00::2/64"));
    assert!(assigned.ip6.is_some());
}

#[test]
fn setup_with_injected_deps_reports_each_stage_failure() {
    let snap = Arc::new(Mutex::new(TunnelSnapshot::default()));
    let bad_token = StartParams {
        access_token: "not-a-token".into(),
        ..params()
    };
    assert!(setup_err(&FakeDeps::new(), &bad_token, &snap).contains("token"));

    let no_server = StartParams {
        preferred_server: "missing".into(),
        ..params()
    };
    assert!(setup_tunnel_with(&FakeDeps::new(), &no_server, &snap).is_err());

    for (failure, stage) in [
        (
            Failures {
                login: true,
                ..Failures::default()
            },
            "fake login",
        ),
        (
            Failures {
                dns: true,
                ..Failures::default()
            },
            "dns:",
        ),
        (
            Failures {
                ws: true,
                ..Failures::default()
            },
            "ws:",
        ),
        (
            Failures {
                tun: true,
                ..Failures::default()
            },
            "tun:",
        ),
        (
            Failures {
                mtu: true,
                ..Failures::default()
            },
            "mtu:",
        ),
        (
            Failures {
                ipv4: true,
                ..Failures::default()
            },
            "ipv4:",
        ),
        (
            Failures {
                up: true,
                ..Failures::default()
            },
            "tun up:",
        ),
    ] {
        let mut deps = FakeDeps::new();
        deps.failures = failure;
        let err = setup_err(&deps, &params(), &snap);
        assert!(err.contains(stage), "expected {stage}, got {err}");
    }
}

#[test]
fn worker_with_injected_deps_runs_success_path() {
    let stop = Arc::new(AtomicBool::new(false));
    let snap = Arc::new(Mutex::new(TunnelSnapshot::default()));
    let (tx, rx) = mpsc::channel();
    let worker_stop = Arc::clone(&stop);
    let worker_snap = Arc::clone(&snap);
    let deps = FakeDeps::new();
    let handle = std::thread::spawn(move || {
        worker_main_with(deps, params(), worker_stop, worker_snap, tx);
    });
    let result = rx.recv_timeout(Duration::from_secs(5)).unwrap();
    assert!(result.is_ok());
    stop.store(true, Ordering::Relaxed);
    handle.join().unwrap();
    assert_eq!(snap.lock().unwrap().state, "reconnecting");
}

#[test]
fn cidrs_without_prefix_use_defaults() {
    assert_eq!(
        parse_cidr("10.0.0.7", 24),
        Some(("10.0.0.7".parse().unwrap(), 24))
    );
    assert_eq!(
        parse_cidr_v6("fd00::7", 64),
        Some(("fd00::7".parse().unwrap(), 64))
    );
}

#[test]
fn real_deps_are_reachable_without_network() {
    use super::deps::RealTunnelDeps;

    let deps = RealTunnelDeps;
    assert!(deps
        .login(
            &[],
            "google.com",
            "u",
            "p",
            true,
            Duration::from_millis(1),
            0
        )
        .is_err());
    assert!(deps
        .dns("127.0.0.1", 1, "", "t", true, Duration::from_millis(1), 0)
        .is_err());
    assert!(deps
        .ws("127.0.0.1", 1, "", "t", true, 0, Duration::from_millis(1))
        .is_err());
    let _ = deps.open_tun("tun-no-such-device");

    let file = std::fs::File::open("/dev/null").unwrap();
    if let Ok(mut tun) = crate::tun::Tun::for_tests(file, "tun-test") {
        let _ = TunnelTun::set_mtu(&mut tun, 1500);
        let _ = TunnelTun::set_ipv4(&mut tun, "10.0.0.1".parse().unwrap(), 24);
        let _ = TunnelTun::set_ipv6(&mut tun, "fd00::1".parse().unwrap(), 64);
        let _ = TunnelTun::set_up(&mut tun);
    }

    // Покрываем конкретную мономорфизацию production-пути.
    let bad = StartParams {
        access_token: "not-a-token".into(),
        ..params()
    };
    let snap = Arc::new(Mutex::new(TunnelSnapshot::default()));
    assert!(setup_tunnel_with(&RealTunnelDeps, &bad, &snap).is_err());
}

#[test]
fn bypass_method_controls_reality_handshake() {
    let snap = Arc::new(Mutex::new(TunnelSnapshot::default()));
    let deps = FakeDeps::new();
    let obfuscation = StartParams {
        bypass_method: "obfuscation".into(),
        ..params()
    };
    setup_tunnel_with(&deps, &obfuscation, &snap).unwrap();
    assert!(!deps.reality.get());

    let deps2 = FakeDeps::new();
    setup_tunnel_with(&deps2, &params(), &snap).unwrap();
    assert!(deps2.reality.get());
}
