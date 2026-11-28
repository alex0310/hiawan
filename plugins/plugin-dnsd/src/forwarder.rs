//! UDP DNS forwarder: listen -> upstream -> dns.sock NDJSON -> client.

use crate::config::{DnsdConfig, Upstream};
use crate::dns_wire;
use hiawan_plugin_sdk::json;
use hiawan_plugin_sdk::uds::UdsNdjsonClient;
use std::cell::RefCell;
use std::io;
use std::net::{SocketAddr, UdpSocket};
use std::time::Duration;

pub const READ_TIMEOUT_MS: u64 = 500;
pub const UPSTREAM_TIMEOUT_MS: u64 = 2000;

#[derive(Debug)]
pub enum RunError {
    Io(io::Error),
    Config(String),
}

impl std::fmt::Display for RunError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            RunError::Io(e) => write!(f, "io: {e}"),
            RunError::Config(e) => write!(f, "config: {e}"),
        }
    }
}

impl std::error::Error for RunError {}

pub struct Forwarder {
    pub cfg: DnsdConfig,
    pub dns_sock_path: String,
    dot_conn: RefCell<Option<crate::upstream_tls::TlsConn>>,
}

impl Forwarder {
    pub fn new(cfg: DnsdConfig, dns_sock_path: String) -> Self {
        Forwarder {
            cfg,
            dns_sock_path,
            dot_conn: RefCell::new(None),
        }
    }

    pub fn bind(&self) -> io::Result<UdpSocket> {
        let sock = UdpSocket::bind(self.cfg.listen)?;
        sock.set_read_timeout(Some(Duration::from_millis(READ_TIMEOUT_MS)))?;
        Ok(sock)
    }

    /// Обработать один DNS-запрос: форвард к upstream, парсинг ответа, NDJSON в dns.sock, ответ клиенту.
    pub fn handle_query(
        &self,
        sock: &UdpSocket,
        buf: &[u8],
        src: SocketAddr,
        dns_client: &mut UdsNdjsonClient,
    ) -> io::Result<()> {
        let resp = self.forward_upstream(buf)?;
        if let Some(resp) = resp {
            self.report_answer(&resp, dns_client);
            sock.send_to(&resp, src)?;
        }
        Ok(())
    }

    fn forward_upstream(&self, query: &[u8]) -> io::Result<Option<Vec<u8>>> {
        let upstream = match self.cfg.upstreams.first() {
            Some(u) => u.clone(),
            None => return Ok(None),
        };
        match upstream {
            Upstream::Udp(addr) => forward_udp(addr, query),
            Upstream::Dot { addr, sni } => self.forward_dot_cached(addr, &sni, query),
            Upstream::Doh {
                addr,
                host,
                path,
                sni,
            } => self.forward_doh_cached(addr, &host, &path, &sni, query),
        }
    }

    fn report_answer(&self, resp: &[u8], dns_client: &mut UdsNdjsonClient) {
        let Ok(ans) = dns_wire::parse_answer(resp) else {
            return;
        };
        let line = json::encode_dns_record(&ans.domain, &ans.ips, ans.ttl, ans.rcode);
        let _ = dns_client.send_line_reconnect(&line);
        dns_client.close();
    }

    fn forward_dot_cached(
        &self,
        addr: SocketAddr,
        sni: &str,
        query: &[u8],
    ) -> io::Result<Option<Vec<u8>>> {
        let timeout = Duration::from_millis(UPSTREAM_TIMEOUT_MS);
        if let Some(resp) = self.try_dot_cached(addr, sni, query, timeout)? {
            return Ok(resp);
        }
        let mut conn = crate::upstream_tls::connect_tls(addr, sni, timeout)?;
        let resp = crate::upstream_tls::forward_dot_conn(&mut conn.stream, query, timeout)?;
        if resp.is_some() {
            *self.dot_conn.borrow_mut() = Some(conn);
        }
        Ok(resp)
    }

    fn try_dot_cached(
        &self,
        addr: SocketAddr,
        sni: &str,
        query: &[u8],
        timeout: Duration,
    ) -> io::Result<Option<Option<Vec<u8>>>> {
        let mut cache = self.dot_conn.borrow_mut();
        let Some(conn) = cache.as_mut() else {
            return Ok(None);
        };
        if conn.addr != addr || conn.sni != sni {
            *cache = None;
            return Ok(None);
        }
        match crate::upstream_tls::forward_dot_conn(&mut conn.stream, query, timeout) {
            Ok(r) => Ok(Some(r)),
            Err(_) => {
                *cache = None;
                Ok(None)
            }
        }
    }

    fn forward_doh_cached(
        &self,
        addr: SocketAddr,
        host: &str,
        path: &str,
        sni: &str,
        query: &[u8],
    ) -> io::Result<Option<Vec<u8>>> {
        let timeout = Duration::from_millis(UPSTREAM_TIMEOUT_MS);
        if let Some(resp) = self.try_doh_cached(addr, sni, host, path, query)? {
            return Ok(resp);
        }
        let mut conn = crate::upstream_tls::connect_tls(addr, sni, timeout)?;
        let resp = crate::upstream_tls::forward_doh_conn(&mut conn.stream, host, path, query)?;
        if resp.is_some() {
            *self.dot_conn.borrow_mut() = Some(conn);
        }
        Ok(resp)
    }

    fn try_doh_cached(
        &self,
        addr: SocketAddr,
        sni: &str,
        host: &str,
        path: &str,
        query: &[u8],
    ) -> io::Result<Option<Option<Vec<u8>>>> {
        let mut cache = self.dot_conn.borrow_mut();
        let Some(conn) = cache.as_mut() else {
            return Ok(None);
        };
        if conn.addr != addr || conn.sni != sni {
            *cache = None;
            return Ok(None);
        }
        match crate::upstream_tls::forward_doh_conn(&mut conn.stream, host, path, query) {
            Ok(r) => Ok(Some(r)),
            Err(_) => {
                *cache = None;
                Ok(None)
            }
        }
    }
}

fn forward_udp(addr: SocketAddr, query: &[u8]) -> io::Result<Option<Vec<u8>>> {
    let us = UdpSocket::bind(bind_any_for(addr))?;
    us.set_read_timeout(Some(Duration::from_millis(UPSTREAM_TIMEOUT_MS)))?;
    us.send_to(query, addr)?;
    let mut buf = vec![0u8; dns_wire::MAX_DNS_UDP];
    match us.recv_from(&mut buf) {
        Ok((n, _)) => {
            buf.truncate(n);
            Ok(Some(buf))
        }
        Err(e) if e.kind() == io::ErrorKind::WouldBlock || e.kind() == io::ErrorKind::TimedOut => {
            Ok(None)
        }
        Err(e) => Err(e),
    }
}

pub fn bind_any_for(addr: SocketAddr) -> SocketAddr {
    if addr.is_ipv6() {
        "[::]:0".parse().unwrap()
    } else {
        "0.0.0.0:0".parse().unwrap()
    }
}

/// Главный цикл forwarder. Возвращает 0 при graceful shutdown.
pub fn run_loop(fwd: &Forwarder, sock: &UdpSocket, shutdown: &dyn Fn() -> bool) -> io::Result<()> {
    let mut buf = [0u8; dns_wire::MAX_DNS_UDP];
    let mut dns_client = UdsNdjsonClient::new(fwd.dns_sock_path.clone());
    while !shutdown() {
        match sock.recv_from(&mut buf) {
            Ok((n, src)) => {
                let _ = fwd.handle_query(sock, &buf[..n], src, &mut dns_client);
            }
            Err(e)
                if e.kind() == io::ErrorKind::WouldBlock
                    || e.kind() == io::ErrorKind::TimedOut
                    || e.kind() == io::ErrorKind::Interrupted =>
            {
                continue;
            }
            Err(e) => return Err(e),
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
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

        let tmp =
            std::env::temp_dir().join(format!("hiawan-dnsd-fwd-{}-{}", std::process::id(), 1));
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
}

#[cfg(test)]
mod extra_tests {
    use super::*;
    use crate::config::DnsdConfig;

    fn empty_forwarder() -> Forwarder {
        Forwarder::new(
            DnsdConfig {
                listen: "127.0.0.1:0".parse().unwrap(),
                upstreams: Vec::new(),
                fakeip: None,
            },
            "/tmp/hiawan-dnsd-extra.sock".into(),
        )
    }

    #[test]
    fn empty_upstreams_return_no_response() {
        let fwd = empty_forwarder();
        assert!(fwd.forward_upstream(b"query").unwrap().is_none());
        let sock = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
        let client = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
        let client_addr = client.local_addr().unwrap();
        assert!(fwd
            .handle_query(
                &sock,
                b"query",
                client_addr,
                &mut UdsNdjsonClient::new(std::path::PathBuf::from("x"))
            )
            .is_ok());
    }

    #[test]
    fn udp_upstream_timeout_returns_none() {
        let listener = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        drop(listener);
        let start = std::time::Instant::now();
        assert!(forward_udp(addr, b"query").unwrap().is_none());
        assert!(start.elapsed() < std::time::Duration::from_secs(3));
    }
}
