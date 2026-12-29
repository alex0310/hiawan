//! UDP DNS forwarder: listen -> upstream -> dns.sock NDJSON -> client.

use crate::config::{DnsdConfig, Upstream};
use crate::dns_wire;
use hiawan_plugin_sdk::json;
use hiawan_plugin_sdk::uds::UdsNdjsonClient;
use std::cell::RefCell;
use std::collections::HashMap;
use std::io;
use std::net::{SocketAddr, UdpSocket};
use std::time::Duration;

pub const READ_TIMEOUT_MS: u64 = 500;
/// Таймаут одного upstream. Небольшой намеренно: при отказе основного DoH
/// failover должен успеть перебрать остальные до таймаута dnsmasq (~5 c).
pub const UPSTREAM_TIMEOUT_MS: u64 = 700;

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

type ConnKey = (SocketAddr, String, String);

pub struct Forwarder {
    pub cfg: DnsdConfig,
    pub dns_sock_path: String,
    conns: RefCell<HashMap<ConnKey, crate::upstream_tls::TlsConn>>,
}

impl Forwarder {
    pub fn new(cfg: DnsdConfig, dns_sock_path: String) -> Self {
        Forwarder {
            cfg,
            dns_sock_path,
            conns: RefCell::new(HashMap::new()),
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

    /// Пробовать серверы по порядку: первый рабочий отвечает, остальные —
    /// аварийный резерв. Ошибка одного upstream и ответ с кодом ошибки
    /// (NXDOMAIN/SERVFAIL/REFUSED) не обрывают запрос: пробуем следующий
    /// сервер, а ошибочный ответ оставляем только как fallback, если все
    /// upstream-ы не дали успешного ответа.
    fn forward_upstream(&self, query: &[u8]) -> io::Result<Option<Vec<u8>>> {
        if self.cfg.upstreams.is_empty() {
            return Ok(None);
        }
        let mut last_err = None;
        let mut error_resp = None;
        for upstream in &self.cfg.upstreams {
            let result = match upstream.clone() {
                Upstream::Udp(addr) => forward_udp(addr, query),
                Upstream::Dot { addr, sni } => self.forward_dot_cached(addr, &sni, query),
                Upstream::Doh {
                    addr,
                    host,
                    path,
                    sni,
                } => self.forward_doh_cached(addr, &host, &path, &sni, query),
            };
            match result {
                Ok(Some(resp)) => {
                    if dns_wire::rcode(&resp) == 0 {
                        return Ok(Some(resp));
                    }
                    if error_resp.is_none() {
                        error_resp = Some(resp);
                    }
                }
                Ok(None) => continue,
                Err(e) => last_err = Some(e),
            }
        }
        if error_resp.is_some() {
            return Ok(error_resp);
        }
        match last_err {
            Some(e) => Err(e),
            None => Ok(None),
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
            let key = (addr, sni.to_string(), String::new());
            self.conns.borrow_mut().insert(key, conn);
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
        let key = (addr, sni.to_string(), String::new());
        let mut cache = self.conns.borrow_mut();
        let Some(conn) = cache.get_mut(&key) else {
            return Ok(None);
        };
        match crate::upstream_tls::forward_dot_conn(&mut conn.stream, query, timeout) {
            Ok(r) => Ok(Some(r)),
            Err(_) => {
                cache.remove(&key);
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
            let key = (addr, sni.to_string(), format!("{host}{path}"));
            self.conns.borrow_mut().insert(key, conn);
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
        let key = (addr, sni.to_string(), format!("{host}{path}"));
        let mut cache = self.conns.borrow_mut();
        let Some(conn) = cache.get_mut(&key) else {
            return Ok(None);
        };
        match crate::upstream_tls::forward_doh_conn(&mut conn.stream, host, path, query) {
            Ok(r) => Ok(Some(r)),
            Err(_) => {
                cache.remove(&key);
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
#[path = "forwarder_tests.rs"]
mod tests;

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
