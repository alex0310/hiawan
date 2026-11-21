//! Реальный FPTN backend: фоновый поток туннеля + снимок состояния для RPC.

use crate::rpc::{FptnBackend, StartParams, StartResult, StateNotif, StatsNotif, StatusResult};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::{Duration, Instant};

#[derive(Clone, Debug)]
pub struct TunnelSnapshot {
    pub state: String,
    pub tun: Option<String>,
    pub ipv4: Option<String>,
    pub ipv6: Option<String>,
    pub peer: Option<String>,
    pub rx_bytes: u64,
    pub tx_bytes: u64,
    pub started_at: Option<Instant>,
    pub last_state_sent: String,
    pub last_stats_rx: u64,
    pub last_stats_tx: u64,
}

impl Default for TunnelSnapshot {
    fn default() -> Self {
        TunnelSnapshot {
            state: "down".into(),
            tun: None,
            ipv4: None,
            ipv6: None,
            peer: None,
            rx_bytes: 0,
            tx_bytes: 0,
            started_at: None,
            last_state_sent: String::new(),
            last_stats_rx: 0,
            last_stats_tx: 0,
        }
    }
}

pub struct RealFptnBackend {
    stop: Arc<AtomicBool>,
    snap: Arc<Mutex<TunnelSnapshot>>,
    worker: Option<thread::JoinHandle<()>>,
}

impl RealFptnBackend {
    pub fn new() -> Self {
        RealFptnBackend {
            stop: Arc::new(AtomicBool::new(false)),
            snap: Arc::new(Mutex::new(TunnelSnapshot::default())),
            worker: None,
        }
    }

    fn stop_worker(&mut self) {
        self.stop.store(true, Ordering::Relaxed);
        if let Some(h) = self.worker.take() {
            let _ = h.join();
        }
        self.stop.store(false, Ordering::Relaxed);
    }
}

impl Default for RealFptnBackend {
    fn default() -> Self {
        Self::new()
    }
}

impl Drop for RealFptnBackend {
    fn drop(&mut self) {
        self.stop_worker();
    }
}

impl FptnBackend for RealFptnBackend {
    fn start(&mut self, params: StartParams) -> Result<StartResult, String> {
        self.stop_worker();
        {
            let mut g = self
                .snap
                .lock()
                .map_err(|_| "snapshot lock poisoned".to_string())?;
            *g = TunnelSnapshot {
                state: "starting".into(),
                ..TunnelSnapshot::default()
            };
        }
        let stop = Arc::clone(&self.stop);
        let snap = Arc::clone(&self.snap);
        let (tx, rx) = std::sync::mpsc::channel::<Result<StartResult, String>>();
        let h = thread::Builder::new()
            .name("fptn-worker".into())
            .spawn(move || worker_main(params, stop, snap, tx))
            .map_err(|e| e.to_string())?;
        self.worker = Some(h);
        match rx.recv_timeout(Duration::from_secs(30)) {
            Ok(r) => r,
            Err(_) => {
                self.stop_worker();
                Err("fptn start timeout".into())
            }
        }
    }

    fn stop(&mut self) -> Result<bool, String> {
        self.stop_worker();
        if let Ok(mut g) = self.snap.lock() {
            g.state = "down".into();
            g.tun = None;
        }
        Ok(true)
    }

    fn status(&mut self) -> StatusResult {
        let g = self.snap.lock().unwrap_or_else(|e| e.into_inner());
        let uptime = g.started_at.map(|s| s.elapsed().as_secs()).unwrap_or(0);
        StatusResult {
            state: g.state.clone(),
            tun: g.tun.clone(),
            ipv4: g.ipv4.clone(),
            ipv6: g.ipv6.clone(),
            peer: g.peer.clone(),
            rx_bytes: g.rx_bytes,
            tx_bytes: g.tx_bytes,
            uptime_sec: uptime,
        }
    }

    fn poll_state(&mut self) -> Option<StateNotif> {
        let mut g = self.snap.lock().ok()?;
        if g.state == g.last_state_sent {
            return None;
        }
        g.last_state_sent = g.state.clone();
        Some(StateNotif {
            state: g.state.clone(),
            tun: g.tun.clone(),
            ipv4: g.ipv4.clone(),
            ipv6: g.ipv6.clone(),
            reason: None,
        })
    }

    fn poll_stats(&mut self) -> Option<StatsNotif> {
        let mut g = self.snap.lock().ok()?;
        if g.rx_bytes == g.last_stats_rx && g.tx_bytes == g.last_stats_tx {
            return None;
        }
        g.last_stats_rx = g.rx_bytes;
        g.last_stats_tx = g.tx_bytes;
        Some(StatsNotif {
            rx_bytes: g.rx_bytes,
            tx_bytes: g.tx_bytes,
        })
    }
}

fn worker_main(
    params: StartParams,
    stop: Arc<AtomicBool>,
    snap: Arc<Mutex<TunnelSnapshot>>,
    tx: std::sync::mpsc::Sender<Result<StartResult, String>>,
) {
    match setup_tunnel(&params, &snap) {
        Ok((result, tun, ws, assigned)) => {
            let _ = tx.send(Ok(result));
            relay_loop(tun, ws, assigned, &stop, &snap);
            if let Ok(mut g) = snap.lock() {
                g.state = "down".into();
            }
        }
        Err(e) => {
            if let Ok(mut g) = snap.lock() {
                g.state = "error".into();
            }
            let _ = tx.send(Err(e));
        }
    }
}

struct Assigned {
    ip4: Option<std::net::Ipv4Addr>,
    ip6: Option<std::net::Ipv6Addr>,
}

fn setup_tunnel(
    params: &StartParams,
    snap: &Arc<Mutex<TunnelSnapshot>>,
) -> Result<
    (
        StartResult,
        crate::tun::Tun,
        crate::transport::ws::WsClient,
        Assigned,
    ),
    String,
> {
    let cfg = crate::config::ClientConfig::parse_token(&params.access_token)
        .map_err(|e| format!("token: {e}"))?;
    let server = cfg.servers.first().ok_or("no servers in token")?.clone();
    let sni = server.host.clone();
    let reality = true;
    let token = crate::api::login_with_mark(
        &server.host,
        server.port,
        &sni,
        &cfg.username,
        &cfg.password,
        reality,
        Duration::from_secs(10),
        params.fwmark,
    )
    .map_err(|e| format!("login: {e}"))?;
    let (dns4, dns6) = crate::api::dns_with_mark(
        &server.host,
        server.port,
        &sni,
        &token,
        reality,
        Duration::from_secs(10),
        params.fwmark,
    )
    .map_err(|e| format!("dns: {e}"))?;
    let mut ctrl = crate::ctrl::Controller::new_with_mark(
        &server.host,
        server.port,
        &sni,
        &token,
        reality,
        params.fwmark,
    );
    let ws = ctrl
        .connect_ws(None, None, Duration::from_secs(10))
        .map_err(|e| format!("ws: {e}"))?;
    let a = ctrl.assigned().ok_or("no IP assignment")?;
    let tun_name = "tun-fptn0".to_string();
    let tun = crate::tun::Tun::open(&tun_name).map_err(|e| format!("tun: {e}"))?;
    tun.set_mtu(1400).map_err(|e| format!("mtu: {e}"))?;
    let ipv4 = parse_cidr(&a.ipv4, 24);
    let ipv6 = parse_cidr_v6(&a.ipv6, 64);
    if let Some((ip, pfx)) = ipv4 {
        tun.set_ipv4(ip, pfx).map_err(|e| format!("ipv4: {e}"))?;
    }
    if let Some((ip, pfx)) = ipv6 {
        let _ = tun.set_ipv6(ip, pfx);
    }
    tun.set_up().map_err(|e| format!("tun up: {e}"))?;
    let ipv4_str = ipv4.map(|(ip, p)| format!("{ip}/{p}"));
    let ipv6_str = ipv6.map(|(ip, p)| format!("{ip}/{p}"));
    let peer = format!("{}:{}", server.host, server.port);
    let mut dns_out = params.vpn_dns.clone();
    if dns_out.is_empty() {
        if !dns4.is_empty() {
            dns_out.push(dns4);
        }
        if !dns6.is_empty() {
            dns_out.push(dns6);
        }
    }
    let assigned = Assigned {
        ip4: ipv4.map(|(ip, _)| ip),
        ip6: ipv6.map(|(ip, _)| ip),
    };
    if let Ok(mut g) = snap.lock() {
        g.state = "connected".into();
        g.tun = Some(tun_name.clone());
        g.ipv4 = ipv4_str.clone();
        g.ipv6 = ipv6_str.clone();
        g.peer = Some(peer.clone());
        g.started_at = Some(Instant::now());
    }
    let result = StartResult {
        tun: tun_name,
        ipv4: ipv4_str,
        ipv6: ipv6_str,
        peer: Some(peer),
        dns: dns_out,
    };
    Ok((result, tun, ws, assigned))
}

fn parse_cidr(s: &str, default_pfx: u8) -> Option<(std::net::Ipv4Addr, u8)> {
    let s = s.trim();
    if s.is_empty() {
        return None;
    }
    if let Some((ip, pfx)) = s.split_once('/') {
        let ip = ip.parse().ok()?;
        let pfx = pfx.parse().ok().unwrap_or(default_pfx);
        return Some((ip, pfx));
    }
    Some((s.parse().ok()?, default_pfx))
}

fn parse_cidr_v6(s: &str, default_pfx: u8) -> Option<(std::net::Ipv6Addr, u8)> {
    let s = s.trim();
    if s.is_empty() {
        return None;
    }
    if let Some((ip, pfx)) = s.split_once('/') {
        let ip = ip.parse().ok()?;
        let pfx = pfx.parse().ok().unwrap_or(default_pfx);
        return Some((ip, pfx));
    }
    Some((s.parse().ok()?, default_pfx))
}

fn relay_loop(
    mut tun: crate::tun::Tun,
    mut ws: crate::transport::ws::WsClient,
    assigned: Assigned,
    stop: &Arc<AtomicBool>,
    snap: &Arc<Mutex<TunnelSnapshot>>,
) {
    let tun_fd = tun.raw_fd();
    let mut batch: Vec<Vec<u8>> = Vec::with_capacity(64);
    let mut spare: Vec<Vec<u8>> = Vec::with_capacity(64);
    let mut rbuf = [0u8; 2048];
    let mut ka = crate::keepalive::Keepalive::new(Instant::now());
    while !stop.load(Ordering::Relaxed) {
        let ws_fd = ws.raw_fd();
        let mut pfds = [
            libc::pollfd {
                fd: tun_fd,
                events: libc::POLLIN,
                revents: 0,
            },
            libc::pollfd {
                fd: ws_fd,
                events: libc::POLLIN,
                revents: 0,
            },
        ];
        if ws.wants_write() {
            pfds[1].events |= libc::POLLOUT;
        }
        let pr = unsafe { libc::poll(pfds.as_mut_ptr(), 2, 250) };
        if pr < 0 {
            let e = std::io::Error::last_os_error();
            if e.kind() == std::io::ErrorKind::Interrupted {
                continue;
            }
            break;
        }
        let now = Instant::now();
        if pfds[1].revents & (libc::POLLIN | libc::POLLHUP | libc::POLLERR) != 0 {
            let _ = ws.read_tls_from_socket();
            let _ = ws.pull_plaintext();
        }
        if pfds[1].revents & libc::POLLOUT != 0 {
            let _ = ws.flush_tls();
        }

        loop {
            match ws.next_frame() {
                Ok(Some(frame)) => {
                    ka.received(now, matches!(frame, crate::transport::ws::Frame::Pong(_)));
                    if handle_ws_frame(&mut tun, frame, &assigned) {
                        set_state_simple(snap, "down");
                        return;
                    }
                    if let Ok(mut g) = snap.lock() {
                        g.rx_bytes = g.rx_bytes.saturating_add(1);
                    }
                }
                Ok(None) => break,
                Err(_) => {
                    set_state_simple(snap, "error");
                    return;
                }
            }
        }

        if pfds[0].revents & libc::POLLIN != 0 {
            drain_tun(&mut tun, &mut batch, &mut spare, &mut rbuf, &assigned);
        }
        if !batch.is_empty() {
            if flush_batch(&mut ws, &mut batch, &mut spare).is_err() {
                set_state_simple(snap, "error");
                return;
            }
            if let Ok(mut g) = snap.lock() {
                g.tx_bytes = g.tx_bytes.saturating_add(1);
            }
            ka.sent(Instant::now());
        }
        if ws.wants_write() {
            let _ = ws.flush_tls();
        }

        match ka.poll(Instant::now()) {
            crate::keepalive::Action::Ping { .. } => {
                let _ = ws.send_ping(b"");
                let _ = ws.flush_tls();
                ka.sent(Instant::now());
            }
            crate::keepalive::Action::None => {}
        }
        if ka.dead(Instant::now()) {
            if let Ok(mut g) = snap.lock() {
                g.state = "reconnecting".into();
            }
            set_state_simple(snap, "error");
            return;
        }
    }
}

fn set_state_simple(snap: &Arc<Mutex<TunnelSnapshot>>, state: &str) {
    if let Ok(mut g) = snap.lock() {
        g.state = state.to_string();
    }
}

fn handle_ws_frame(
    tun: &mut crate::tun::Tun,
    frame: crate::transport::ws::Frame,
    assigned: &Assigned,
) -> bool {
    match frame {
        crate::transport::ws::Frame::Binary(data) => {
            let Some(msg) = crate::protocol::yaff::parse_message(&data) else {
                return false;
            };
            match msg {
                crate::protocol::yaff::Incoming::Batch(pkts) => {
                    for mut p in pkts {
                        rewrite_incoming(&mut p, assigned);
                        let _ = std::io::Write::write(tun, &p);
                    }
                }
                crate::protocol::yaff::Incoming::IpPacket(mut p) => {
                    rewrite_incoming(&mut p, assigned);
                    let _ = std::io::Write::write(tun, &p);
                }
                crate::protocol::yaff::Incoming::Error { .. } => return true,
                crate::protocol::yaff::Incoming::IpAssignment { .. } => {}
            }
            false
        }
        crate::transport::ws::Frame::Close => true,
        crate::transport::ws::Frame::Ping(_) => false, // WsClient may handle; safe to ignore
        crate::transport::ws::Frame::Pong(_) => false,
        crate::transport::ws::Frame::Text(_) => false,
    }
}

fn drain_tun(
    tun: &mut crate::tun::Tun,
    batch: &mut Vec<Vec<u8>>,
    spare: &mut Vec<Vec<u8>>,
    rbuf: &mut [u8; 2048],
    assigned: &Assigned,
) {
    for _ in 0..64 {
        match std::io::Read::read(tun, rbuf) {
            Ok(n) if n > 0 => {
                let mut buf = spare.pop().unwrap_or_else(|| Vec::with_capacity(2048));
                buf.clear();
                buf.extend_from_slice(&rbuf[..n]);
                rewrite_outgoing(&mut buf, assigned);
                batch.push(buf);
            }
            _ => break,
        }
    }
}

fn flush_batch(
    ws: &mut crate::transport::ws::WsClient,
    batch: &mut Vec<Vec<u8>>,
    spare: &mut Vec<Vec<u8>>,
) -> std::io::Result<()> {
    let refs: Vec<crate::protocol::yaff::IpPacketData<'_>> = batch
        .iter()
        .map(|p| crate::protocol::yaff::IpPacketData {
            payload: p.as_slice(),
            padding_data: None,
        })
        .collect();
    let data = crate::protocol::yaff::serialize_batch_message(&refs)
        .ok_or_else(|| std::io::Error::other("yaff serialize"))?;
    ws.send_binary(&data)?;
    for mut b in batch.drain(..) {
        b.clear();
        spare.push(b);
    }
    Ok(())
}

fn rewrite_outgoing(pkt: &mut [u8], assigned: &Assigned) {
    if pkt.is_empty() {
        return;
    }
    match pkt[0] >> 4 {
        4 => {
            if let Some(ip) = assigned.ip4 {
                crate::ip::set_src_ipv4(pkt, ip);
            }
        }
        6 => {
            if let Some(ip) = assigned.ip6 {
                crate::ip::set_src_ipv6(pkt, ip);
            }
        }
        _ => {}
    }
}

fn rewrite_incoming(pkt: &mut [u8], assigned: &Assigned) {
    if pkt.is_empty() {
        return;
    }
    // rewrite dst to local tun address - assigned IPs are the tun-local VPN IPs
    match pkt[0] >> 4 {
        4 => {
            if let Some(ip) = assigned.ip4 {
                crate::ip::set_dst_ipv4(pkt, ip);
            }
        }
        6 => {
            if let Some(ip) = assigned.ip6 {
                crate::ip::set_dst_ipv6(pkt, ip);
            }
        }
        _ => {}
    }
}

#[cfg(test)]
mod tests {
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
}
