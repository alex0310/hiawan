// Relay TUN ↔ WebSocket. Перенесена логика upstream `relay.rs`:后者 читает
// один пакет за итерацию, всегда draining plaintext и отвечает на Ping.
// Маршрутизация/split-tunnel остаются в демоне, поэтому здесь нет
// `RouteManager`/`SplitTunnel`.

use std::os::fd::RawFd;

use crate::keepalive::{self, Action, Keepalive};
use crate::transport::poll::{poll_one, POLLIN};

/// Maximum number of IP packets read in a single TUN batch (upstream `kMaxReadBatch`).
const TUN_BATCH: usize = 64;

/// TUN operations needed by the relay (in-memory doubles in tests).
trait RelayTun {
    fn raw_fd(&self) -> RawFd;
    fn read_packet(&mut self, buf: &mut [u8]) -> std::io::Result<usize>;
    fn write_packet(&mut self, buf: &[u8]) -> std::io::Result<usize>;
}

impl RelayTun for crate::tun::Tun {
    fn raw_fd(&self) -> RawFd {
        crate::tun::Tun::raw_fd(self)
    }
    fn read_packet(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        std::io::Read::read(self, buf)
    }
    fn write_packet(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        std::io::Write::write(self, buf)
    }
}

/// WebSocket operations needed by the relay.
trait RelayWs {
    fn raw_fd(&self) -> RawFd;
    fn wants_write(&self) -> bool;
    fn read_tls_from_socket(&mut self) -> std::io::Result<usize>;
    fn pull_plaintext(&mut self) -> std::io::Result<()>;
    fn flush_tls(&mut self) -> std::io::Result<()>;
    fn next_frame(&mut self) -> std::io::Result<Option<crate::transport::ws::Frame>>;
    fn send_binary(&mut self, data: &[u8]) -> std::io::Result<()>;
    fn send_ping(&mut self, data: &[u8]) -> std::io::Result<()>;
    fn send_pong(&mut self, data: &[u8]) -> std::io::Result<()>;
}

impl RelayWs for crate::transport::ws::WsClient {
    fn raw_fd(&self) -> RawFd {
        crate::transport::ws::WsClient::raw_fd(self)
    }
    fn wants_write(&self) -> bool {
        crate::transport::ws::WsClient::wants_write(self)
    }
    fn read_tls_from_socket(&mut self) -> std::io::Result<usize> {
        crate::transport::ws::WsClient::read_tls_from_socket(self)
    }
    fn pull_plaintext(&mut self) -> std::io::Result<()> {
        crate::transport::ws::WsClient::pull_plaintext(self)
    }
    fn flush_tls(&mut self) -> std::io::Result<()> {
        crate::transport::ws::WsClient::flush_tls(self)
    }
    fn next_frame(&mut self) -> std::io::Result<Option<crate::transport::ws::Frame>> {
        crate::transport::ws::WsClient::next_frame(self)
    }
    fn send_binary(&mut self, data: &[u8]) -> std::io::Result<()> {
        crate::transport::ws::WsClient::send_binary(self, data)
    }
    fn send_ping(&mut self, data: &[u8]) -> std::io::Result<()> {
        crate::transport::ws::WsClient::send_ping(self, data)
    }
    fn send_pong(&mut self, data: &[u8]) -> std::io::Result<()> {
        crate::transport::ws::WsClient::send_pong(self, data)
    }
}

/// Rewrite the packet source to the server-assigned VPN address.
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

/// Rewrite the packet destination to the local TUN address (upstream `cfg.tun_ip`).
fn rewrite_incoming(pkt: &mut [u8], assigned: &Assigned) {
    if pkt.is_empty() {
        return;
    }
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

/// Serialize a batch of IP packets as one YAFF message.
fn flush_batch<W: RelayWs>(
    ws: &mut W,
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

/// Handle one WebSocket frame (legacy 3-arg form used by unit tests).
fn handle_ws_frame<T: RelayTun>(
    tun: &mut T,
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
                        let _ = tun.write_packet(&p);
                    }
                }
                crate::protocol::yaff::Incoming::IpPacket(mut p) => {
                    rewrite_incoming(&mut p, assigned);
                    let _ = tun.write_packet(&p);
                }
                crate::protocol::yaff::Incoming::Error { .. } => return true,
                crate::protocol::yaff::Incoming::IpAssignment { .. } => {}
            }
            false
        }
        crate::transport::ws::Frame::Close => true,
        crate::transport::ws::Frame::Ping(_)
        | crate::transport::ws::Frame::Pong(_)
        | crate::transport::ws::Frame::Text(_) => false,
    }
}

/// Same as above, but answers WebSocket pings (upstream `send_pong`).
fn handle_ws_frame_pong<T: RelayTun, W: RelayWs>(
    tun: &mut T,
    ws: &mut W,
    frame: crate::transport::ws::Frame,
    assigned: &Assigned,
) -> std::io::Result<bool> {
    if let crate::transport::ws::Frame::Ping(p) = &frame {
        ws.send_pong(p)?;
    }
    Ok(handle_ws_frame(tun, frame, assigned))
}

/// Drain up to 64 packets from TUN into the outgoing batch (unit-test helper).
fn drain_tun<T: RelayTun>(
    tun: &mut T,
    batch: &mut Vec<Vec<u8>>,
    spare: &mut Vec<Vec<u8>>,
    rbuf: &mut [u8],
    assigned: &Assigned,
) {
    for _ in 0..64 {
        match tun.read_packet(rbuf) {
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

fn set_state_simple(snap: &Arc<Mutex<TunnelSnapshot>>, state: &str) {
    if let Ok(mut g) = snap.lock() {
        g.state = state.to_string();
    }
}

/// Main TUN ↔ WS relay, matching upstream's polling order and frame handling.
fn relay_loop<T: RelayTun, W: RelayWs>(
    mut tun: T,
    mut ws: W,
    assigned: Assigned,
    keepalive_idle: Option<u32>,
    lifetime: Option<Duration>,
    stop: &Arc<AtomicBool>,
    snap: &Arc<Mutex<TunnelSnapshot>>,
) {
    let started = Instant::now();
    let idle = match keepalive_idle {
        Some(0) | None => Duration::from_secs(15),
        Some(secs) => Duration::from_secs(secs as u64),
    };
    let mut ka = Keepalive::with_intervals(started, idle, keepalive::dead_after_for(idle));
    let mut tun_buf = vec![0u8; 2048];
    let mut batch: Vec<Vec<u8>> = Vec::with_capacity(TUN_BATCH);
    let mut spare: Vec<Vec<u8>> = Vec::with_capacity(TUN_BATCH);

    while !stop.load(Ordering::Relaxed) {
        let now = Instant::now();
        if let Some(limit) = lifetime {
            if started.elapsed() >= limit {
                let _ = flush_batch(&mut ws, &mut batch, &mut spare);
                set_state_simple(snap, "reconnecting");
                return;
            }
        }

        let rev = match poll_one(tun.raw_fd(), POLLIN, Some(Duration::from_millis(100))) {
            Ok(v) => v,
            Err(ref e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(_) => break,
        };
        if rev & POLLIN != 0 {
            drain_tun(&mut tun, &mut batch, &mut spare, &mut tun_buf, &assigned);
        }
        if batch.len() >= TUN_BATCH {
            if flush_batch(&mut ws, &mut batch, &mut spare).is_err() {
                set_state_simple(snap, "error");
                return;
            }
            ka.sent(now);
        }

        // Always drain decrypted application frames, even when the socket had
        // no new readable bytes this iteration (TLS may buffer plaintext).
        if ws.pull_plaintext().is_err() {
            set_state_simple(snap, "error");
            return;
        }
        let mut close = false;
        loop {
            match ws.next_frame() {
                Ok(Some(frame)) => {
                    let is_pong = matches!(frame, crate::transport::ws::Frame::Pong(_));
                    ka.received(now, is_pong);
                    match handle_ws_frame_pong(&mut tun, &mut ws, frame, &assigned) {
                        Ok(true) => close = true,
                        Ok(false) => {}
                        Err(_) => close = true,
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
        if close {
            return;
        }

        let rev_ws = poll_one(ws.raw_fd(), POLLIN, Some(Duration::ZERO)).unwrap_or_default();
        if rev_ws & POLLIN != 0 {
            match ws.read_tls_from_socket() {
                Ok(0) => return,
                Ok(_) => {}
                Err(ref e) if e.kind() == std::io::ErrorKind::WouldBlock => {}
                Err(_) => {
                    set_state_simple(snap, "error");
                    return;
                }
            }
        }
        if ws.wants_write() {
            let _ = ws.flush_tls();
        }

        if !batch.is_empty() {
            if flush_batch(&mut ws, &mut batch, &mut spare).is_err() {
                set_state_simple(snap, "error");
                return;
            }
            ka.sent(now);
        }

        if let Action::Ping { .. } = ka.poll(now) {
            let _ = ws.send_ping(b"");
            let _ = ws.flush_tls();
            ka.sent(now);
        }
        if ka.dead(now) {
            set_state_simple(snap, "error");
            return;
        }
    }
}
