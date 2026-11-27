use std::os::fd::RawFd;

/// The subset of TUN operations used by the relay, so the packet path can be
/// tested with in-memory doubles instead of a privileged `/dev/net/tun`.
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

/// The subset of `WsClient` operations used by the relay.
trait RelayWs {
    fn raw_fd(&self) -> RawFd;
    fn wants_write(&self) -> bool;
    fn read_tls_from_socket(&mut self) -> std::io::Result<usize>;
    fn pull_plaintext(&mut self) -> std::io::Result<()>;
    fn flush_tls(&mut self) -> std::io::Result<()>;
    fn next_frame(&mut self) -> std::io::Result<Option<crate::transport::ws::Frame>>;
    fn send_binary(&mut self, data: &[u8]) -> std::io::Result<()>;
    fn send_ping(&mut self, data: &[u8]) -> std::io::Result<()>;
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
}

fn relay_loop<T: RelayTun, W: RelayWs>(
    mut tun: T,
    mut ws: W,
    assigned: Assigned,
    keepalive_idle: Option<u32>,
    lifetime: Option<std::time::Duration>,
    stop: &Arc<AtomicBool>,
    snap: &Arc<Mutex<TunnelSnapshot>>,
) {
    let tun_fd = tun.raw_fd();
    let mut batch: Vec<Vec<u8>> = Vec::with_capacity(64);
    let mut spare: Vec<Vec<u8>> = Vec::with_capacity(64);
    let mut rbuf = [0u8; 2048];
    let mut ka = crate::keepalive::Keepalive::from_idle_secs(Instant::now(), keepalive_idle);
    let started_at = Instant::now();
    while !stop.load(Ordering::Relaxed) {
        match lifetime {
            Some(limit) if started_at.elapsed() >= limit => {
                set_state_simple(snap, "reconnecting");
                return;
            }
            _ => {}
        }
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
        crate::transport::ws::Frame::Ping(_) => false, // WsClient may handle; safe to ignore
        crate::transport::ws::Frame::Pong(_) => false,
        crate::transport::ws::Frame::Text(_) => false,
    }
}

fn drain_tun<T: RelayTun>(
    tun: &mut T,
    batch: &mut Vec<Vec<u8>>,
    spare: &mut Vec<Vec<u8>>,
    rbuf: &mut [u8; 2048],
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

