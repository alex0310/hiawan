/// Feed ciphertext read from the socket into `conn`, appending whatever gets
/// decrypted to `plain`.
///
/// rustls bounds *two* inbound buffers, and a single `read()` can overflow
/// either one, so both have to be drained on every iteration:
///
/// * the record deframer, capped at `MAX_WIRE_SIZE` (18 437 B in rustls 0.23) —
///   drained by [`ClientConnection::process_new_packets`]; and
/// * the decrypted-plaintext buffer, capped at 16 KiB
///   (`DEFAULT_RECEIVED_PLAINTEXT_LIMIT`) — drained by [`drain_plaintext`].
///
/// `read_tls` refuses to continue once either buffer is full: the deframer
/// reports "message buffer full", the plaintext buffer "received plaintext
/// buffer full". A single socket read on a busy tunnel easily delivers 64 KiB,
/// so a burst from the server trips one of them and tears the tunnel down a few
/// seconds after the first real traffic — exactly the
/// `tunnel: read error: message buffer full` / `received plaintext buffer full`
/// reconnect loop seen on the router. Draining both buffers as we go keeps room
/// for the next `read_tls` and is what makes the read path resilient.
fn feed_ciphertext(
    conn: &mut ClientConnection,
    plain: &mut Vec<u8>,
    data: &[u8],
) -> io::Result<()> {
    let mut rest = data;
    while !rest.is_empty() {
        // `read_tls` consumes what the deframer can hold, so every iteration
        // makes room for the next one.
        if conn.read_tls(&mut rest)? == 0 {
            // Nothing was consumed: rustls cannot take more until the buffered
            // records are processed, and processing freed nothing. Give up
            // instead of spinning.
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "TLS receive buffer is full",
            ));
        }
        conn.process_new_packets()
            .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e.to_string()))?;
        drain_plaintext(conn, plain)?;
    }
    Ok(())
}

fn build_config() -> Arc<ClientConfig> {
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let schemes = provider
        .signature_verification_algorithms
        .supported_schemes();
    let _: &CryptoProvider = &provider;
    let mut cfg = ClientConfig::builder_with_provider(provider)
        .with_protocol_versions(&[&rustls::version::TLS13])
        .expect("supported TLS version")
        .dangerous()
        .with_custom_certificate_verifier(Arc::new(AcceptAny { schemes }))
        .with_no_client_auth();
    cfg.resumption = Resumption::in_memory_sessions(4);
    cfg.max_fragment_size = Some(4096);
    Arc::new(cfg)
}

/// Upstream `GenerateFptnKey(ts)` = first 4 bytes of `SHA1(htonl(ts))`.
fn fptn_session_key(ts: u32) -> [u8; FPTN_KEY_LEN] {
    let digest = ring::digest::digest(&ring::digest::SHA1_FOR_LEGACY_USE_ONLY, &ts.to_be_bytes());
    let mut key = [0u8; FPTN_KEY_LEN];
    key.copy_from_slice(&digest.as_ref()[..FPTN_KEY_LEN]);
    key
}

fn server_name(name: &str) -> io::Result<ServerName<'static>> {
    ServerName::try_from(name.to_string())
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "invalid SNI"))
}

/// Build a genuine TLS 1.3 ClientHello (via rustls) and stamp the reality-mode
/// decoy key into its legacy session id. The decoy domain sees this real
/// fingerprint, so it answers with a genuine ServerHello.
fn build_decoy_hello(sni: &str) -> io::Result<Vec<u8>> {
    let mut conn = ClientConnection::new(build_config(), server_name(sni)?)
        .map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, e.to_string()))?;
    let mut hello = Vec::new();
    while conn.wants_write() {
        conn.write_tls(&mut hello)?;
    }
    if hello.len() >= SESSION_ID_LEN_OFFSET + 1 + SESSION_ID_LEN
        && hello[SESSION_ID_LEN_OFFSET] as usize == SESSION_ID_LEN
    {
        let key = fptn_session_key(now_timestamp());
        let base = SESSION_ID_LEN_OFFSET + 1 + DECOY_KEY_SHIFT;
        hello[base..base + FPTN_KEY_LEN].copy_from_slice(&key);
    } else {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "rustls ClientHello has no 32-byte legacy session id",
        ));
    }
    Ok(hello)
}

/// Retry a blocking syscall that a signal handler interrupted.
///
/// A socket with `SO_RCVTIMEO`/`SO_SNDTIMEO` set is *never* restarted after a
/// signal handler runs (POSIX), so a stray signal — e.g. `SIGCHLD` from the
/// `sysctl` children the routing setup spawns — surfaces as `EINTR` instead of
/// resuming the read. Upstream (Boost.Asio) retries such calls transparently;
/// without the retry an interrupted login is reported as a failed attempt, which
/// is what produced the `Interrupted system call (os error 4)` warnings on the
/// router.
fn eintr_retry<T>(mut step: impl FnMut() -> io::Result<T>) -> io::Result<T> {
    loop {
        match step() {
            Err(ref e) if e.kind() == io::ErrorKind::Interrupted => continue,
            other => return other,
        }
    }
}

/// Run one handshake I/O step, retrying on `EINTR` (see [`eintr_retry`]).
///
/// The handshake runs on a blocking socket that has `SO_RCVTIMEO`/`SO_SNDTIMEO`
/// set, so an expired socket timeout surfaces as `WouldBlock`/`EAGAIN`, which
/// Rust prints as "Resource temporarily unavailable (os error 11)". That reads
/// like a broken descriptor and hides the real cause (the server did not answer
/// in time), so report handshake timeouts explicitly instead. The error still
/// propagates as `TimedOut`, exactly where the raw `EAGAIN` used to.
fn handshake_io<T>(op: &str, mut step: impl FnMut() -> io::Result<T>) -> io::Result<T> {
    loop {
        match step() {
            Err(ref e) if e.kind() == io::ErrorKind::Interrupted => continue,
            Err(e) => {
                return Err(match e.kind() {
                    io::ErrorKind::WouldBlock | io::ErrorKind::TimedOut => io::Error::new(
                        io::ErrorKind::TimedOut,
                        format!("TLS handshake {} timeout", op),
                    ),
                    _ => e,
                })
            }
            Ok(v) => return Ok(v),
        }
    }
}

/// Best-effort TCP keep-alive, mirroring upstream (`keep_alive(true)` plus a
/// `tcp_keepalive` option). The application-level WebSocket pings are what
/// actually keep the NAT mapping alive; this is a second line of defence.
#[cfg(target_os = "linux")]
fn set_tcp_keepalive(sock: &TcpStream) {
    let fd = sock.as_raw_fd();
    let set = |level: libc::c_int, name: libc::c_int, value: libc::c_int| unsafe {
        let _ = libc::setsockopt(
            fd,
            level,
            name,
            &value as *const libc::c_int as *const libc::c_void,
            std::mem::size_of::<libc::c_int>() as libc::socklen_t,
        );
    };
    set(libc::SOL_SOCKET, libc::SO_KEEPALIVE, 1);
    // First probe after 30 s of silence, then every 15 s, giving up after 4.
    set(libc::IPPROTO_TCP, libc::TCP_KEEPIDLE, 30);
    set(libc::IPPROTO_TCP, libc::TCP_KEEPINTVL, 15);
    set(libc::IPPROTO_TCP, libc::TCP_KEEPCNT, 4);
}

#[cfg(not(target_os = "linux"))]
fn set_tcp_keepalive(_sock: &TcpStream) {}

/// Move every decrypted byte rustls currently holds into `out`.
///
/// This drains `received_plaintext`, one of the two inbound buffers that bound
/// how much a single socket read may carry (see [`feed_ciphertext`]).
fn drain_plaintext(conn: &mut ClientConnection, out: &mut Vec<u8>) -> io::Result<()> {
    let mut buf = [0u8; 16384];
    loop {
        match conn.reader().read(&mut buf) {
            Ok(0) => break,
            Ok(n) => out.extend_from_slice(&buf[..n]),
            Err(ref e) if e.kind() == io::ErrorKind::WouldBlock => break,
            Err(e) => return Err(e),
        }
    }
    Ok(())
}

/// Read (and discard) the decoy ServerHello flight: wait for the first byte,
/// then stop after a quiet period, mirroring upstream `WaitForServerTlsHello`.
fn drain_server_flight(sock: &mut TcpStream, timeout: Duration) -> io::Result<usize> {
    let previous = sock.read_timeout()?;
    sock.set_read_timeout(Some(DRAIN_QUIET))?;
    let deadline = Instant::now() + timeout;
    let mut buf = [0u8; 16384];
    let mut received = 0usize;
    let result = loop {
        match sock.read(&mut buf) {
            Ok(0) => break Ok(received),
            Ok(n) => received += n,
            Err(ref e)
                if e.kind() == io::ErrorKind::WouldBlock || e.kind() == io::ErrorKind::TimedOut =>
            {
                if received > 0 || Instant::now() >= deadline {
                    break Ok(received);
                }
            }
            // A signal (e.g. `SIGCHLD` from a `sysctl` child) interrupted the
            // read: retry instead of reporting a failed handshake.
            Err(ref e) if e.kind() == io::ErrorKind::Interrupted => {}
            Err(e) => break Err(e),
        }
    };
    sock.set_read_timeout(previous)?;
    result
}

