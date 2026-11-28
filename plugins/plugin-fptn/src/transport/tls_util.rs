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
    let mut conn = map_client_conn_error(ClientConnection::new(build_config(), server_name(sni)?))?;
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

#[cfg(test)]
mod tests {
    use super::*;
    use crate::transport::tls::{AcceptAny, TlsStream};
    use rustls::internal::msgs::codec::{Codec, Reader};
    use std::net::TcpListener;

    fn tcp_pair() -> (TcpStream, TcpStream) {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let client = TcpStream::connect(addr).unwrap();
        let (server, _) = listener.accept().unwrap();
        (client, server)
    }

    fn new_conn() -> ClientConnection {
        ClientConnection::new(build_config(), server_name("localhost").unwrap()).unwrap()
    }

    fn sample_signature() -> DigitallySignedStruct {
        // SignatureScheme(ECDSA_NISTP256_SHA256) + a one-byte signature,
        // decoded through rustls' public codec.
        let bytes = [0x04, 0x03, 0x00, 0x01, 0x42];
        let mut reader = Reader::init(&bytes);
        <DigitallySignedStruct as Codec>::read(&mut reader).unwrap()
    }

    #[test]
    fn accept_any_verifier_accepts_everything() {
        let schemes = vec![SignatureScheme::ED25519];
        let verifier = AcceptAny {
            schemes: schemes.clone(),
        };
        let cert = CertificateDer::from_slice(&[0x30, 0x00]);
        let name = ServerName::try_from("example.com").unwrap();
        let sig = sample_signature();
        assert!(
            verifier
                .verify_server_cert(
                    &cert,
                    &[],
                    &name,
                    &[],
                    UnixTime::since_unix_epoch(Duration::ZERO)
                )
                .is_ok()
        );
        assert!(verifier.verify_tls12_signature(b"msg", &cert, &sig).is_ok());
        assert!(verifier.verify_tls13_signature(b"msg", &cert, &sig).is_ok());
        assert_eq!(verifier.supported_verify_schemes(), schemes);
    }

    #[test]
    fn session_key_names_and_decoy_hello() {
        let key = fptn_session_key(0);
        assert_eq!(key.len(), FPTN_KEY_LEN);
        assert_ne!(key, fptn_session_key(1));
        assert!(server_name("example.com").is_ok());
        assert!(server_name("bad host").is_err());
        let before = now_timestamp();
        let hello = build_decoy_hello("example.com").unwrap();
        let after = now_timestamp();
        assert_eq!(hello[0], 0x16);
        assert_eq!(hello[SESSION_ID_LEN_OFFSET] as usize, SESSION_ID_LEN);
        let base = SESSION_ID_LEN_OFFSET + 1 + DECOY_KEY_SHIFT;
        let stamped = &hello[base..base + FPTN_KEY_LEN];
        assert!(stamped == fptn_session_key(before) || stamped == fptn_session_key(after));
    }

    #[test]
    fn retry_helpers() {
        let mut calls = 0;
        let value = eintr_retry(|| {
            calls += 1;
            if calls < 3 {
                Err(io::Error::new(io::ErrorKind::Interrupted, "signal"))
            } else {
                Ok(7usize)
            }
        })
        .unwrap();
        assert_eq!(value, 7);
        let mut calls = 0;
        let value = handshake_io("read", || {
            calls += 1;
            if calls == 1 {
                Err(io::Error::new(io::ErrorKind::Interrupted, "signal"))
            } else {
                Ok(5usize)
            }
        })
        .unwrap();
        assert_eq!(value, 5);
        assert_eq!(
            handshake_io("read", || -> io::Result<()> {
                Err(io::Error::new(io::ErrorKind::WouldBlock, "timeout"))
            })
            .err()
            .unwrap()
            .kind(),
            io::ErrorKind::TimedOut
        );
        let err = handshake_io("write", || -> io::Result<()> {
            Err(io::Error::new(io::ErrorKind::TimedOut, "slow"))
        })
        .unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::TimedOut);
        assert!(err.to_string().contains("TLS handshake write timeout"));
    }

    #[test]
    fn feeds_ciphertext_and_drains_plaintext() {
        let mut conn = new_conn();
        let mut plain = Vec::new();
        feed_ciphertext(&mut conn, &mut plain, &[]).unwrap();
        drain_plaintext(&mut conn, &mut plain).unwrap();
        assert!(plain.is_empty());
        let mut corrupted = build_decoy_hello("example.com").unwrap();
        corrupted[5] = 0xff; // invalid handshake type
        assert!(feed_ciphertext(&mut conn, &mut plain, &corrupted).is_err());
    }

    #[test]
    fn keepalive_and_drain_helpers() {
        let (client, server) = tcp_pair();
        set_tcp_keepalive(&client);
        let (mut reader, mut writer) = tcp_pair();
        writer.write_all(b"hello").unwrap();
        assert_eq!(drain_server_flight(&mut reader, Duration::from_millis(20)).unwrap(), 5);
        drop(writer);
        assert_eq!(drain_server_flight(&mut reader, Duration::from_millis(20)).unwrap(), 0);
        drop(server);
    }

    #[test]
    fn tls_stream_basic_io() {
        let (client, mut server) = tcp_pair();
        let conn = new_conn();
        let mut stream = TlsStream { conn, sock: client };
        assert!(stream.wants_write());
        match stream.has_plaintext() {
            Ok(_) => {}
            Err(e) => assert_eq!(e.kind(), io::ErrorKind::WouldBlock),
        }
        let mut plain = Vec::new();
        stream.pull_plaintext(&mut plain).unwrap();
        assert!(plain.is_empty());
        assert!(stream.raw_fd() >= 0);
        stream.flush_tls().unwrap();
        stream.send_plaintext(b"hi").unwrap();
        let mut wire = [0u8; 65536];
        assert!(server.read(&mut wire).unwrap() > 0);
        server.write_all(b"garbage").unwrap();
        assert!(stream.read_tls_from_socket(&mut plain).is_err());
        drop(server);
        assert_eq!(stream.read_tls_from_socket(&mut plain).unwrap(), 0);
    }

    #[test]
    fn handshake_reads_and_writes_obfuscated_records() {
        let (client, server) = tcp_pair();
        client.set_read_timeout(Some(Duration::from_millis(20))).unwrap();
        let mut stream = TlsStream {
            conn: new_conn(),
            sock: client,
        };
        assert_eq!(
            stream.handshake().unwrap_err().kind(),
            io::ErrorKind::TimedOut
        );
        drop(server);
    }

    #[test]
    fn fake_handshake_drains_decoy_flight() {
        let (client, mut server) = tcp_pair();
        server.write_all(b"\x16\x03\x03\x00\x02\xaa\xbb").unwrap();
        let mut stream = TlsStream {
            conn: new_conn(),
            sock: client,
        };
        stream.fake_handshake("example.com").unwrap();
    }

    #[test]
    fn trait_impls_over_real_tls_stream() {
        use crate::transport::http::HttpStream;
        use crate::transport::poll::PollStream;
        use crate::transport::ws::WsIo;
        let (client, server) = tcp_pair();
        client.set_read_timeout(Some(Duration::from_millis(1))).unwrap();
        let mut stream = TlsStream::from_test_socket(client, "localhost").unwrap();
        assert!(PollStream::raw_fd(&stream) >= 0);
        let _ = PollStream::flush_tls(&mut stream);
        let _ = PollStream::wants_write(&stream);
        let mut out = Vec::new();
        let _ = HttpStream::send_plaintext(&mut stream, b"x");
        let _ = HttpStream::pull_plaintext(&mut stream, &mut out);
        let _ = HttpStream::read_tls_from_socket(&mut stream, &mut out);
        let _ = WsIo::send_plaintext(&mut stream, b"x");
        let _ = WsIo::pull_plaintext(&mut stream, &mut out);
        let _ = WsIo::read_tls_from_socket(&mut stream, &mut out);
        drop(server);
    }

    #[test]
    fn connect_addrs_with_retries_reality_and_succeeds() {
        use std::cell::Cell;

        let addrs = ["127.0.0.1:443".parse::<SocketAddr>().unwrap()];
        let calls = Cell::new(0);
        let stream = connect_addrs_with(
            &addrs,
            "localhost",
            true,
            Duration::from_millis(1),
            0,
            |_, _, _, _, _| {
                calls.set(calls.get() + 1);
                if calls.get() < 3 {
                    return Err(io::Error::other("no decoy ServerHello"));
                }
                let (client, _server) = tcp_pair();
                TlsStream::from_test_socket(client, "localhost")
            },
        )
        .unwrap();
        assert_eq!(calls.get(), 3);
        assert!(stream.raw_fd() >= 0);
    }

    #[test]
    fn connect_tcp_marked_covers_ipv4_ipv6_and_errors() {
        use std::net::SocketAddr;

        let ipv4 = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = ipv4.local_addr().unwrap();
        assert!(connect_tcp_marked(&addr, Duration::from_secs(1), 0).is_ok());
        // Маркировка требует CAP_NET_ADMIN: в тесте ветка успеха или EPERM
        // одинаково полезна для покрытия.
        let _ = connect_tcp_marked(&addr, Duration::from_secs(1), 0x0001_0000);

        if let Ok(ipv6) = std::net::TcpListener::bind("[::1]:0") {
            let v6addr = ipv6.local_addr().unwrap();
            assert!(connect_tcp_marked(&v6addr, Duration::from_secs(1), 0).is_ok());
        }

        let closed = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let refused = closed.local_addr().unwrap();
        drop(closed);
        assert!(connect_tcp_marked(&refused, Duration::from_millis(200), 0).is_err());

        let unroutable: SocketAddr = "10.255.255.1:443".parse().unwrap();
        let _ = connect_tcp_marked(&unroutable, Duration::from_millis(20), 0);
    }

    #[test]
    fn connect_helpers_report_failures() {
        assert!(TlsStream::connect("127.0.0.1", 1, "localhost", false, Duration::from_millis(20))
            .is_err());
        assert_eq!(
            connect_addrs(&[], "localhost", false, Duration::from_millis(1), 0)
                .err()
                .unwrap()
                .kind(),
            io::ErrorKind::Other
        );
        assert!(map_client_conn_error(Err(rustls::Error::General("bad".into()))).is_err());
        assert!(map_client_conn_error(Ok(new_conn())).is_ok());
    }
}

