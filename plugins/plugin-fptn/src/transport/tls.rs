use std::io::{self, BufRead, Read, Write};
use std::net::TcpStream;
use std::os::fd::AsRawFd;
use std::sync::Arc;
use std::time::{Duration, Instant};

use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::client::Resumption;
use rustls::crypto::CryptoProvider;
use rustls::pki_types::{CertificateDer, ServerName, UnixTime};
use rustls::{ClientConfig, ClientConnection, DigitallySignedStruct, SignatureScheme};

use super::obfuscator::Obfuscator;
use crate::time::now_timestamp;

/// TLS `ChangeCipherSpec` record, as produced by upstream
/// `MakeClientChangeCipherSpec()`.
const CLIENT_CCS: [u8; 6] = [0x14, 0x03, 0x03, 0x00, 0x01, 0x01];

/// Offset of the legacy session id length byte in a TLS ClientHello/ServerHello:
/// record(5) + handshake type(1) + handshake length(3) + legacy_version(2) +
/// random(32).
const SESSION_ID_LEN_OFFSET: usize = 43;
/// Reality mode 2 stamps the FPTN key at this offset inside the session id
/// (upstream `kDecoyHandshakeSessionIDShift2`).
const DECOY_KEY_SHIFT: usize = 14;
const SESSION_ID_LEN: usize = 32;
const FPTN_KEY_LEN: usize = 4;
/// Quiet period used while draining the decoy ServerHello flight.
const DRAIN_QUIET: Duration = Duration::from_millis(300);
/// How long to wait for the decoy ServerHello (upstream uses 6 s).
const DECOY_TIMEOUT: Duration = Duration::from_secs(6);
/// Upstream waits ~150 ms after sending the ChangeCipherSpec before starting
/// the real handshake.
const REAL_HANDSHAKE_DELAY: Duration = Duration::from_millis(150);
/// Reality mode depends on the server having a live decoy ServerHello cached;
/// a miss is retried on a fresh connection, matching the upstream client.
const REALITY_ATTEMPTS: usize = 3;

/// Certificate verifier matching upstream FPTN default (`verify_none`).
#[derive(Debug)]
struct AcceptAny {
    schemes: Vec<SignatureScheme>,
}

impl ServerCertVerifier for AcceptAny {
    fn verify_server_cert(
        &self,
        _end_entity: &CertificateDer<'_>,
        _intermediates: &[CertificateDer<'_>],
        _server_name: &ServerName<'_>,
        _ocsp_response: &[u8],
        _now: UnixTime,
    ) -> Result<ServerCertVerified, rustls::Error> {
        Ok(ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        _message: &[u8],
        _cert: &CertificateDer<'_>,
        _dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        Ok(HandshakeSignatureValid::assertion())
    }

    fn verify_tls13_signature(
        &self,
        _message: &[u8],
        _cert: &CertificateDer<'_>,
        _dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        Ok(HandshakeSignatureValid::assertion())
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.schemes.clone()
    }
}

pub struct TlsStream {
    conn: ClientConnection,
    sock: TcpStream,
}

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
    cfg.resumption = Resumption::disabled();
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

fn connect_tcp_marked(
    addr: &std::net::SocketAddr,
    timeout: Duration,
    fwmark: u32,
) -> io::Result<TcpStream> {
    use std::os::fd::FromRawFd;
    let domain = match addr {
        std::net::SocketAddr::V4(_) => libc::AF_INET,
        std::net::SocketAddr::V6(_) => libc::AF_INET6,
    };
    let fd = unsafe { libc::socket(domain, libc::SOCK_STREAM | libc::SOCK_CLOEXEC, 0) };
    if fd < 0 {
        return Err(io::Error::last_os_error());
    }
    if fwmark != 0 {
        let rc = unsafe {
            libc::setsockopt(
                fd,
                libc::SOL_SOCKET,
                libc::SO_MARK,
                &fwmark as *const u32 as *const libc::c_void,
                std::mem::size_of::<u32>() as libc::socklen_t,
            )
        };
        if rc < 0 {
            let e = io::Error::last_os_error();
            unsafe { libc::close(fd) };
            return Err(e);
        }
    }
    // nonblocking connect with timeout
    let flags = unsafe { libc::fcntl(fd, libc::F_GETFL) };
    if flags < 0 {
        let e = io::Error::last_os_error();
        unsafe { libc::close(fd) };
        return Err(e);
    }
    if unsafe { libc::fcntl(fd, libc::F_SETFL, flags | libc::O_NONBLOCK) } < 0 {
        let e = io::Error::last_os_error();
        unsafe { libc::close(fd) };
        return Err(e);
    }
    let rc = match addr {
        std::net::SocketAddr::V4(a) => {
            let mut s: libc::sockaddr_in = unsafe { std::mem::zeroed() };
            s.sin_family = libc::AF_INET as libc::sa_family_t;
            s.sin_port = a.port().to_be();
            s.sin_addr = libc::in_addr {
                s_addr: u32::from_ne_bytes(a.ip().octets()),
            };
            unsafe {
                libc::connect(
                    fd,
                    &s as *const _ as *const libc::sockaddr,
                    std::mem::size_of::<libc::sockaddr_in>() as libc::socklen_t,
                )
            }
        }
        std::net::SocketAddr::V6(a) => {
            let mut s: libc::sockaddr_in6 = unsafe { std::mem::zeroed() };
            s.sin6_family = libc::AF_INET6 as libc::sa_family_t;
            s.sin6_port = a.port().to_be();
            s.sin6_flowinfo = a.flowinfo();
            s.sin6_addr = libc::in6_addr {
                s6_addr: a.ip().octets(),
            };
            s.sin6_scope_id = a.scope_id();
            unsafe {
                libc::connect(
                    fd,
                    &s as *const _ as *const libc::sockaddr,
                    std::mem::size_of::<libc::sockaddr_in6>() as libc::socklen_t,
                )
            }
        }
    };
    if rc < 0 {
        let e = io::Error::last_os_error();
        if e.raw_os_error() != Some(libc::EINPROGRESS) {
            unsafe { libc::close(fd) };
            return Err(e);
        }
        let mut pfd = libc::pollfd {
            fd,
            events: libc::POLLOUT,
            revents: 0,
        };
        let ms = timeout.as_millis().min(i32::MAX as u128) as i32;
        let pr = unsafe { libc::poll(&mut pfd, 1, ms) };
        if pr < 0 {
            let e = io::Error::last_os_error();
            unsafe { libc::close(fd) };
            return Err(e);
        }
        if pr == 0 {
            unsafe { libc::close(fd) };
            return Err(io::Error::new(io::ErrorKind::TimedOut, "connect timeout"));
        }
        let mut err: libc::c_int = 0;
        let mut len = std::mem::size_of::<libc::c_int>() as libc::socklen_t;
        if unsafe {
            libc::getsockopt(
                fd,
                libc::SOL_SOCKET,
                libc::SO_ERROR,
                &mut err as *mut _ as *mut libc::c_void,
                &mut len,
            )
        } < 0
        {
            let e = io::Error::last_os_error();
            unsafe { libc::close(fd) };
            return Err(e);
        }
        if err != 0 {
            unsafe { libc::close(fd) };
            return Err(io::Error::from_raw_os_error(err));
        }
    }
    unsafe { libc::fcntl(fd, libc::F_SETFL, flags) };
    Ok(unsafe { TcpStream::from_raw_fd(fd) })
}

impl TlsStream {
    /// Connect TCP and run the FPTN TLS handshake.
    ///
    /// When `reality` is set, the behaviour matches upstream reality mode 2:
    /// send a decoy ClientHello, read the decoy ServerHello, send the
    /// ChangeCipherSpec, then run the real (obfuscated) TLS handshake. In both
    /// modes the handshake records are wrapped with `TlsObfuscator2`; the
    /// obfuscator is dropped once the handshake completes (upstream resets it
    /// before the HTTP request).
    ///
    /// After the handshake the socket is put into non-blocking mode so a
    /// `poll`-based relay can drive it.
    pub fn connect(
        host: &str,
        port: u16,
        sni: &str,
        reality: bool,
        timeout: Duration,
    ) -> io::Result<Self> {
        Self::connect_with_mark(host, port, sni, reality, timeout, 0)
    }

    pub fn connect_with_mark(
        host: &str,
        port: u16,
        sni: &str,
        reality: bool,
        timeout: Duration,
        fwmark: u32,
    ) -> io::Result<Self> {
        let addrs = crate::net::resolve_addrs_marked(host, port, fwmark, timeout)?;
        let name = if sni.is_empty() { host } else { sni };
        let attempts = if reality { REALITY_ATTEMPTS } else { 1 };
        let mut last_err = None;
        for addr in &addrs {
            for _ in 0..attempts {
                match Self::connect_once(addr, name, reality, timeout, fwmark) {
                    Ok(stream) => return Ok(stream),
                    Err(e) => last_err = Some(e),
                }
            }
        }
        Err(last_err.unwrap_or_else(|| io::Error::other("connect failed")))
    }

    fn connect_once(
        addr: &std::net::SocketAddr,
        name: &str,
        reality: bool,
        timeout: Duration,
        fwmark: u32,
    ) -> io::Result<Self> {
        let sock = connect_tcp_marked(addr, timeout, fwmark)?;
        sock.set_nodelay(true)?;
        set_tcp_keepalive(&sock);
        sock.set_read_timeout(Some(timeout))?;
        sock.set_write_timeout(Some(timeout))?;

        let conn = ClientConnection::new(build_config(), server_name(name)?)
            .map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, e.to_string()))?;

        let mut stream = TlsStream { conn, sock };
        if reality {
            stream.fake_handshake(name)?;
        }
        stream.handshake()?;
        // Give the server time to consume the (obfuscated) client Finished and
        // reset its own obfuscator before the first application record: if the
        // HTTP request lands in the same read as the Finished, the server
        // discards it together with the obfuscator buffer. Upstream sleeps here
        // too.
        std::thread::sleep(REAL_HANDSHAKE_DELAY);
        stream.sock.set_read_timeout(None)?;
        stream.sock.set_write_timeout(None)?;
        stream.sock.set_nonblocking(true)?;
        Ok(stream)
    }

    /// Upstream `PerformFakeHandshake2`: decoy ClientHello, decoy ServerHello,
    /// ChangeCipherSpec, then a short pause before the real handshake.
    fn fake_handshake(&mut self, sni: &str) -> io::Result<()> {
        let hello = build_decoy_hello(sni)?;
        handshake_io("write", || self.sock.write_all(&hello))?;
        handshake_io("write", || self.sock.flush())?;
        let drained = drain_server_flight(&mut self.sock, DECOY_TIMEOUT)?;
        if drained == 0 {
            // No decoy ServerHello: the server had no live decoy. Retry on a
            // fresh connection (the caller does).
            return Err(io::Error::new(
                io::ErrorKind::TimedOut,
                "no decoy ServerHello",
            ));
        }
        handshake_io("write", || self.sock.write_all(&CLIENT_CCS))?;
        handshake_io("write", || self.sock.flush())?;
        std::thread::sleep(REAL_HANDSHAKE_DELAY);
        Ok(())
    }

    fn handshake(&mut self) -> io::Result<()> {
        let obf = Obfuscator::new();
        let mut deob = Obfuscator::new();
        let mut out = Vec::new();
        let mut buf = [0u8; 16384];

        loop {
            // Flush every queued handshake record through the obfuscator
            // *before* checking whether the handshake is done: rustls may mark
            // the handshake complete while the client Finished is still queued
            // for writing. Leaving it queued would send it un-obfuscated with
            // the first application record, which the server cannot decode.
            out.clear();
            while self.conn.wants_write() {
                self.conn.write_tls(&mut out)?;
            }
            if !out.is_empty() {
                let ob = obf.obfuscate(&out);
                handshake_io("write", || self.sock.write_all(&ob))?;
                handshake_io("write", || self.sock.flush())?;
            }

            if !self.conn.is_handshaking() {
                break;
            }

            let n = handshake_io("read", || self.sock.read(&mut buf))?;
            if n == 0 {
                return Err(io::Error::new(
                    io::ErrorKind::ConnectionAborted,
                    "eof during TLS handshake",
                ));
            }
            deob.push(&buf[..n]);
            let mut scratch = Vec::new();
            while let Some(plain) = deob.try_deobfuscate() {
                feed_ciphertext(&mut self.conn, &mut scratch, &plain)?;
            }
        }

        // Drain any handshake records that arrived within the same obfuscated
        // frame as the server Finished.
        let mut scratch = Vec::new();
        while let Some(plain) = deob.try_deobfuscate() {
            feed_ciphertext(&mut self.conn, &mut scratch, &plain)?;
        }
        Ok(())
    }

    pub fn raw_fd(&self) -> std::os::fd::RawFd {
        self.sock.as_raw_fd()
    }

    /// True when rustls still holds plaintext buffered for the application.
    pub fn has_plaintext(&mut self) -> io::Result<bool> {
        match self.conn.reader().fill_buf() {
            Ok(b) => Ok(!b.is_empty()),
            Err(e) => Err(e),
        }
    }

    /// Read available TLS bytes from the socket (call only when poll reports
    /// readable) and process them, appending the decrypted plaintext to `plain`.
    /// Returns the number of raw bytes read; `0` means the peer closed the
    /// connection, `WouldBlock` that nothing was available (the socket is
    /// non-blocking by then).
    pub fn read_tls_from_socket(&mut self, plain: &mut Vec<u8>) -> io::Result<usize> {
        let mut tmp = [0u8; 65536];
        match eintr_retry(|| self.sock.read(&mut tmp)) {
            Ok(0) => Ok(0),
            Ok(n) => {
                feed_ciphertext(&mut self.conn, plain, &tmp[..n])?;
                Ok(n)
            }
            Err(ref e) if e.kind() == io::ErrorKind::WouldBlock => Err(io::Error::new(
                io::ErrorKind::WouldBlock,
                "no TLS bytes available",
            )),
            Err(e) => Err(e),
        }
    }

    /// Append all currently-buffered decrypted plaintext to `out`.
    pub fn pull_plaintext(&mut self, out: &mut Vec<u8>) -> io::Result<()> {
        drain_plaintext(&mut self.conn, out)
    }

    pub fn wants_write(&self) -> bool {
        self.conn.wants_write()
    }

    /// Encrypt `data` and flush to the socket. If the socket would block, the
    /// remaining bytes stay buffered in rustls; poll for writability when
    /// [`TlsStream::wants_write`] then call this again with empty data.
    pub fn send_plaintext(&mut self, data: &[u8]) -> io::Result<()> {
        self.conn.writer().write_all(data)?;
        self.flush_tls()
    }

    pub fn flush_tls(&mut self) -> io::Result<()> {
        while self.conn.wants_write() {
            match self.conn.write_tls(&mut self.sock) {
                Ok(_) => {}
                Err(ref e) if e.kind() == io::ErrorKind::WouldBlock => break,
                Err(ref e) if e.kind() == io::ErrorKind::Interrupted => continue,
                Err(e) => return Err(e),
            }
        }
        Ok(())
    }
}
