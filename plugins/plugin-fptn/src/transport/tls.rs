use std::io::{self, BufRead, Read, Write};
use std::net::{SocketAddr, TcpStream};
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
    let effective_mark = crate::net::control_plane_mark(fwmark);
    if effective_mark != 0 {
        let rc = unsafe {
            libc::setsockopt(
                fd,
                libc::SOL_SOCKET,
                libc::SO_MARK,
                &effective_mark as *const u32 as *const libc::c_void,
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

/// Try every resolved address (and, in reality mode, every attempt) in order.
fn connect_addrs(
    addrs: &[SocketAddr],
    name: &str,
    reality: bool,
    timeout: Duration,
    fwmark: u32,
) -> io::Result<TlsStream> {
    connect_addrs_with(
        addrs,
        name,
        reality,
        timeout,
        fwmark,
        TlsStream::connect_once,
    )
}

/// Перебор адресов с инъецированным connect: тесты проверяют успех и повторы
/// Reality, не поднимая настоящий TLS-сервер.
fn connect_addrs_with(
    addrs: &[SocketAddr],
    name: &str,
    reality: bool,
    timeout: Duration,
    fwmark: u32,
    connect: impl Fn(&SocketAddr, &str, bool, Duration, u32) -> io::Result<TlsStream>,
) -> io::Result<TlsStream> {
    let attempts = if reality { REALITY_ATTEMPTS } else { 1 };
    let mut last_err = None;
    for addr in addrs {
        for _ in 0..attempts {
            match connect(addr, name, reality, timeout, fwmark) {
                Ok(stream) => return Ok(stream),
                Err(e) => last_err = Some(e),
            }
        }
    }
    Err(last_err.unwrap_or_else(|| io::Error::other("connect failed")))
}

/// Translate a rustls connection-creation failure into an IO error. Kept as a
/// helper so the error mapping can be exercised without a failing handshake.
fn map_client_conn_error(
    result: Result<ClientConnection, rustls::Error>,
) -> io::Result<ClientConnection> {
    result.map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, e.to_string()))
}

impl TlsStream {
    /// Build an unhandshaken stream over an existing socket for unit tests of
    /// the HTTP/WebSocket/poll helpers. The production paths never use it.
    #[cfg(test)]
    pub(crate) fn from_test_socket(sock: TcpStream, name: &str) -> io::Result<Self> {
        let conn =
            map_client_conn_error(ClientConnection::new(build_config(), server_name(name)?))?;
        Ok(Self { conn, sock })
    }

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
        connect_addrs(&addrs, name, reality, timeout, fwmark)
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

        let conn =
            map_client_conn_error(ClientConnection::new(build_config(), server_name(name)?))?;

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

// Keep the included test module last so clippy's items-after-test-module lint
// stays clean; Rust item order does not affect visibility or resolution.
include!("tls_util.rs");
