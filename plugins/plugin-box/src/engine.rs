//! Лёгкий срез `plugin-box`: SOCKS5 TCP-прокси с `SO_MARK` на исходящих.
//! Тяжёлый срез (xray/sing-box) — в `external.rs` этого же крейта.

use crate::config::{parse_config, BoxConfig, EngineKind};
use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream, ToSocketAddrs};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::thread::{self, JoinHandle};
use std::time::Duration;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BoxStartParams {
    /// Канонический JSON конфигурации (из `config.json` плагина).
    pub profile: String,
    pub outbound_kind: String,
    pub fwmark: u32,
    /// Куда записать канонический конфиг внешнего движка (`0600`).
    pub config_path: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BoxStartResult {
    pub tun: String,
    pub proxy: Option<String>,
    pub ipv4: Option<String>,
    pub ipv6: Option<String>,
    pub fwmark: u32,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BoxStatus {
    pub state: String,
    pub proxy: Option<String>,
    pub fwmark: u32,
}

pub trait BoxEngine: Send {
    fn kind(&self) -> EngineKind;
    fn start(&mut self, params: &BoxStartParams) -> Result<BoxStartResult, String>;
    fn stop(&mut self) -> Result<bool, String>;
    fn status(&self) -> BoxStatus;
}

/// `SO_MARK` на уже открытом сокете. Без CAP_NET_ADMIN ядро вернёт EPERM —
/// это не фатально для тестов/loopback, но в проде маркировка обязательна.
pub fn set_so_mark(stream: &TcpStream, mark: u32) -> Result<(), String> {
    use std::os::fd::AsRawFd;
    let fd = stream.as_raw_fd();
    let rc = unsafe {
        libc::setsockopt(
            fd,
            libc::SOL_SOCKET,
            libc::SO_MARK,
            &mark as *const u32 as *const libc::c_void,
            std::mem::size_of::<u32>() as libc::socklen_t,
        )
    };
    if rc != 0 {
        return Err(format!("SO_MARK: {}", std::io::Error::last_os_error()));
    }
    Ok(())
}

fn read_exact(stream: &mut TcpStream, len: usize) -> Result<Vec<u8>, String> {
    let mut buf = vec![0u8; len];
    if let Err(e) = stream.read_exact(&mut buf) {
        return Err(format!("socks5 read: {e}"));
    }
    Ok(buf)
}

fn socks5_handshake(client: &mut TcpStream, first: u8) -> Result<(String, u16, bool), String> {
    if first != 5 {
        return Err("socks5: unsupported version".to_string());
    }
    let count = read_exact(client, 1)?[0] as usize;
    let methods = read_exact(client, count)?;
    if !methods.contains(&0) {
        return Err("socks5: no anonymous method".to_string());
    }
    if let Err(e) = client.write_all(&[5, 0]) {
        return Err(format!("socks5 reply: {e}"));
    }
    let req = read_exact(client, 4)?;
    if req[0] != 5 || req[1] != 1 {
        return Err("socks5: only CONNECT".to_string());
    }
    let (host, port) = match req[3] {
        1 => {
            let ip = read_exact(client, 4)?;
            let p = read_exact(client, 2)?;
            (
                format!("{}.{}.{}.{}", ip[0], ip[1], ip[2], ip[3]),
                u16::from_be_bytes([p[0], p[1]]),
            )
        }
        3 => {
            let len = read_exact(client, 1)?[0] as usize;
            let name = match String::from_utf8(read_exact(client, len)?) {
                Ok(s) => s,
                Err(e) => return Err(format!("socks5 host: {e}")),
            };
            let p = read_exact(client, 2)?;
            (name, u16::from_be_bytes([p[0], p[1]]))
        }
        4 => {
            let ip = read_exact(client, 16)?;
            let v6 = std::net::Ipv6Addr::from(<[u8; 16]>::try_from(ip.as_slice()).unwrap());
            let p = read_exact(client, 2)?;
            (v6.to_string(), u16::from_be_bytes([p[0], p[1]]))
        }
        _ => return Err("socks5: bad ATYP".to_string()),
    };
    Ok((host, port, true))
}

fn http_connect_handshake(
    client: &mut TcpStream,
    first: u8,
) -> Result<(String, u16, bool), String> {
    let mut line = vec![first];
    for _ in 0..4096 {
        let b = read_exact(client, 1)?[0];
        if b == b'\n' {
            break;
        }
        line.push(b);
    }
    let text = match String::from_utf8(line) {
        Ok(s) => s,
        Err(e) => return Err(format!("http: {e}")),
    };
    let parts: Vec<&str> = text.split_whitespace().collect();
    if parts.len() != 3 || parts[0] != "CONNECT" || !parts[2].starts_with("HTTP/1.") {
        return Err("http: CONNECT expected".to_string());
    }
    let (host, port) = match parts[1].rsplit_once(':') {
        Some((h, p)) => (h.trim_matches(['[', ']']).to_string(), p.parse::<u16>()),
        None => return Err("http: bad authority".to_string()),
    };
    let port = match port {
        Ok(p) => p,
        Err(_) => return Err("http: bad port".to_string()),
    };
    let mut prev_cr = false;
    let mut empty_line = false;
    loop {
        let mut b = [0u8; 1];
        if client.read(&mut b).unwrap_or(0) == 0 {
            return Err("http: eof in headers".to_string());
        }
        if prev_cr && b[0] == b'\n' {
            if empty_line {
                break;
            }
            empty_line = true;
            prev_cr = false;
            continue;
        }
        prev_cr = b[0] == b'\r';
        if b[0] != b'\r' {
            empty_line = false;
        }
    }
    let reply = "HTTP/1.1 200 Connection established\r\n\r\n";
    if let Err(e) = client.write_all(reply.as_bytes()) {
        return Err(format!("http reply: {e}"));
    }
    Ok((host, port, false))
}

fn handshake(client: &mut TcpStream) -> Result<(String, u16, bool), String> {
    let first = read_exact(client, 1)?[0];
    if first == 5 {
        socks5_handshake(client, first)
    } else {
        http_connect_handshake(client, first)
    }
}

/// Прочитать первые байты потока и извлечь SNI из TLS ClientHello.
/// Таймаут сбрасывается до возврата: иначе он унаследуется релеем и разорвёт
/// долгоживущее соединение.
fn sniff_sni(client: &mut TcpStream) -> (Vec<u8>, Option<String>) {
    let _ = client.set_read_timeout(Some(Duration::from_millis(200)));
    let out = sniff_sni_inner(client);
    let _ = client.set_read_timeout(None);
    out
}

fn sniff_sni_inner(client: &mut TcpStream) -> (Vec<u8>, Option<String>) {
    let mut seen = Vec::with_capacity(2048);
    let mut chunk = [0u8; 2048];
    for _ in 0..8 {
        if let Some(host) = crate::sni::parse_clienthello(&seen) {
            return (seen, Some(host));
        }
        match client.read(&mut chunk) {
            Ok(0) => break,
            Ok(n) => seen.extend_from_slice(&chunk[..n]),
            Err(e)
                if matches!(
                    e.kind(),
                    std::io::ErrorKind::WouldBlock | std::io::ErrorKind::TimedOut
                ) =>
            {
                break;
            }
            Err(_) => break,
        }
        if seen.len() >= 16 * 1024 {
            break;
        }
    }
    let host = crate::sni::parse_clienthello(&seen);
    (seen, host)
}

fn relay(mut a: TcpStream, mut b: TcpStream, prefix: Vec<u8>) {
    if !prefix.is_empty() {
        let _ = b.write_all(&prefix);
    }
    let mut b_read = match b.try_clone() {
        Ok(s) => s,
        Err(_) => return,
    };
    let mut a_write = match a.try_clone() {
        Ok(s) => s,
        Err(_) => return,
    };
    // upstream -> client
    let _ = thread::spawn(move || {
        let mut buf = [0u8; 4096];
        loop {
            match b_read.read(&mut buf) {
                Ok(0) | Err(_) => break,
                Ok(n) => {
                    if a_write.write_all(&buf[..n]).is_err() {
                        break;
                    }
                }
            }
        }
        let _ = a_write.shutdown(std::net::Shutdown::Both);
    });
    // client -> upstream
    let mut buf = [0u8; 4096];
    loop {
        match a.read(&mut buf) {
            Ok(0) | Err(_) => break,
            Ok(n) => {
                if b.write_all(&buf[..n]).is_err() {
                    break;
                }
            }
        }
    }
    let _ = b.shutdown(std::net::Shutdown::Both);
}

/// Асинхронный accept-цикл лёгкого среза.
pub struct LightEngine {
    stop: Arc<AtomicBool>,
    thread: Option<JoinHandle<()>>,
    state: String,
    proxy: Option<String>,
    fwmark: u32,
}

impl Default for LightEngine {
    fn default() -> Self {
        LightEngine {
            stop: Arc::new(AtomicBool::new(false)),
            thread: None,
            state: "down".into(),
            proxy: None,
            fwmark: 0,
        }
    }
}

impl LightEngine {
    pub fn run_loop(
        listener: TcpListener,
        stop: Arc<AtomicBool>,
        server: String,
        port: u16,
        fwmark: u32,
        split: Arc<Vec<String>>,
    ) {
        while !stop.load(Ordering::Relaxed) {
            let (mut client, _) = match listener.accept() {
                Ok(pair) => pair,
                Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                    thread::sleep(Duration::from_millis(10));
                    continue;
                }
                Err(_) => break,
            };
            let (host, target_port, socks5) = match handshake(&mut client) {
                Ok(t) => t,
                Err(_) => continue,
            };
            if socks5 {
                let _ = client.write_all(&[5, 0, 0, 1, 0, 0, 0, 0, 0, 0]);
            }
            // Пассивный SNI-sniff: CONNECT может содержать IP, но ClientHello
            // несёт домен. Он имеет приоритет над именем из запроса.
            let (prefix, sni) = sniff_sni(&mut client);
            let sni_direct = sni
                .as_deref()
                .map(|name| crate::split::is_split(&split, name))
                .unwrap_or(false);
            let direct = sni_direct || crate::split::is_split(&split, &host);
            let dial_host = if sni_direct {
                sni.clone().unwrap_or(host.clone())
            } else {
                host.clone()
            };
            let address = if direct {
                match (dial_host.as_str(), target_port).to_socket_addrs() {
                    Ok(mut addrs) => addrs.next(),
                    // SNI может не резолвиться: тогда остаёмся на IP из CONNECT.
                    Err(_) => match (host.as_str(), target_port).to_socket_addrs() {
                        Ok(mut addrs) => addrs.next(),
                        Err(_) => None,
                    },
                }
            } else {
                match format!("{server}:{port}").parse() {
                    Ok(a) => Some(a),
                    Err(_) => format!("127.0.0.1:{port}").parse().ok(),
                }
            };
            let Some(address) = address else {
                continue;
            };
            let Ok(upstream) = TcpStream::connect_timeout(&address, Duration::from_secs(5)) else {
                continue;
            };
            if fwmark != 0 && !direct {
                let _ = set_so_mark(&upstream, fwmark);
            }
            let _ = thread::spawn(move || relay(client, upstream, prefix));
        }
    }
}

impl BoxEngine for LightEngine {
    fn kind(&self) -> EngineKind {
        EngineKind::Light
    }

    fn start(&mut self, params: &BoxStartParams) -> Result<BoxStartResult, String> {
        let cfg: BoxConfig = parse_config(&params.profile)?;
        if cfg.engine != EngineKind::Light {
            return Err("light engine requires engine=light".to_string());
        }
        let split = match crate::split::load(&cfg.domains_file) {
            Ok(list) => Arc::new(list),
            Err(e) => return Err(format!("domains_file: {e}")),
        };
        let listener = match TcpListener::bind(&cfg.listen) {
            Ok(l) => l,
            Err(e) => return Err(format!("listen: {e}")),
        };
        if let Err(e) = listener.set_nonblocking(true) {
            return Err(format!("nonblocking: {e}"));
        }
        let proxy = match listener.local_addr() {
            Ok(a) => a.to_string(),
            Err(e) => return Err(e.to_string()),
        };
        let stop = Arc::clone(&self.stop);
        self.stop.store(false, Ordering::Relaxed);
        self.thread = Some(thread::spawn(move || {
            Self::run_loop(
                listener,
                stop,
                cfg.server.clone(),
                cfg.port,
                cfg.fwmark,
                split,
            );
        }));
        self.state = "running".into();
        self.proxy = Some(proxy.clone());
        self.fwmark = cfg.fwmark;
        Ok(BoxStartResult {
            tun: String::new(),
            proxy: Some(proxy),
            ipv4: None,
            ipv6: None,
            fwmark: cfg.fwmark,
        })
    }

    fn stop(&mut self) -> Result<bool, String> {
        self.stop.store(true, Ordering::Relaxed);
        if let Some(t) = self.thread.take() {
            let _ = t.join();
        }
        self.state = "down".into();
        Ok(true)
    }

    fn status(&self) -> BoxStatus {
        BoxStatus {
            state: self.state.clone(),
            proxy: self.proxy.clone(),
            fwmark: self.fwmark,
        }
    }
}

#[cfg(test)]
#[path = "engine/tests.rs"]
mod tests;
