//! Активный канал DNS→`steerd`: неблокирующий AF_UNIX сокет в `epoll`-цикле
//! (§21 ТЗ). Никаких async-фреймворков: `socket` + `accept4` + `recv` на
//! прямых syscalls. Протокол — NDJSON, по одному сообщению на строку.

use crate::dns_cache::{parse_ip, DnsRecord, IpAddr};
use crate::peercred::{DenyLimiter, PeerCred, PeerPolicy};
use core::fmt;
use std::ffi::CString;
use std::string::{String, ToString};
use std::vec::Vec;

pub const DNS_SOCKET_PATH: &str = "/run/hiawan/dns.sock";
pub const DNS_SOCKET_MODE: u32 = 0o660;
pub const MAX_FRAME_BYTES: usize = 64 * 1024;
/// Предел одновременно ожидающих данных соединений (защита от fd-истощения).
pub const MAX_PENDING_CONNS: usize = 32;
const READ_CHUNK: usize = 4096;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DnsError {
    Io(&'static str),
    BadPath,
    BadJson,
    BadIp(String),
    WouldBlock,
    FrameTooLarge,
}

impl fmt::Display for DnsError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            DnsError::Io(s) => write!(f, "ошибка сокета: {s}"),
            DnsError::BadPath => write!(f, "некорректный путь к dns.sock"),
            DnsError::BadJson => write!(f, "некорректный NDJSON"),
            DnsError::BadIp(s) => write!(f, "некорректный IP: {s}"),
            DnsError::WouldBlock => write!(f, "данных пока нет (EAGAIN)"),
            DnsError::FrameTooLarge => write!(f, "кадр превышает лимит"),
        }
    }
}

#[derive(serde::Deserialize)]
struct WireRecord {
    domain: String,
    ips: Vec<String>,
    ttl: u32,
    rcode: u8,
}

/// `{ "domain", "ips", "ttl", "rcode" }` → `DnsRecord` с проверкой IP.
pub fn decode_frame(line: &str) -> Result<DnsRecord, DnsError> {
    if line.len() > MAX_FRAME_BYTES {
        return Err(DnsError::FrameTooLarge);
    }
    let w: WireRecord = serde_json::from_str(line).map_err(|_| DnsError::BadJson)?;
    let mut ips = Vec::with_capacity(w.ips.len());
    for s in &w.ips {
        ips.push(parse_ip(s).ok_or_else(|| DnsError::BadIp(s.clone()))?);
    }
    Ok(DnsRecord {
        domain: w.domain,
        ips,
        ttl: w.ttl,
        rcode: w.rcode,
    })
}

/// Кодирование записи в NDJSON (для плагинов/скриптов dnsmasq и тестов).
pub fn encode_frame(record: &DnsRecord) -> String {
    let ips: Vec<String> = record
        .ips
        .iter()
        .map(|ip| match ip {
            IpAddr::V4(a) => std::format!("{}.{}.{}.{}", a[0], a[1], a[2], a[3]),
            IpAddr::V6(a) => std::format!("{:02x}{:02x}:{:02x}{:02x}:{:02x}{:02x}:{:02x}{:02x}:{:02x}{:02x}:{:02x}{:02x}:{:02x}{:02x}:{:02x}{:02x}", a[0],a[1],a[2],a[3],a[4],a[5],a[6],a[7],a[8],a[9],a[10],a[11],a[12],a[13],a[14],a[15]),
        })
        .collect();
    let encoded_ips: Vec<String> = ips.iter().map(|s| std::format!("\"{}\"", s)).collect();
    std::format!(
        "{{\"domain\":\"{}\",\"ips\":[{}],\"ttl\":{},\"rcode\":{}}}",
        record.domain,
        encoded_ips.join(","),
        record.ttl,
        record.rcode
    )
}

/// Соединение, принятое, но ещё не давшее полную NDJSON-строку.
struct PendingConn {
    fd: i32,
    buf: Vec<u8>,
}

pub struct DnsListener {
    fd: i32,
    path: String,
    epfd: i32,
    pending: Vec<PendingConn>,
    policy: PeerPolicy,
    deny_limiter: DenyLimiter,
    denied: Vec<PeerCred>,
}

impl DnsListener {
    /// `bind` + `listen` + `chmod 0660` с политикой «только root».
    pub fn bind(path: &str) -> Result<DnsListener, DnsError> {
        Self::bind_with_policy(path, PeerPolicy::root_only())
    }

    /// `bind` + `listen` + `chmod 0660`, с проверкой `SO_PEERCRED` при accept.
    pub fn bind_with_policy(path: &str, policy: PeerPolicy) -> Result<DnsListener, DnsError> {
        // Проверяем путь на отсутствие NUL до всех syscalls; сам CString нужен только для валидации.
        let _c_path = CString::new(path).map_err(|_| DnsError::BadPath)?;
        let fd = unsafe {
            libc::socket(
                libc::AF_UNIX,
                libc::SOCK_STREAM | libc::SOCK_NONBLOCK | libc::SOCK_CLOEXEC,
                0,
            )
        };
        if fd < 0 {
            return Err(DnsError::Io("socket(AF_UNIX)"));
        }
        let mut addr: libc::sockaddr_un = unsafe { std::mem::zeroed() };
        addr.sun_family = libc::AF_UNIX as libc::sa_family_t;
        let bytes = path.as_bytes();
        if bytes.is_empty() || bytes.len() >= addr.sun_path.len() {
            unsafe { libc::close(fd) };
            return Err(DnsError::BadPath);
        }
        for (i, b) in bytes.iter().enumerate() {
            addr.sun_path[i] = *b as libc::c_char;
        }
        let addr_len = (2 + bytes.len() + 1) as libc::socklen_t;
        let rc = unsafe {
            libc::bind(
                fd,
                &addr as *const libc::sockaddr_un as *const libc::sockaddr,
                addr_len,
            )
        };
        if rc != 0 {
            unsafe { libc::close(fd) };
            return Err(DnsError::Io("bind"));
        }
        if unsafe { libc::listen(fd, 16) } != 0 {
            unsafe { libc::close(fd) };
            return Err(DnsError::Io("listen"));
        }
        let mode = CString::new(path).map_err(|_| DnsError::BadPath)?;
        if unsafe { libc::chmod(mode.as_ptr(), DNS_SOCKET_MODE) } != 0 {
            unsafe { libc::close(fd) };
            return Err(DnsError::Io("chmod 0660"));
        }
        Ok(DnsListener {
            fd,
            path: path.to_string(),
            epfd: -1,
            pending: Vec::new(),
            policy,
            deny_limiter: DenyLimiter::default(),
            denied: Vec::new(),
        })
    }

    pub fn fd(&self) -> i32 {
        self.fd
    }

    pub fn path(&self) -> &str {
        &self.path
    }

    /// Регистрация слушающего fd в общем `epoll`-цикле `steerd`.
    /// Принятые ранее соединения тоже переводятся под этот `epoll`.
    pub fn register_epoll(&mut self, epfd: i32) -> Result<(), DnsError> {
        self.epfd = epfd;
        self.epoll_add(self.fd)?;
        for i in 0..self.pending.len() {
            let fd = self.pending[i].fd;
            let _ = self.epoll_add(fd);
        }
        Ok(())
    }

    fn epoll_add(&self, fd: i32) -> Result<(), DnsError> {
        if self.epfd < 0 {
            return Ok(());
        }
        let mut ev: libc::epoll_event = unsafe { std::mem::zeroed() };
        ev.events = libc::EPOLLIN as u32;
        ev.u64 = fd as u64;
        if unsafe { libc::epoll_ctl(self.epfd, libc::EPOLL_CTL_ADD, fd, &mut ev) } != 0 {
            return Err(DnsError::Io("epoll_ctl(ADD)"));
        }
        Ok(())
    }

    fn epoll_del(&self, fd: i32) {
        if self.epfd < 0 {
            return;
        }
        let mut ev: libc::epoll_event = unsafe { std::mem::zeroed() };
        unsafe { libc::epoll_ctl(self.epfd, libc::EPOLL_CTL_DEL, fd, &mut ev) };
    }

    /// `true` для слушающего fd и всех принятых соединений: демон направляет
    /// события по этим fd обратно в `poll_once`.
    pub fn owns_fd(&self, fd: i32) -> bool {
        fd == self.fd || self.pending.iter().any(|c| c.fd == fd)
    }

    /// Отказы, которые разрешено записать в лог в этом цикле. Тело запроса
    /// отклонённым соединениям не дочитывается (§6 ТЗ).
    pub fn take_denied(&mut self) -> Vec<PeerCred> {
        std::mem::take(&mut self.denied)
    }

    fn accept_pending(&mut self) {
        loop {
            let cfd = unsafe {
                libc::accept4(
                    self.fd,
                    std::ptr::null_mut(),
                    std::ptr::null_mut(),
                    libc::SOCK_NONBLOCK | libc::SOCK_CLOEXEC,
                )
            };
            if cfd < 0 {
                if std::io::Error::last_os_error().raw_os_error() == Some(libc::EINTR) {
                    continue;
                }
                break; // EAGAIN: больше ожидающих соединений нет.
            }
            // Отказ до чтения первого байта: чужие uid/gid не попадают в epoll.
            if crate::peercred::authorize(cfd, &self.policy).is_none() {
                if let Ok(cred) = crate::peercred::peer_cred(cfd) {
                    if self.deny_limiter.should_log(&cred) {
                        self.denied.push(cred);
                    }
                }
                unsafe { libc::close(cfd) };
                continue;
            }
            if self.pending.len() >= MAX_PENDING_CONNS || self.epoll_add(cfd).is_err() {
                unsafe { libc::close(cfd) };
                continue;
            }
            self.pending.push(PendingConn {
                fd: cfd,
                buf: Vec::new(),
            });
        }
    }

    /// Разобрать полные строки из буфера; битые строки пропускаются, чтобы один
    /// плохой клиент не сорвал обработку остальных записей.
    fn drain_lines(buf: &mut Vec<u8>, eof: bool, out: &mut Vec<DnsRecord>) {
        while let Some(pos) = buf.iter().position(|&b| b == b'\n') {
            let mut line: Vec<u8> = buf.drain(..=pos).collect();
            line.pop(); // '\n'
            if !line.is_empty() {
                let text = String::from_utf8_lossy(&line);
                if !text.trim().is_empty() {
                    if let Ok(rec) = decode_frame(&text) {
                        out.push(rec);
                    }
                }
            }
        }
        if eof && !buf.is_empty() {
            let tail = std::mem::take(buf);
            let text = String::from_utf8_lossy(&tail);
            if !text.trim().is_empty() {
                if let Ok(rec) = decode_frame(&text) {
                    out.push(rec);
                }
            }
        }
    }

    fn read_pending(&mut self, out: &mut Vec<DnsRecord>) {
        let mut i = 0;
        while i < self.pending.len() {
            let fd = self.pending[i].fd;
            let mut chunk = [0u8; READ_CHUNK];
            let mut close = false;
            loop {
                let n = unsafe {
                    libc::recv(
                        fd,
                        chunk.as_mut_ptr() as *mut libc::c_void,
                        chunk.len(),
                        libc::MSG_DONTWAIT,
                    )
                };
                if n > 0 {
                    self.pending[i].buf.extend_from_slice(&chunk[..n as usize]);
                    if self.pending[i].buf.len() > MAX_FRAME_BYTES {
                        close = true;
                        break;
                    }
                } else if n == 0 {
                    close = true;
                    break;
                } else {
                    match std::io::Error::last_os_error().raw_os_error() {
                        Some(libc::EINTR) => continue,
                        Some(libc::EAGAIN) => break,
                        _ => {
                            close = true;
                            break;
                        }
                    }
                }
            }
            Self::drain_lines(&mut self.pending[i].buf, close, out);
            if close {
                let conn = self.pending.remove(i);
                self.epoll_del(conn.fd);
                unsafe { libc::close(conn.fd) };
            } else {
                i += 1;
            }
        }
    }

    /// Принять новые соединения и прочитать все готовые NDJSON-строки.
    /// Соединение без данных остаётся в `epoll` и читается на следующем вызове —
    /// гонки между `accept4` и `recv` больше нет.
    pub fn poll_once(&mut self) -> Result<Vec<DnsRecord>, DnsError> {
        self.accept_pending();
        let mut out = Vec::new();
        self.read_pending(&mut out);
        Ok(out)
    }
}

impl Drop for DnsListener {
    fn drop(&mut self) {
        unsafe {
            libc::close(self.fd);
            if let Ok(p) = CString::new(self.path.as_str()) {
                libc::unlink(p.as_ptr());
            }
        }
        while let Some(conn) = self.pending.pop() {
            self.epoll_del(conn.fd);
            unsafe { libc::close(conn.fd) };
        }
    }
}

#[cfg(test)]
mod tests;
