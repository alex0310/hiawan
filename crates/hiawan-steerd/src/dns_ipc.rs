//! Активный канал DNS→`steerd`: неблокирующий AF_UNIX сокет в `epoll`-цикле
//! (§21 ТЗ). Никаких async-фреймворков: `socket` + `accept4` + `recv` на
//! прямых syscalls. Протокол — NDJSON, по одному сообщению на строку.

use crate::dns_cache::{parse_ip, DnsRecord, IpAddr};
use core::fmt;
use std::ffi::CString;
use std::string::{String, ToString};
use std::vec::Vec;

pub const DNS_SOCKET_PATH: &str = "/run/hiawan/dns.sock";
pub const DNS_SOCKET_MODE: u32 = 0o660;
pub const MAX_FRAME_BYTES: usize = 64 * 1024;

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

pub struct DnsListener {
    fd: i32,
    path: String,
}

impl DnsListener {
    /// `bind` + `listen` + `chmod 0660`. Сокет неблокирующий.
    pub fn bind(path: &str) -> Result<DnsListener, DnsError> {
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
        })
    }

    pub fn fd(&self) -> i32 {
        self.fd
    }

    pub fn path(&self) -> &str {
        &self.path
    }

    /// Регистрация слушающего fd в общем `epoll`-цикле `steerd`.
    pub fn register_epoll(&self, epfd: i32) -> Result<(), DnsError> {
        let mut ev: libc::epoll_event = unsafe { std::mem::zeroed() };
        ev.events = libc::EPOLLIN as u32;
        ev.u64 = self.fd as u64;
        let rc = unsafe { libc::epoll_ctl(epfd, libc::EPOLL_CTL_ADD, self.fd, &mut ev) };
        if rc != 0 {
            return Err(DnsError::Io("epoll_ctl(ADD)"));
        }
        Ok(())
    }

    /// Один проход без блокировки: принять все ожидающие соединения, прочитать
    /// NDJSON-строки, вернуть записи. EAGAIN → пустой вектор (не ошибка).
    pub fn poll_once(&self) -> Result<Vec<DnsRecord>, DnsError> {
        let mut out = Vec::new();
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
                break;
            }
            let mut buf = [0u8; MAX_FRAME_BYTES];
            let n = unsafe {
                libc::recv(
                    cfd,
                    buf.as_mut_ptr() as *mut libc::c_void,
                    buf.len(),
                    libc::MSG_DONTWAIT,
                )
            };
            if n > 0 {
                let text = String::from_utf8_lossy(&buf[..n as usize]);
                for line in text.lines() {
                    if !line.trim().is_empty() {
                        out.push(decode_frame(line)?);
                    }
                }
            }
            unsafe { libc::close(cfd) };
        }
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
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Write;
    use std::os::unix::fs::PermissionsExt;
    use std::os::unix::net::UnixStream;

    fn temp_socket(name: &str) -> String {
        let dir = std::env::temp_dir().join("hiawan-dns-tests");
        std::fs::create_dir_all(&dir).unwrap();
        let p = dir.join(name);
        let _ = std::fs::remove_file(&p);
        p.to_string_lossy().into_owned()
    }

    const LINE: &str =
        "{\"domain\":\"example.com\",\"ips\":[\"1.2.3.4\",\"::1\"],\"ttl\":300,\"rcode\":0}";

    #[test]
    fn display_for_all_errors() {
        let all = [
            DnsError::Io("x"),
            DnsError::BadPath,
            DnsError::BadJson,
            DnsError::BadIp("x".into()),
            DnsError::WouldBlock,
            DnsError::FrameTooLarge,
        ];
        for e in &all {
            assert!(!e.to_string().is_empty());
        }
    }

    #[test]
    fn decode_frame_valid() {
        let r = decode_frame(LINE).unwrap();
        assert_eq!(r.domain, "example.com");
        assert_eq!(r.ips.len(), 2);
        assert_eq!(r.ips[0], IpAddr::V4([1, 2, 3, 4]));
        assert_eq!(r.ttl, 300);
        assert_eq!(r.rcode, 0);
    }

    #[test]
    fn decode_frame_rejects_bad_json_ip_and_oversize() {
        assert_eq!(decode_frame("not json"), Err(DnsError::BadJson));
        assert!(matches!(
            decode_frame("{\"domain\":\"x\",\"ips\":[\"bad\"],\"ttl\":1,\"rcode\":0}"),
            Err(DnsError::BadIp(_))
        ));
        let big = "x".repeat(MAX_FRAME_BYTES + 1);
        assert_eq!(decode_frame(&big), Err(DnsError::FrameTooLarge));
    }

    #[test]
    fn encode_decode_roundtrip_v4() {
        let rec = DnsRecord {
            domain: "a.example".to_string(),
            ips: vec![IpAddr::V4([10, 0, 0, 1])],
            ttl: 120,
            rcode: 0,
        };
        assert_eq!(decode_frame(&encode_frame(&rec)).unwrap(), rec);
    }

    #[test]
    fn bind_accept_and_poll_once() {
        let path = temp_socket("dns.sock");
        let listener = DnsListener::bind(&path).unwrap();
        assert_eq!(listener.path(), path);
        assert!(listener.fd() >= 0);
        let meta = std::fs::metadata(&path).unwrap();
        assert_eq!(meta.permissions().mode() & 0o777, 0o660);

        // Нет соединений — пустой результат, без блокировки.
        assert!(listener.poll_once().unwrap().is_empty());

        let mut client = UnixStream::connect(&path).unwrap();
        client.write_all(LINE.as_bytes()).unwrap();
        client.write_all(b"\n").unwrap();
        client.flush().unwrap();
        // Даём ядру доставить данные в неблокирующий слушающий сокет.
        for _ in 0..100 {
            if let Ok(v) = listener.poll_once() {
                if !v.is_empty() {
                    assert_eq!(v[0].domain, "example.com");
                    return;
                }
            }
            std::thread::yield_now();
        }
        panic!("poll_once не принял NDJSON");
    }

    #[test]
    fn bind_rejects_empty_and_long_path() {
        assert!(matches!(DnsListener::bind(""), Err(DnsError::BadPath)));
        let long = format!("/tmp/{}", "x".repeat(200));
        assert!(matches!(DnsListener::bind(&long), Err(DnsError::BadPath)));
    }

    #[test]
    fn epoll_registration_works() {
        let path = temp_socket("epoll.sock");
        let listener = DnsListener::bind(&path).unwrap();
        let epfd = unsafe { libc::epoll_create1(libc::EPOLL_CLOEXEC) };
        assert!(epfd >= 0);
        assert!(listener.register_epoll(epfd).is_ok());
        unsafe { libc::close(epfd) };
    }

    #[test]
    fn constants_are_stable() {
        assert_eq!(DNS_SOCKET_PATH, "/run/hiawan/dns.sock");
        assert_eq!(DNS_SOCKET_MODE, 0o660);
        assert_eq!(MAX_FRAME_BYTES, 65536);
    }
}
