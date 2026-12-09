//! Фоновая проверка туннелей: если домен из списка не коннектится через
//! туннель, но коннектится напрямую — его IP временно идёт в WAN.
//! Сокеты/нфт только здесь; чистые хелперы — в lib.

use hiawan_steerd::{nftsets, tunnel_failover};
use std::fs;
use std::net::{IpAddr, ToSocketAddrs};
use std::process::Command;
use std::time::Duration;

extern "C" {
    fn socket(domain: i32, ty: i32, proto: i32) -> i32;
    fn setsockopt(fd: i32, level: i32, name: i32, val: *const i32, len: u32) -> i32;
    fn fcntl(fd: i32, cmd: i32, arg: i32) -> i32;
    fn connect(fd: i32, addr: *const SockAddrIn, len: u32) -> i32;
    fn poll(fds: *mut PollFd, nfds: u64, timeout: i32) -> i32;
    fn getsockopt(fd: i32, level: i32, name: i32, val: *mut i32, len: *mut u32) -> i32;
}

const AF_INET: i32 = 2;
const SOCK_STREAM: i32 = 1;
const SOL_SOCKET: i32 = 1;
const SO_MARK: i32 = 36;
const SO_ERROR: i32 = 4;
const F_SETFL: i32 = 4;
const O_NONBLOCK: i32 = 0x800;
const POLLOUT: i16 = 4;

#[repr(C)]
struct SockAddrIn {
    family: u16,
    port: u16,
    addr: u32,
    zero: [u8; 8],
}

#[repr(C)]
struct PollFd {
    fd: i32,
    events: i16,
    revents: i16,
}

/// TCP-connect с fwmark: true только если handshake установился.
fn probe(ip: [u8; 4], port: u16, mark: u32, timeout_ms: i32) -> bool {
    unsafe {
        let fd = socket(AF_INET, SOCK_STREAM, 0);
        if fd < 0 {
            return false;
        }
        if mark != 0
            && setsockopt(
                fd,
                SOL_SOCKET,
                SO_MARK,
                &mark as *const u32 as *const i32,
                4,
            ) != 0
        {
            libc_close(fd);
            return false;
        }
        fcntl(fd, F_SETFL, O_NONBLOCK);
        let sa = SockAddrIn {
            family: AF_INET as u16,
            port: port.to_be(),
            addr: u32::from_be_bytes(ip),
            zero: [0; 8],
        };
        let _ = connect(fd, &sa, std::mem::size_of::<SockAddrIn>() as u32);
        let mut pfd = PollFd {
            fd,
            events: POLLOUT,
            revents: 0,
        };
        let rc = poll(&mut pfd, 1, timeout_ms);
        let ok = if rc > 0 {
            let mut err = 0i32;
            let mut len = 4u32;
            getsockopt(fd, SOL_SOCKET, SO_ERROR, &mut err, &mut len) == 0 && err == 0
        } else {
            false
        };
        libc_close(fd);
        ok
    }
}

extern "C" {
    fn close(fd: i32) -> i32;
}

fn libc_close(fd: i32) {
    unsafe {
        close(fd);
    }
}

fn add_direct(ip: &str) {
    let v6 = ip.contains(':');
    if let Some(args) = nftsets::direct_element_args(v6, ip) {
        if let Err(e) = Command::new("nft").args(&args).output() {
            eprintln!("hiawan failover: nft {ip}: {e}");
        }
    }
}

fn check(spec_path: &str) {
    let spec = match fs::read_to_string(spec_path) {
        Ok(t) => t,
        Err(_) => return,
    };
    let mut checked = 0usize;
    let mut domains_checked = 0usize;
    'tunnel_lists: for (list, route_id) in tunnel_failover::tunnel_lists(&spec) {
        let Some(file) = tunnel_failover::list_file(&spec, &list) else {
            continue;
        };
        let Ok(text) = fs::read_to_string(&file) else {
            continue;
        };
        for domain in text
            .lines()
            .map(str::trim)
            .filter(|s| !s.is_empty() && !s.starts_with('#'))
        {
            if domains_checked >= 16 || checked >= 16 {
                break 'tunnel_lists;
            }
            domains_checked += 1;
            let addrs: Vec<IpAddr> = match format!("{domain}:443").to_socket_addrs() {
                Ok(a) => a.map(|a| a.ip()).collect(),
                Err(_) => continue,
            };
            for ip in addrs.into_iter().take(1) {
                let IpAddr::V4(v4) = ip else { continue };
                checked += 1;
                let mark = (route_id as u32) << 16;
                let tunnel_ok = probe(v4.octets(), 443, mark, 4000);
                let direct_ok = probe(v4.octets(), 443, 0, 4000);
                eprintln!(
                    "hiawan failover: {domain} {}.{}.{}.{} tunnel={tunnel_ok} direct={direct_ok}",
                    v4.octets()[0],
                    v4.octets()[1],
                    v4.octets()[2],
                    v4.octets()[3]
                );
                // Туннель работает — исключение не нужно.
                if tunnel_ok {
                    continue;
                }
                // Без туннеля тоже не работает — проблема не в маршруте.
                if direct_ok {
                    let text = format!(
                        "{}.{}.{}.{}",
                        v4.octets()[0],
                        v4.octets()[1],
                        v4.octets()[2],
                        v4.octets()[3]
                    );
                    eprintln!("hiawan failover: {domain} ({text}) через туннель недоступен, direct работает");
                    add_direct(&text);
                }
            }
        }
    }
}

/// Фоновый цикл: проверяем раз в 5 минут, set-иptimeout сам снимает исключение.
pub(super) fn watch(spec_path: String) {
    // Первая проверка через минуту после старта, дальше раз в 5 минут.
    std::thread::sleep(Duration::from_secs(60));
    loop {
        check(&spec_path);
        std::thread::sleep(Duration::from_secs(300));
    }
}
