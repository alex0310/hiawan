//! Wall-clock time for the FPTN obfuscation layer (§10.1 ТЗ).
//! Перед DNS/логином плагин синхронизирует время по NTP, чтобы obfuscator
//! не отклонял клиент из-за системных часов роутера.

use std::net::{ToSocketAddrs, UdpSocket};
use std::sync::{Mutex, MutexGuard};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

const NTP_UNIX_OFFSET: u32 = 2_208_988_800;
pub const NTP_PACKET_LEN: usize = 48;
pub const DEFAULT_NTP_TIMEOUT_MS: u64 = 700;
/// Публичные NTP-серверы; при недоступности остаётся системное время.
pub const NTP_SERVERS: [(&str, u16); 3] = [
    ("time.cloudflare.com", 123),
    ("pool.ntp.org", 123),
    ("162.159.200.1", 123),
];

struct Base {
    unix: u64,
    mono: Instant,
}

static BASE: Mutex<Option<Base>> = Mutex::new(None);

fn lock_base() -> MutexGuard<'static, Option<Base>> {
    match BASE.lock() {
        Ok(guard) => guard,
        Err(poisoned) => poisoned.into_inner(),
    }
}

fn system_unix_seconds() -> u64 {
    match SystemTime::now().duration_since(UNIX_EPOCH) {
        Ok(d) => d.as_secs(),
        Err(_) => 0,
    }
}

/// Current Unix time in seconds, using monotonic base when available.
pub fn now_timestamp() -> u32 {
    let secs = {
        let base = lock_base();
        match *base {
            Some(ref b) => b.unix.saturating_add(b.mono.elapsed().as_secs()),
            None => system_unix_seconds(),
        }
    };
    secs as u32
}

pub fn is_synced() -> bool {
    lock_base().is_some()
}

/// Клиентский NTP-пакет: LI=0, VN=4, Mode=3.
pub fn build_ntp_packet() -> [u8; NTP_PACKET_LEN] {
    let mut packet = [0u8; NTP_PACKET_LEN];
    packet[0] = 0x23;
    packet
}

/// Разбор серверного ответа и установка монотонной базы времени.
pub fn apply_ntp_reply(reply: &[u8]) -> bool {
    if reply.len() < NTP_PACKET_LEN {
        return false;
    }
    let first = reply[0];
    if first & 0x07 != 4 || first >> 3 & 0x07 != 4 {
        return false;
    }
    let ntp_secs = u32::from_be_bytes([reply[40], reply[41], reply[42], reply[43]]);
    let unix = ntp_secs.saturating_sub(NTP_UNIX_OFFSET) as u64;
    if unix < 1_600_000_000 {
        return false;
    }
    let mut base = lock_base();
    *base = Some(Base {
        unix,
        mono: Instant::now(),
    });
    true
}

/// Один NTP-запрос с таймаутом. Возвращает `true` при успешной синхронизации.
fn ntp_query(server: &str, port: u16, timeout: Duration) -> bool {
    let Ok(addrs) = (server, port).to_socket_addrs() else {
        return false;
    };
    let Some(addr) = addrs.into_iter().next() else {
        return false;
    };
    let Ok(socket) = UdpSocket::bind("0.0.0.0:0") else {
        return false;
    };
    if socket.set_read_timeout(Some(timeout)).is_err()
        || socket.set_write_timeout(Some(timeout)).is_err()
    {
        return false;
    }
    let packet = build_ntp_packet();
    if socket.send_to(&packet, addr).is_err() {
        return false;
    }
    let mut reply = [0u8; NTP_PACKET_LEN];
    match socket.recv(&mut reply) {
        Ok(_) => apply_ntp_reply(&reply),
        Err(_) => false,
    }
}

/// Синхронизация на старте: первый ответивший сервер задаёт базу времени.
pub fn sync_at_startup_with(servers: &[(&str, u16)], timeout_ms: u64) -> bool {
    let timeout = Duration::from_millis(timeout_ms);
    for (server, port) in servers {
        if ntp_query(server, *port, timeout) {
            return true;
        }
    }
    false
}

pub fn sync_at_startup() -> bool {
    sync_at_startup_with(&NTP_SERVERS, DEFAULT_NTP_TIMEOUT_MS)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn reply(unix: u64, first: u8) -> Vec<u8> {
        let mut data = vec![0u8; NTP_PACKET_LEN];
        data[0] = first;
        let ntp = (unix as u32).saturating_add(NTP_UNIX_OFFSET);
        data[40..44].copy_from_slice(&ntp.to_be_bytes());
        data
    }

    #[test]
    fn system_time_fallback() {
        *lock_base() = None;
        assert!(now_timestamp() > 1_600_000_000);
    }

    #[test]
    fn ntp_packet_and_reply() {
        assert_eq!(build_ntp_packet()[0], 0x23);
        assert!(apply_ntp_reply(&reply(1_750_000_000, 0x24)));
        assert!(is_synced());
        let now = now_timestamp();
        assert!((1_750_000_000..=1_750_000_005).contains(&now));
        assert!(!apply_ntp_reply(&reply(1_750_000_000, 0x23)));
        assert!(!apply_ntp_reply(&reply(1_750_000_000, 0x34)));
        assert!(!apply_ntp_reply(&reply(1_000_000, 0x24)));
        assert!(!apply_ntp_reply(&[0u8; 4]));
    }

    #[test]
    fn unreachable_servers_fall_back_to_system_time() {
        let ok = sync_at_startup_with(&[("127.0.0.1", 1)], 10);
        assert!(!ok);
        let _ = now_timestamp();
    }

    #[test]
    fn poisoned_base_is_recovered() {
        let _ = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            let _guard = BASE.lock().unwrap();
            panic!("poison the time base");
        }));
        let _ = now_timestamp();
        let _ = is_synced();
    }
}
