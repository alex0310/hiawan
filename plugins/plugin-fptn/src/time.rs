//! Wall-clock time for the FPTN obfuscation layer.
//!
//! Both the reality-mode decoy session id (`IsDecoyHandshakeSessionID2`) and
//! every `TlsObfuscator2` record header carry a Unix timestamp that the peer
//! accepts only within ±120 s (`kTimeShiftSeconds`). A router without an RTC
//! boots at 1970 and stays there until NTP completes, so a handshake sent
//! before that looks like a decoy probe: the server forwards it to the spoofed
//! SNI host and the tunnel never comes up.
//!
//! Upstream fixes this with `fptn::time::TimeProvider`, which asks NTP for the
//! real time at startup. We do the same, but keep the result as a monotonic
//! base instead of an offset from the system clock: a later `sysntpd` step
//! must not skew the timestamps we already computed.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, ToSocketAddrs, UdpSocket};
use std::sync::Mutex;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

/// Servers used by upstream `TimeProvider`.
const NTP_SERVERS: &[&str] = &["pool.ntp.org", "ru.pool.ntp.org", "ntp.ix.ru"];
/// Direct IP endpoints with stable anycast addresses.
///
/// Tried before the names above: the OpenWrt init points dnsmasq at the VPN
/// DNS (`172.20.0.1`) as soon as the service starts, before the tunnel exists,
/// so every name lookup can fail with `EAI_AGAIN` even though the WAN resolver
/// works. NTP must not depend on DNS or the clock can never be repaired.
const NTP_FALLBACK_IPS: &[&str] = &[
    "194.190.168.1",   // ntp.ix.ru (RU)
    "162.159.200.1",   // time.cloudflare.com
    "162.159.200.123", // time.cloudflare.com
    "216.239.35.0",    // time.google.com
];
const NTP_PORT: u16 = 123;
const NTP_PACKET_LEN: usize = 48;
/// Seconds between the NTP epoch (1900-01-01) and the Unix epoch.
const NTP_UNIX_DELTA: u64 = 2_208_988_800;
/// Per-server receive timeout.
const NTP_TIMEOUT: Duration = Duration::from_secs(2);
/// Peers accept ±120 s; refresh long before monotonic drift matters.
const RESYNC_INTERVAL: Duration = Duration::from_secs(6 * 60 * 60);
/// Retry cadence while the clock is sane but NTP has not answered yet.
const RETRY_INTERVAL: Duration = Duration::from_secs(30);
/// Retry cadence when the clock is clearly unset: every handshake is doomed,
/// so a few seconds of extra latency is cheaper than a failed connection.
const RETRY_INTERVAL_UNSET: Duration = Duration::from_secs(10);

struct Base {
    unix: u64,
    mono: Instant,
}

static BASE: Mutex<Option<Base>> = Mutex::new(None);
static LAST_ATTEMPT: Mutex<Option<Instant>> = Mutex::new(None);

fn system_unix_seconds() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

fn system_unix_f64() -> f64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs_f64())
        .unwrap_or(0.0)
}

/// Current Unix time in seconds, using the NTP-corrected monotonic base when
/// one is available and the raw system clock otherwise.
pub fn now_timestamp() -> u32 {
    let secs = {
        let base = BASE.lock().unwrap_or_else(|e| e.into_inner());
        match *base {
            Some(ref b) => b.unix.saturating_add(b.mono.elapsed().as_secs()),
            None => system_unix_seconds(),
        }
    };
    secs as u32
}

pub fn is_synced() -> bool {
    BASE.lock().unwrap_or_else(|e| e.into_inner()).is_some()
}

/// Retry NTP if the base is not set yet, at most once per cooldown.
///
/// Called before connection attempts: the network may come up a few seconds
/// after the client, and the startup sync may have been too early. The cooldown
/// keeps a blocked UDP/123 from slowing down every reconnect.
pub fn ensure_synced() {
    if is_synced() {
        return;
    }
    let now = Instant::now();
    {
        let mut last = LAST_ATTEMPT.lock().unwrap_or_else(|e| e.into_inner());
        let cooldown = if system_unix_seconds() >= 1_700_000_000 {
            RETRY_INTERVAL
        } else {
            RETRY_INTERVAL_UNSET
        };
        if last.is_some_and(|t| now.saturating_duration_since(t) < cooldown) {
            return;
        }
        *last = Some(now);
    }
    let _ = sync(Duration::from_secs(3));
}

/// Sync once at startup and then periodically in the background.
///
/// When the system clock is clearly unset (before 2023) keep retrying for up to
/// 30 s: without an RTC the boot-time clock is 1970 until `sysntpd` completes,
/// and a single too-early attempt would doom the first handshakes.
pub fn sync_at_startup() {
    let system = system_unix_seconds();
    if system >= 1_700_000_000 {
        let _ = sync(Duration::from_secs(3));
    } else {
        let deadline = Instant::now() + Duration::from_secs(30);
        loop {
            if sync(Duration::from_secs(5)) {
                break;
            }
            if Instant::now() >= deadline {
                break;
            }
            std::thread::sleep(Duration::from_secs(2));
        }
    }
    if !is_synced() {
        log::warn!(
            "time: NTP sync failed, using the system clock (unix {}); \
             FPTN peers reject timestamps outside ±120 s",
            system_unix_seconds()
        );
    }
    spawn_periodic_sync();
}

fn spawn_periodic_sync() {
    let _ = std::thread::Builder::new()
        .name("ntp-sync".into())
        .spawn(|| loop {
            let wait = if is_synced() {
                RESYNC_INTERVAL
            } else {
                Duration::from_secs(60)
            };
            std::thread::sleep(wait);
            let _ = sync(Duration::from_secs(10));
        });
}

/// Try each server once, within `budget` in total. Returns `true` as soon as
/// one of them answers with a valid response.
fn sync(budget: Duration) -> bool {
    *LAST_ATTEMPT.lock().unwrap_or_else(|e| e.into_inner()) = Some(Instant::now());
    let deadline = Instant::now() + budget;

    // Direct addresses first: DNS may already be pointed at the VPN DNS while
    // the tunnel is still down (see `NTP_FALLBACK_IPS`).
    for ip in NTP_FALLBACK_IPS {
        let remaining = deadline.saturating_duration_since(Instant::now());
        if remaining.is_zero() {
            break;
        }
        let Ok(ip) = ip.parse::<IpAddr>() else {
            continue;
        };
        let addr = SocketAddr::new(ip, NTP_PORT);
        if let Some(sample) = query(addr, remaining.min(NTP_TIMEOUT)) {
            return accept_sample(addr, sample);
        }
    }

    for host in NTP_SERVERS {
        let remaining = deadline.saturating_duration_since(Instant::now());
        if remaining.is_zero() {
            break;
        }
        let addrs = match (*host, NTP_PORT).to_socket_addrs() {
            Ok(addrs) => addrs,
            Err(e) => {
                log::debug!("time: cannot resolve {}: {}", host, e);
                continue;
            }
        };
        for addr in addrs.take(2) {
            let remaining = deadline.saturating_duration_since(Instant::now());
            if remaining.is_zero() {
                break;
            }
            if let Some(sample) = query(addr, remaining.min(NTP_TIMEOUT)) {
                return accept_sample(addr, sample);
            }
        }
    }
    false
}

fn accept_sample(addr: SocketAddr, sample: Sample) -> bool {
    *BASE.lock().unwrap_or_else(|e| e.into_inner()) = Some(Base {
        unix: sample.unix,
        mono: sample.mono,
    });
    log::info!(
        "time: NTP sync via {}: unix {}, offset {:+.3} s",
        addr,
        sample.unix,
        sample.offset
    );
    maybe_set_system_clock(sample.unix, sample.offset);
    true
}

struct Sample {
    unix: u64,
    offset: f64,
    mono: Instant,
}

/// Step the wall clock when it is outside the protocol tolerance.
///
/// The client normally runs as root on the router, so NTP can repair `date`,
/// logs and DNS caches too. The monotonic base above keeps our own timestamps
/// stable across the jump; a regular user (e.g. `--check`) simply gets EPERM.
fn maybe_set_system_clock(unix: u64, offset: f64) {
    #[cfg(target_os = "linux")]
    {
        if offset.abs() <= 120.0 {
            return;
        }
        let ts = libc::timespec {
            tv_sec: unix as libc::time_t,
            tv_nsec: 0,
        };
        let rc = unsafe { libc::clock_settime(libc::CLOCK_REALTIME, &ts) };
        if rc == 0 {
            log::warn!(
                "time: system clock was off by {:+.0} s, set to unix {}",
                offset,
                unix
            );
        } else {
            log::debug!(
                "time: cannot set system clock: {}",
                std::io::Error::last_os_error()
            );
        }
    }
    #[cfg(not(target_os = "linux"))]
    {
        let _ = (unix, offset);
    }
}

fn query(addr: SocketAddr, timeout: Duration) -> Option<Sample> {
    let bind_addr = match addr.ip() {
        IpAddr::V4(_) => SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), 0),
        IpAddr::V6(_) => SocketAddr::new(IpAddr::V6(Ipv6Addr::UNSPECIFIED), 0),
    };
    let socket = UdpSocket::bind(bind_addr).ok()?;
    socket.connect(addr).ok()?;
    socket.set_read_timeout(Some(timeout)).ok()?;
    socket.set_write_timeout(Some(timeout)).ok()?;

    // LI=0, version=4, mode=3 (client). The transmit timestamp is random so
    // the response's originate field can be matched exactly.
    let mut req = [0u8; NTP_PACKET_LEN];
    req[0] = 0x23;
    getrandom::getrandom(&mut req[40..48]).ok()?;

    let t1 = system_unix_f64();
    let mono1 = Instant::now();
    socket.send(&req).ok()?;
    let mut resp = [0u8; NTP_PACKET_LEN];
    let n = socket.recv(&mut resp).ok()?;
    let mono4 = Instant::now();
    // Extrapolate t4 from t1 on the monotonic clock: a concurrent sysntpd step
    // between send and receive must not corrupt the round-trip estimate.
    let t4 = t1 + mono4.saturating_duration_since(mono1).as_secs_f64();
    if n < NTP_PACKET_LEN {
        return None;
    }
    let (unix, offset) = parse_response(&req[40..48], &resp, t1, t4)?;
    Some(Sample {
        unix,
        offset,
        mono: mono4,
    })
}

/// Validate an SNTP reply and compute `(true Unix time at t4, local offset)`.
///
/// Kept pure so the packet handling is testable without a network.
fn parse_response(req_tx: &[u8], resp: &[u8], t1: f64, t4: f64) -> Option<(u64, f64)> {
    if req_tx.len() != 8 || resp.len() < NTP_PACKET_LEN {
        return None;
    }
    // Mode 4 = server; stratum 0 is a kiss-o'-death and 16 means unsynchronized.
    if resp[0] & 0x07 != 4 || !(1..=15).contains(&resp[1]) {
        return None;
    }
    // The originate field must echo our (random) transmit timestamp.
    if resp[24..32] != req_tx[..] {
        return None;
    }
    let t2 = ntp_timestamp(&resp[32..40])?;
    let t3 = ntp_timestamp(&resp[40..48])?;
    // Receive/transmit on the server must bracket each other closely; a large
    // gap means a bogus timestamp.
    if (t3 - t2).abs() > 2.0 {
        return None;
    }
    let offset = ((t2 - t1) + (t3 - t4)) / 2.0;
    let unix = (t4 + offset).round();
    // 2017..2099: anything outside is a broken packet, not a real clock.
    if !(1_500_000_000.0..4_100_000_000.0).contains(&unix) {
        return None;
    }
    Some((unix as u64, offset))
}

fn ntp_timestamp(bytes: &[u8]) -> Option<f64> {
    if bytes.len() != 8 {
        return None;
    }
    let secs = u32::from_be_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]);
    let frac = u32::from_be_bytes([bytes[4], bytes[5], bytes[6], bytes[7]]);
    let unix = secs as f64 - NTP_UNIX_DELTA as f64 + frac as f64 / 4_294_967_296.0;
    if unix <= 0.0 {
        return None;
    }
    Some(unix)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn fallback_endpoints_are_ipv4() {
        assert!(!NTP_FALLBACK_IPS.is_empty());
        for ip in NTP_FALLBACK_IPS {
            assert!(ip.parse::<Ipv4Addr>().is_ok(), "not an IPv4 address: {ip}");
        }
    }

    fn ntp_bytes(unix: f64) -> [u8; 8] {
        let ntp = unix + NTP_UNIX_DELTA as f64;
        let secs = ntp.trunc() as u32;
        let frac = (ntp.fract() * 4_294_967_296.0) as u32;
        let mut out = [0u8; 8];
        out[..4].copy_from_slice(&secs.to_be_bytes());
        out[4..].copy_from_slice(&frac.to_be_bytes());
        out
    }

    fn reply(t2: f64, t3: f64) -> ([u8; 8], [u8; 48]) {
        let req_tx = [1, 2, 3, 4, 5, 6, 7, 8];
        let mut resp = [0u8; 48];
        resp[0] = 0x24; // LI=0, version=4, mode=4 (server)
        resp[1] = 2; // stratum
        resp[24..32].copy_from_slice(&req_tx);
        resp[32..40].copy_from_slice(&ntp_bytes(t2));
        resp[40..48].copy_from_slice(&ntp_bytes(t3));
        (req_tx, resp)
    }

    #[test]
    fn parses_ntp_timestamp() {
        let ts = 1_767_225_600.0; // 2026-01-01T00:00:00Z
        let parsed = ntp_timestamp(&ntp_bytes(ts)).unwrap();
        assert!((parsed - ts).abs() < 0.001);
    }

    #[test]
    fn computes_offset_and_true_time() {
        let (req_tx, resp) = reply(1_800_000_000.0, 1_800_000_000.5);
        let (unix, offset) = parse_response(&req_tx, &resp, 1_000_000.0, 1_000_000.25).unwrap();
        // offset = ((t2 - t1) + (t3 - t4)) / 2
        assert!((offset - 1_799_000_000.125).abs() < 1e-6);
        // t4 + offset = 1800000000.375, rounded to whole seconds.
        assert_eq!(unix, 1_800_000_000);
    }

    #[test]
    fn rejects_kiss_of_death() {
        let (req_tx, mut resp) = reply(2_000.0, 2_000.5);
        resp[1] = 0;
        assert!(parse_response(&req_tx, &resp, 1_000.0, 1_000.25).is_none());
    }

    #[test]
    fn rejects_foreign_originate_timestamp() {
        let (req_tx, mut resp) = reply(2_000.0, 2_000.5);
        resp[24] ^= 0xFF;
        assert!(parse_response(&req_tx, &resp, 1_000.0, 1_000.25).is_none());
    }

    #[test]
    fn rejects_client_mode_reply() {
        let (req_tx, mut resp) = reply(2_000.0, 2_000.5);
        resp[0] = 0x23; // mode 3, not a server reply
        assert!(parse_response(&req_tx, &resp, 1_000.0, 1_000.25).is_none());
    }

    #[test]
    fn rejects_server_timestamps_far_apart() {
        let (req_tx, resp) = reply(2_000.0, 2_010.0);
        assert!(parse_response(&req_tx, &resp, 1_000.0, 1_000.25).is_none());
    }
}
