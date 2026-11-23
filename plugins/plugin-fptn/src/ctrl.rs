use std::io;
use std::time::Duration;

use crate::api::{self, client_agent, API_WS};

use crate::protocol::yaff::{self, Incoming};
use crate::transport::ws::WsClient;

pub const CLIENT_VERSION: &str = env!("CARGO_PKG_VERSION");
/// Socket/handshake/HTTP timeout, matching upstream's 10 s socket timeouts.
pub const DEFAULT_TIMEOUT: Duration = Duration::from_secs(10);
pub const WS_TIMEOUT: Duration = Duration::from_secs(10);
/// Retry budget for the DNS fetch. The server's reality-mode handshake and
/// HTTP phase are both intermittently flaky, so the login race and the DNS
/// lookup are both retried.
pub const LOGIN_ATTEMPTS: usize = 3;
pub const RETRY_DELAY: Duration = Duration::from_millis(500);

type DnsFetch = fn(&str, u16, &str, &str, bool, Duration) -> io::Result<(String, String)>;

struct DnsFetchReq<'a> {
    host: &'a str,
    port: u16,
    sni: &'a str,
    token: &'a str,
    reality: bool,
    timeout: Duration,
    attempts: usize,
    fetch: DnsFetch,
}

/// Retry loop shared by [`Controller::fetch_dns`]. Injecting the fetch and the
/// attempt count keeps the retry/error handling testable without a server.
fn fetch_dns_with(req: DnsFetchReq<'_>) -> io::Result<(String, String)> {
    let mut last_err = None;
    for attempt in 0..req.attempts {
        match (req.fetch)(
            req.host,
            req.port,
            req.sni,
            req.token,
            req.reality,
            req.timeout,
        ) {
            Ok(v) => return Ok(v),
            Err(e) => {
                log::warn!("dns attempt {}/{} failed: {}", attempt + 1, req.attempts, e);
                last_err = Some(e);
                if attempt + 1 < req.attempts {
                    std::thread::sleep(RETRY_DELAY);
                }
            }
        }
    }
    Err(last_err.unwrap_or_else(|| io::Error::other("dns failed")))
}

/// Validate the first WebSocket frame and store the assignment it carries.
fn apply_initial_frame(
    assigned: &mut Option<AssignedIps>,
    frame: crate::transport::ws::Frame,
) -> io::Result<()> {
    match frame {
        crate::transport::ws::Frame::Binary(data) => {
            let msg = yaff::parse_message(&data)
                .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "bad YAFF frame"))?;
            match msg {
                Incoming::IpAssignment { ipv4, ipv6 } => {
                    *assigned = Some(AssignedIps {
                        ipv4: String::from_utf8_lossy(&ipv4).to_string(),
                        ipv6: String::from_utf8_lossy(&ipv6).to_string(),
                    });
                }
                other => {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        format!("unexpected YAFF: {:?}", other),
                    ))
                }
            }
        }
        _ => {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "first WS frame not binary",
            ))
        }
    }
    Ok(())
}

#[derive(Clone, Debug)]
pub struct AssignedIps {
    pub ipv4: String,
    pub ipv6: String,
}

pub struct Controller {
    host: String,
    port: u16,
    sni: String,
    token: String,
    reality: bool,
    fwmark: u32,
    assigned: Option<AssignedIps>,
}

impl Controller {
    pub fn new(host: &str, port: u16, sni: &str, token: &str, reality: bool) -> Self {
        Self::new_with_mark(host, port, sni, token, reality, 0)
    }

    pub fn new_with_mark(
        host: &str,
        port: u16,
        sni: &str,
        token: &str,
        reality: bool,
        fwmark: u32,
    ) -> Self {
        Self {
            host: host.to_string(),
            port,
            sni: sni.to_string(),
            token: token.to_string(),
            reality,
            fwmark,
            assigned: None,
        }
    }

    /// Fetch the DNS settings, retrying a few times. The reality-mode
    /// handshake and HTTP phase are both intermittently flaky on the server, so
    /// a couple of retries noticeably improve the success rate.
    pub fn fetch_dns(
        host: &str,
        port: u16,
        sni: &str,
        token: &str,
        reality: bool,
        timeout: Duration,
    ) -> io::Result<(String, String)> {
        fetch_dns_with(DnsFetchReq {
            host,
            port,
            sni,
            token,
            reality,
            timeout,
            attempts: LOGIN_ATTEMPTS,
            fetch: api::dns,
        })
    }

    /// Establish WS connection and receive the initial `IPAssignment` message.
    pub fn connect_ws(
        &mut self,
        host_header: Option<&str>,
        session_id: Option<&str>,
        timeout: Duration,
    ) -> io::Result<WsClient> {
        let hh = host_header
            .map(|x| x.to_string())
            .unwrap_or_else(|| format!("{}:{}", self.host, self.port));
        let agent = client_agent(CLIENT_VERSION);
        let mut ws = WsClient::connect_with_mark(
            &self.host,
            self.port,
            &self.sni,
            &hh,
            API_WS,
            &self.token,
            &agent,
            session_id,
            self.reality,
            timeout,
            self.fwmark,
        )?;
        let frame = ws.read_frame_blocking(timeout)?;
        apply_initial_frame(&mut self.assigned, frame)?;
        Ok(ws)
    }

    pub fn assigned(&self) -> Option<&AssignedIps> {
        self.assigned.as_ref()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::transport::ws::Frame;
    use std::sync::atomic::{AtomicUsize, Ordering};

    fn args() -> (
        &'static str,
        u16,
        &'static str,
        &'static str,
        bool,
        Duration,
    ) {
        (
            "127.0.0.1",
            1,
            "sni",
            "tok",
            false,
            Duration::from_millis(50),
        )
    }

    fn always_fails(
        _: &str,
        _: u16,
        _: &str,
        _: &str,
        _: bool,
        _: Duration,
    ) -> io::Result<(String, String)> {
        Err(io::Error::other("boom"))
    }

    fn always_works(
        _: &str,
        _: u16,
        _: &str,
        _: &str,
        _: bool,
        _: Duration,
    ) -> io::Result<(String, String)> {
        Ok(("1.1.1.1".into(), String::new()))
    }

    fn flaky(
        _: &str,
        _: u16,
        _: &str,
        _: &str,
        _: bool,
        _: Duration,
    ) -> io::Result<(String, String)> {
        static CALLS: AtomicUsize = AtomicUsize::new(0);
        if CALLS.fetch_add(1, Ordering::SeqCst) == 0 {
            Err(io::Error::other("first attempt failed"))
        } else {
            Ok(("8.8.8.8".into(), String::new()))
        }
    }

    #[test]
    fn constructors_and_assigned() {
        let c = Controller::new("host", 443, "sni", "tok", true);
        assert_eq!(c.host, "host");
        assert_eq!(c.port, 443);
        assert!(c.reality);
        assert_eq!(c.fwmark, 0);
        assert!(c.assigned().is_none());
        let c = Controller::new_with_mark("host", 8443, "sni", "tok", false, 42);
        assert_eq!(c.fwmark, 42);
        assert!(!c.reality);
    }

    #[test]
    fn dns_retry_logic() {
        let (h, p, s, t, r, d) = args();
        let req = |attempts, fetch| DnsFetchReq {
            host: h,
            port: p,
            sni: s,
            token: t,
            reality: r,
            timeout: d,
            attempts,
            fetch,
        };
        let (v4, v6) = fetch_dns_with(req(3, always_works)).unwrap();
        assert_eq!((v4.as_str(), v6.as_str()), ("1.1.1.1", ""));
        assert_eq!(
            fetch_dns_with(req(2, always_fails))
                .unwrap_err()
                .to_string(),
            "boom"
        );
        assert_eq!(
            fetch_dns_with(req(0, always_fails))
                .unwrap_err()
                .to_string(),
            "dns failed"
        );
        // First stub call fails, the retry succeeds.
        assert!(fetch_dns_with(req(3, flaky)).is_ok());
    }

    #[test]
    fn fetch_dns_and_connect_ws_report_unreachable_endpoint() {
        let (h, p, s, t, r, d) = args();
        assert!(Controller::fetch_dns(h, p, s, t, r, d).is_err());
        let mut c = Controller::new(h, p, s, t, r);
        assert!(c.connect_ws(Some("custom:443"), None, d).is_err());
        assert!(c.connect_ws(None, Some("session"), d).is_err());
    }

    #[test]
    fn initial_frame_handling() {
        let mut assigned = None;
        let frame = yaff::serialize_ip_assignment_message(b"10.0.0.2", b"fd00::2");
        apply_initial_frame(&mut assigned, Frame::Binary(frame)).unwrap();
        assert_eq!(assigned.as_ref().unwrap().ipv4, "10.0.0.2");
        assert_eq!(assigned.as_ref().unwrap().ipv6, "fd00::2");

        let e = apply_initial_frame(&mut assigned, Frame::Binary(vec![0xff])).unwrap_err();
        assert_eq!(e.kind(), io::ErrorKind::InvalidData);
        assert!(e.to_string().contains("bad YAFF"));
        let e = apply_initial_frame(&mut assigned, Frame::Close).unwrap_err();
        assert!(e.to_string().contains("not binary"));
        let packet = crate::protocol::yaff::serialize_ip_packet_message(&[0x45u8; 20], None);
        let e = apply_initial_frame(&mut assigned, Frame::Binary(packet)).unwrap_err();
        assert!(e.to_string().contains("unexpected YAFF"));
    }
}
