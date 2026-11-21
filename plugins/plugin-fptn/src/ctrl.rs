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
        let mut last_err = None;
        for attempt in 0..LOGIN_ATTEMPTS {
            match api::dns(host, port, sni, token, reality, timeout) {
                Ok(v) => return Ok(v),
                Err(e) => {
                    log::warn!(
                        "dns attempt {}/{} failed: {}",
                        attempt + 1,
                        LOGIN_ATTEMPTS,
                        e
                    );
                    last_err = Some(e);
                    if attempt + 1 < LOGIN_ATTEMPTS {
                        std::thread::sleep(RETRY_DELAY);
                    }
                }
            }
        }
        Err(last_err.unwrap_or_else(|| io::Error::other("dns failed")))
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
        match frame {
            crate::transport::ws::Frame::Binary(data) => {
                let msg = yaff::parse_message(&data)
                    .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "bad YAFF frame"))?;
                match msg {
                    Incoming::IpAssignment { ipv4, ipv6 } => {
                        self.assigned = Some(AssignedIps {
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
        Ok(ws)
    }

    pub fn assigned(&self) -> Option<&AssignedIps> {
        self.assigned.as_ref()
    }
}
