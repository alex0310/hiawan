//! JSON-RPC 2.0 NDJSON сервер для fptn-плагина.

use hiawan_plugin_sdk::json::{self, JVal};
use hiawan_plugin_sdk::signal;
use hiawan_plugin_sdk::uds_server::{UdsNdjsonConn, UdsNdjsonServer};
use std::io;

use std::time::{Duration, Instant};

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StartParams {
    pub access_token: String,
    pub vpn_dns: Vec<String>,
    pub fwmark: u32,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StartResult {
    pub tun: String,
    pub ipv4: Option<String>,
    pub ipv6: Option<String>,
    pub peer: Option<String>,
    pub dns: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StatusResult {
    pub state: String,
    pub tun: Option<String>,
    pub ipv4: Option<String>,
    pub ipv6: Option<String>,
    pub peer: Option<String>,
    pub rx_bytes: u64,
    pub tx_bytes: u64,
    pub uptime_sec: u64,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StateNotif {
    pub state: String,
    pub tun: Option<String>,
    pub ipv4: Option<String>,
    pub ipv6: Option<String>,
    pub reason: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StatsNotif {
    pub rx_bytes: u64,
    pub tx_bytes: u64,
}

pub trait FptnBackend {
    fn start(&mut self, params: StartParams) -> Result<StartResult, String>;
    fn stop(&mut self) -> Result<bool, String>;
    fn status(&mut self) -> StatusResult;
    fn poll_state(&mut self) -> Option<StateNotif>;
    fn poll_stats(&mut self) -> Option<StatsNotif>;
}

pub struct StubBackend {
    state: String,
    tun: Option<String>,
    ipv4: Option<String>,
    ipv6: Option<String>,
    peer: Option<String>,
    rx: u64,
    tx: u64,
    started: Option<Instant>,
}

impl StubBackend {
    pub fn new() -> Self {
        StubBackend {
            state: "down".to_string(),
            tun: None,
            ipv4: None,
            ipv6: None,
            peer: None,
            rx: 0,
            tx: 0,
            started: None,
        }
    }
}

impl Default for StubBackend {
    fn default() -> Self {
        Self::new()
    }
}

impl FptnBackend for StubBackend {
    fn start(&mut self, params: StartParams) -> Result<StartResult, String> {
        if params.access_token.is_empty() {
            return Err("access_token is empty".into());
        }
        // Stub: no real tunnel engine wired yet. Report error state.
        self.state = "error".to_string();
        self.tun = None;
        self.ipv4 = None;
        self.ipv6 = None;
        self.peer = None;
        self.started = None;
        Err("fptn engine not wired in plugin-fptn build".into())
    }
    fn stop(&mut self) -> Result<bool, String> {
        let was = self.state != "down";
        self.state = "down".to_string();
        self.tun = None;
        self.ipv4 = None;
        self.ipv6 = None;
        self.peer = None;
        self.started = None;
        Ok(was || true)
    }
    fn status(&mut self) -> StatusResult {
        let uptime = self.started.map(|s| s.elapsed().as_secs()).unwrap_or(0);
        StatusResult {
            state: self.state.clone(),
            tun: self.tun.clone(),
            ipv4: self.ipv4.clone(),
            ipv6: self.ipv6.clone(),
            peer: self.peer.clone(),
            rx_bytes: self.rx,
            tx_bytes: self.tx,
            uptime_sec: uptime,
        }
    }
    fn poll_state(&mut self) -> Option<StateNotif> {
        None
    }
    fn poll_stats(&mut self) -> Option<StatsNotif> {
        None
    }
}

pub struct RpcServer {
    srv: UdsNdjsonServer,
    backend: Box<dyn FptnBackend + Send>,
    last_stats: Instant,
}

impl RpcServer {
    pub fn bind(path: &str) -> io::Result<Self> {
        let srv = UdsNdjsonServer::bind(path)?;
        srv.set_nonblocking(true)?;
        Ok(RpcServer {
            srv,
            backend: Box::new(crate::backend::RealFptnBackend::new()),
            last_stats: Instant::now(),
        })
    }

    pub fn bind_with_backend(path: &str, backend: Box<dyn FptnBackend + Send>) -> io::Result<Self> {
        let srv = UdsNdjsonServer::bind(path)?;
        srv.set_nonblocking(true)?;
        Ok(RpcServer {
            srv,
            backend,
            last_stats: Instant::now(),
        })
    }

    pub fn run(&mut self) -> Result<(), Box<dyn std::error::Error>> {
        let mut conn: Option<UdsNdjsonConn> = None;
        while !signal::shutdown_requested() {
            if conn.is_none() {
                match self.srv.try_accept()? {
                    Some(c) => {
                        c.set_read_timeout(Some(Duration::from_millis(200)))?;
                        conn = Some(c);
                        self.last_stats = Instant::now();
                    }
                    None => std::thread::sleep(Duration::from_millis(50)),
                }
            }
            if let Some(c) = conn.as_mut() {
                match c.read_lines() {
                    Ok(lines) => {
                        for line in lines {
                            let resp = self.handle_line(&line);
                            if let Some(r) = resp {
                                if c.send_line(&r).is_err() {
                                    conn = None;
                                    break;
                                }
                            }
                        }
                    }
                    Err(e) if e.kind() == io::ErrorKind::UnexpectedEof => {
                        conn = None;
                    }
                    Err(e)
                        if e.kind() == io::ErrorKind::WouldBlock
                            || e.kind() == io::ErrorKind::TimedOut => {}
                    Err(_) => {
                        conn = None;
                    }
                }
            }
            if conn.is_some() {
                self.emit_notifications(&mut conn);
            }
        }
        Ok(())
    }

    fn emit_notifications(&mut self, conn: &mut Option<UdsNdjsonConn>) {
        if let Some(notif) = self.backend.poll_state() {
            let msg = encode_state_notif(&notif);
            if let Some(c) = conn.as_mut() {
                if c.send_line(&msg).is_err() {
                    *conn = None;
                    return;
                }
            }
        }
        if self.last_stats.elapsed() >= Duration::from_secs(5) {
            self.last_stats = Instant::now();
            if let Some(st) = self.backend.poll_stats() {
                let msg = encode_stats_notif(&st);
                if let Some(c) = conn.as_mut() {
                    if c.send_line(&msg).is_err() {
                        *conn = None;
                    }
                }
            }
        }
    }

    fn handle_line(&mut self, line: &str) -> Option<String> {
        let v = match json::parse(line) {
            Ok(v) => v,
            Err(_) => return Some(err_resp(None, -32700, "parse error")),
        };
        let id = v.get("id").and_then(|x| x.as_u64());
        let method = match v.get("method").and_then(|x| x.as_str()) {
            Some(m) => m,
            None => return Some(err_resp(id, -32600, "invalid request")),
        };
        let params = v.get("params").cloned().unwrap_or(JVal::Null);
        Some(match method {
            "fptn.start" => self.handle_start(id, &params),
            "fptn.stop" => self.handle_stop(id),
            "fptn.status" => self.handle_status(id),
            _ => err_resp(id, -32601, "method not found"),
        })
    }

    fn handle_start(&mut self, id: Option<u64>, params: &JVal) -> String {
        let p = match parse_start_params(params) {
            Ok(p) => p,
            Err(e) => return err_resp(id, -32602, &e),
        };
        match self.backend.start(p) {
            Ok(r) => ok_resp(id, &encode_start_result(&r)),
            Err(e) => err_resp(id, -32000, &e),
        }
    }

    fn handle_stop(&mut self, id: Option<u64>) -> String {
        match self.backend.stop() {
            Ok(stopped) => ok_resp(id, &format!("{{\"stopped\":{}}}", stopped)),
            Err(e) => err_resp(id, -32000, &e),
        }
    }

    fn handle_status(&mut self, id: Option<u64>) -> String {
        let s = self.backend.status();
        ok_resp(id, &encode_status(&s))
    }
}

fn parse_start_params(p: &JVal) -> Result<StartParams, String> {
    let access_token = p
        .get("access_token")
        .and_then(|v| v.as_str())
        .unwrap_or("")
        .to_string();
    let fwmark = p.get("fwmark").and_then(|v| v.as_u64()).unwrap_or(0) as u32;
    let vpn_dns = match p.get("vpn_dns").and_then(|v| v.as_arr()) {
        Some(arr) => arr
            .iter()
            .filter_map(|v| v.as_str().map(|s| s.to_string()))
            .collect(),
        None => Vec::new(),
    };
    Ok(StartParams {
        access_token,
        vpn_dns,
        fwmark,
    })
}

fn json_str(s: &str) -> String {
    hiawan_plugin_sdk::json::escape_json_string(s)
}

fn opt_json_str(v: &Option<String>) -> String {
    match v {
        Some(s) => json_str(s),
        None => "null".to_string(),
    }
}

fn str_array(arr: &[String]) -> String {
    let mut out = String::from("[");
    for (i, s) in arr.iter().enumerate() {
        if i > 0 {
            out.push(',');
        }
        out.push_str(&json_str(s));
    }
    out.push(']');
    out
}

fn encode_start_result(r: &StartResult) -> String {
    format!(
        "{{\"tun\":{},\"ipv4\":{},\"ipv6\":{},\"peer\":{},\"dns\":{}}}",
        json_str(&r.tun),
        opt_json_str(&r.ipv4),
        opt_json_str(&r.ipv6),
        opt_json_str(&r.peer),
        str_array(&r.dns)
    )
}

fn encode_status(s: &StatusResult) -> String {
    format!(
        "{{\"state\":{},\"tun\":{},\"ipv4\":{},\"ipv6\":{},\"peer\":{},\"rx_bytes\":{},\"tx_bytes\":{},\"uptime_sec\":{}}}",
        json_str(&s.state), opt_json_str(&s.tun), opt_json_str(&s.ipv4), opt_json_str(&s.ipv6),
        opt_json_str(&s.peer), s.rx_bytes, s.tx_bytes, s.uptime_sec
    )
}

fn encode_state_notif(n: &StateNotif) -> String {
    format!(
        "{{\"jsonrpc\":\"2.0\",\"method\":\"fptn.state\",\"params\":{{\"state\":{},\"tun\":{},\"ipv4\":{},\"ipv6\":{},\"reason\":{}}}}}",
        json_str(&n.state), opt_json_str(&n.tun), opt_json_str(&n.ipv4), opt_json_str(&n.ipv6), opt_json_str(&n.reason)
    )
}

fn encode_stats_notif(n: &StatsNotif) -> String {
    format!(
        "{{\"jsonrpc\":\"2.0\",\"method\":\"fptn.stats\",\"params\":{{\"rx_bytes\":{},\"tx_bytes\":{}}}}}",
        n.rx_bytes, n.tx_bytes
    )
}

fn ok_resp(id: Option<u64>, result_json: &str) -> String {
    match id {
        Some(id) => format!(
            "{{\"jsonrpc\":\"2.0\",\"id\":{},\"result\":{}}}",
            id, result_json
        ),
        None => format!(
            "{{\"jsonrpc\":\"2.0\",\"id\":null,\"result\":{}}}",
            result_json
        ),
    }
}

fn err_resp(id: Option<u64>, code: i64, message: &str) -> String {
    let id_s = match id {
        Some(id) => id.to_string(),
        None => "null".to_string(),
    };
    format!(
        "{{\"jsonrpc\":\"2.0\",\"id\":{},\"error\":{{\"code\":{},\"message\":{}}}}}",
        id_s,
        code,
        json_str(message)
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::{Read, Write};
    use std::os::unix::net::UnixStream;
    use std::thread;

    fn tmp(name: &str) -> String {
        let d =
            std::env::temp_dir().join(format!("hiawan-fptn-rpc-{}-{}", name, std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir_all(&d).unwrap();
        d.join("fptn.sock").to_string_lossy().to_string()
    }

    struct TestBackend {
        started: bool,
    }
    impl FptnBackend for TestBackend {
        fn start(&mut self, params: StartParams) -> Result<StartResult, String> {
            if params.access_token.is_empty() {
                return Err("empty token".into());
            }
            self.started = true;
            Ok(StartResult {
                tun: "tun-fptn0".into(),
                ipv4: Some("10.255.0.2/24".into()),
                ipv6: None,
                peer: Some("203.0.113.10:443".into()),
                dns: params.vpn_dns,
            })
        }
        fn stop(&mut self) -> Result<bool, String> {
            self.started = false;
            Ok(true)
        }
        fn status(&mut self) -> StatusResult {
            StatusResult {
                state: if self.started {
                    "connected".into()
                } else {
                    "down".into()
                },
                tun: if self.started {
                    Some("tun-fptn0".into())
                } else {
                    None
                },
                ipv4: if self.started {
                    Some("10.255.0.2/24".into())
                } else {
                    None
                },
                ipv6: None,
                peer: None,
                rx_bytes: 1,
                tx_bytes: 2,
                uptime_sec: 3,
            }
        }
        fn poll_state(&mut self) -> Option<StateNotif> {
            None
        }
        fn poll_stats(&mut self) -> Option<StatsNotif> {
            None
        }
    }

    #[test]
    fn rpc_start_stop_status() {
        let path = tmp("basic");
        let mut srv =
            RpcServer::bind_with_backend(&path, Box::new(TestBackend { started: false })).unwrap();
        let h = thread::spawn(move || {
            srv.run().unwrap();
        });
        // wait for bind
        for _ in 0..50 {
            if std::path::Path::new(&path).exists() {
                break;
            }
            std::thread::sleep(Duration::from_millis(20));
        }
        let mut c = UnixStream::connect(&path).unwrap();
        c.set_read_timeout(Some(Duration::from_secs(2))).unwrap();
        let req = "{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"fptn.start\",\"params\":{\"access_token\":\"tok\",\"vpn_dns\":[\"10.255.255.1\"],\"fwmark\":65536}}\n";
        c.write_all(req.as_bytes()).unwrap();
        let mut buf = [0u8; 1024];
        let n = c.read(&mut buf).unwrap();
        let resp = std::str::from_utf8(&buf[..n]).unwrap();
        assert!(resp.contains("\"tun\":\"tun-fptn0\""));
        assert!(resp.contains("\"ipv4\":\"10.255.0.2/24\""));

        let req2 = "{\"jsonrpc\":\"2.0\",\"id\":2,\"method\":\"fptn.status\",\"params\":{}}\n";
        c.write_all(req2.as_bytes()).unwrap();
        let n = c.read(&mut buf).unwrap();
        let resp = std::str::from_utf8(&buf[..n]).unwrap();
        assert!(resp.contains("\"state\":\"connected\""));

        let req3 = "{\"jsonrpc\":\"2.0\",\"id\":3,\"method\":\"fptn.stop\",\"params\":{}}\n";
        c.write_all(req3.as_bytes()).unwrap();
        let n = c.read(&mut buf).unwrap();
        let resp = std::str::from_utf8(&buf[..n]).unwrap();
        assert!(resp.contains("\"stopped\":true"));

        signal::request_shutdown();
        drop(c);
        let _ = h.join();
        signal::reset_shutdown_flag();
        let _ = std::fs::remove_file(&path);
    }

    #[test]
    fn parse_and_encode_helpers() {
        let p = json::parse("{\"access_token\":\"a\",\"vpn_dns\":[\"1.1.1.1\"],\"fwmark\":65536}")
            .unwrap();
        let sp = parse_start_params(&p).unwrap();
        assert_eq!(sp.access_token, "a");
        assert_eq!(sp.fwmark, 65536);
        assert_eq!(sp.vpn_dns, vec!["1.1.1.1"]);
        let r = StartResult {
            tun: "tun0".into(),
            ipv4: Some("10.0.0.1/24".into()),
            ipv6: None,
            peer: Some("1.2.3.4:443".into()),
            dns: vec!["10.0.0.1".into()],
        };
        let s = encode_start_result(&r);
        assert!(s.contains("\"tun\":\"tun0\""));
        let st = StatusResult {
            state: "down".into(),
            tun: None,
            ipv4: None,
            ipv6: None,
            peer: None,
            rx_bytes: 0,
            tx_bytes: 0,
            uptime_sec: 0,
        };
        assert!(encode_status(&st).contains("\"state\":\"down\""));
        let sn = StateNotif {
            state: "error".into(),
            tun: None,
            ipv4: None,
            ipv6: None,
            reason: Some("x".into()),
        };
        assert!(encode_state_notif(&sn).contains("\"method\":\"fptn.state\""));
        let stats = StatsNotif {
            rx_bytes: 10,
            tx_bytes: 20,
        };
        assert!(encode_stats_notif(&stats).contains("\"rx_bytes\":10"));
        assert!(ok_resp(Some(1), "{\"ok\":true}").contains("\"id\":1"));
        assert!(err_resp(None, -32601, "no").contains("\"id\":null"));
    }
}
