//! JSON-RPC 2.0 NDJSON сервер для fptn-плагина.

use hiawan_plugin_sdk::json::{self, JVal};
use hiawan_plugin_sdk::signal;
use hiawan_plugin_sdk::uds_server::{UdsNdjsonConn, UdsNdjsonServer};
use std::io;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;

use std::time::{Duration, Instant};

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StartParams {
    /// `keepalive_idle` from the spec in seconds. `None` keeps the built-in
    /// 15 s ping interval; `Some(0)` disables keep-alive and dead detection.
    pub keepalive_idle: Option<u32>,
    pub access_token: String,
    pub vpn_dns: Vec<String>,
    pub fwmark: u32,
    /// Decoy SNI for the reality-mode ClientHello. Empty means the plugin
    /// default (`google.com`, matching upstream FPTN).
    pub sni: String,
    /// Comma-separated server names to select from the token. Empty means all.
    pub preferred_server: String,
    /// `connection_strategy` из спеки: rolling/dual/triple/browser-mimicry.
    pub connection_strategy: String,
    /// `bypass_method` из спеки: obfuscation/sni/...; пусто = reality по умолчанию.
    pub bypass_method: String,
    /// `tunnel_lifetime` из спеки: число секунд, `Nm` или `Nh`.
    pub tunnel_lifetime: String,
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
    stop: Arc<AtomicBool>,
}

impl RpcServer {
    pub fn bind(path: &str) -> io::Result<Self> {
        let srv = UdsNdjsonServer::bind(path)?;
        srv.set_nonblocking(true)?;
        Ok(RpcServer {
            srv,
            backend: Box::new(crate::backend::RealFptnBackend::new()),
            last_stats: Instant::now(),
            stop: Arc::new(AtomicBool::new(false)),
        })
    }

    pub fn bind_with_backend(path: &str, backend: Box<dyn FptnBackend + Send>) -> io::Result<Self> {
        let srv = UdsNdjsonServer::bind(path)?;
        srv.set_nonblocking(true)?;
        Ok(RpcServer {
            srv,
            backend,
            last_stats: Instant::now(),
            stop: Arc::new(AtomicBool::new(false)),
        })
    }

    /// Программная остановка `run()` без глобального `signal::SHUTDOWN`.
    /// Signal-флаг общий на процесс: параллельные тесты, вызывающие
    /// `install_default_handlers()`, могут сбросить его между выставлением и
    /// проверкой в серверном потоке, из-за чего `join()` висит вечно.
    /// Per-instance флаг устраняет эту гонку и позволяет супервизору/тестам
    /// останавливать сервер детерминированно.
    pub fn stop_handle(&self) -> Arc<AtomicBool> {
        Arc::clone(&self.stop)
    }

    pub fn run(&mut self) -> Result<(), Box<dyn std::error::Error>> {
        let mut conn: Option<UdsNdjsonConn> = None;
        while !signal::shutdown_requested() && !self.stop.load(Ordering::Relaxed) {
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
            "fptn.check" => handle_check(id, &params),
            "fptn.probe" => handle_probe(id, &params),
            "fptn.domains" => handle_domains(id, &params),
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

fn str_field<'a>(p: &'a JVal, key: &str) -> &'a str {
    match p.get(key) {
        Some(JVal::Str(s)) => s,
        _ => "",
    }
}

fn parse_start_params(p: &JVal) -> Result<StartParams, String> {
    let keepalive_idle = p
        .get("keepalive_idle")
        .and_then(|v| v.as_u64())
        .and_then(|v| u32::try_from(v).ok());
    let access_token = p
        .get("access_token")
        .and_then(|v| v.as_str())
        .unwrap_or("")
        .to_string();
    let fwmark = p.get("fwmark").and_then(|v| v.as_u64()).unwrap_or(0) as u32;
    let sni = p
        .get("sni")
        .and_then(|v| v.as_str())
        .unwrap_or("")
        .to_string();
    let preferred_server = p
        .get("preferred_server")
        .and_then(|v| v.as_str())
        .unwrap_or("")
        .to_string();
    let connection_strategy = str_field(p, "connection_strategy").to_string();
    let tunnel_lifetime = str_field(p, "tunnel_lifetime").to_string();
    let bypass_method = str_field(p, "bypass_method").to_string();
    let vpn_dns = match p.get("vpn_dns").and_then(|v| v.as_arr()) {
        Some(arr) => arr
            .iter()
            .filter_map(|v| v.as_str().map(|s| s.to_string()))
            .collect(),
        None => Vec::new(),
    };
    Ok(StartParams {
        keepalive_idle,
        access_token,
        vpn_dns,
        fwmark,
        sni,
        preferred_server,
        connection_strategy,
        bypass_method,
        tunnel_lifetime,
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

fn param_u64(p: &JVal, key: &str) -> Option<u64> {
    p.get(key).and_then(|v| v.as_u64())
}

fn handle_check(id: Option<u64>, params: &JVal) -> String {
    let token = params
        .get("access_token")
        .and_then(|v| v.as_str())
        .unwrap_or("");
    let network = params
        .get("network")
        .and_then(|v| v.as_bool())
        .unwrap_or(false);
    if !network {
        return match crate::check::check_token(token) {
            Ok(r) => ok_resp(
                id,
                &format!(
                    "{{\"ok\":true,\"servers\":{},\"endpoints\":{},\"version\":{}}}",
                    r.servers, r.endpoints, r.version
                ),
            ),
            Err(e) => err_resp(id, -32000, &e),
        };
    }
    let str_param = |key: &str| {
        params
            .get(key)
            .and_then(|v| v.as_str())
            .unwrap_or("")
            .to_string()
    };
    let p = crate::check_network::NetCheckParams {
        token: token.to_string(),
        sni: str_param("sni"),
        bypass_method: {
            let v = str_param("bypass_method");
            if v.is_empty() {
                "obfuscation".to_string()
            } else {
                v
            }
        },
        preferred_server: str_param("preferred_server"),
        timeout_ms: param_u64(params, "timeout_ms")
            .unwrap_or(crate::check_network::DEFAULT_TIMEOUT_MS),
        fwmark: param_u64(params, "fwmark").unwrap_or(0) as u32,
    };
    let r = crate::check_network::run_real(&p);
    ok_resp(
        id,
        &format!(
            "{{\"ok\":{},\"stage\":{},\"detail\":{}}}",
            r.ok,
            json_str(r.stage),
            json_str(&r.detail)
        ),
    )
}

fn handle_probe(id: Option<u64>, params: &JVal) -> String {
    let host = params.get("host").and_then(|v| v.as_str()).unwrap_or("");
    let port = param_u64(params, "port").unwrap_or(0).min(u16::MAX as u64) as u16;
    let timeout = param_u64(params, "timeout_ms");
    let target = match crate::probe::parse_target(host, port, timeout) {
        Ok(t) => t,
        Err(e) => return err_resp(id, -32602, &e),
    };
    match crate::probe::probe_tcp(&target) {
        Ok(rtt) => ok_resp(id, &format!("{{\"ok\":true,\"rtt_ms\":{rtt}}}")),
        Err(e) => err_resp(id, -32000, &e),
    }
}

fn handle_domains(id: Option<u64>, params: &JVal) -> String {
    let path = params
        .get("path")
        .and_then(|v| v.as_str())
        .unwrap_or(crate::domains::DEFAULT_DOMAINS_FILE);
    let all = match crate::domains::load_domains(path) {
        Ok(list) => list,
        Err(e) => return err_resp(id, -32000, &e),
    };
    let limit = param_u64(params, "limit").unwrap_or(all.len() as u64) as usize;
    let slice = &all[..limit.min(all.len())];
    ok_resp(id, &format!("{{\"domains\":{}}}", str_array(slice)))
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
    hiawan_plugin_sdk::json::rpc_ok(id, result_json)
}

fn err_resp(id: Option<u64>, code: i64, message: &str) -> String {
    hiawan_plugin_sdk::json::rpc_err(id, code, message)
}

#[cfg(test)]
#[path = "rpc_tests.rs"]
mod tests;
