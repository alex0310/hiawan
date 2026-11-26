//! JSON-RPC 2.0 (NDJSON) для короткоживущего awg-конфигуратора.

use crate::config;
use crate::runner::{self, CmdRunner};
use hiawan_plugin_sdk::json::{self, JVal};
use hiawan_plugin_sdk::signal;
use hiawan_plugin_sdk::uds_server::{UdsNdjsonServer, MAX_FRAME};
use std::io;
use std::path::{Path, PathBuf};
use std::string::{String, ToString};
use std::time::{Duration, Instant};

pub const DEFAULT_TIMEOUT: Duration = Duration::from_millis(2000);

pub struct AwgServer<R: CmdRunner> {
    runner: R,
    run_dir: PathBuf,
    iface: Option<String>,
    started: Instant,
    timeout: Duration,
}

impl<R: CmdRunner> AwgServer<R> {
    pub fn new(runner: R, run_dir: PathBuf) -> Self {
        AwgServer {
            runner,
            run_dir,
            iface: None,
            started: Instant::now(),
            timeout: DEFAULT_TIMEOUT,
        }
    }

    #[cfg(test)]
    pub fn with_timeout(runner: R, run_dir: PathBuf, timeout: Duration) -> Self {
        let mut s = Self::new(runner, run_dir);
        s.timeout = timeout;
        s
    }

    pub fn iface(&self) -> Option<&str> {
        self.iface.as_deref()
    }

    pub fn expired(&self) -> bool {
        self.started.elapsed() >= self.timeout
    }

    pub fn handle_line(&mut self, line: &str) -> Option<String> {
        let v = match json::parse(line) {
            Ok(v) => v,
            Err(_) => return Some(err_resp(None, -32700, "parse error")),
        };
        if v.get("jsonrpc").and_then(|x| x.as_str()) != Some("2.0") {
            return Some(err_resp(None, -32600, "invalid jsonrpc version"));
        }
        if v.get("id").is_none() {
            return Some(err_resp(None, -32600, "missing id"));
        }
        let id = v.get("id").and_then(|x| x.as_u64());
        let method = match v.get("method").and_then(|x| x.as_str()) {
            Some(m) => m,
            None => return Some(err_resp(id, -32600, "invalid request")),
        };
        let params = v.get("params").cloned().unwrap_or(JVal::Null);
        Some(match method {
            "awg.up" => self.handle_up(id, &params),
            "awg.down" => self.handle_down(id, &params),
            "awg.status" => self.handle_status(id, &params),
            _ => err_resp(id, -32601, "method not found"),
        })
    }

    fn handle_up(&mut self, id: Option<u64>, params: &JVal) -> String {
        let cfg = match config::parse_config(params) {
            Ok(c) => c,
            Err(e) => return err_resp(id, -32602, &e.to_string()),
        };
        match runner::up(&self.runner, &cfg, &self.run_dir) {
            Ok(path) => {
                self.iface = Some(cfg.iface.clone());
                ok_resp(
                    id,
                    &format!(
                        "{{\"iface\":{},\"driver\":{},\"config\":\"{}\",\"mode\":\"0600\"}}",
                        json_str(&cfg.iface),
                        json_str(cfg.driver.module()),
                        escape(path.to_string_lossy().as_ref())
                    ),
                )
            }
            Err(e) => err_resp(id, -32000, &e),
        }
    }

    fn handle_down(&mut self, id: Option<u64>, params: &JVal) -> String {
        let iface = match params.get("iface").and_then(|x| x.as_str()) {
            Some(s) if !s.is_empty() => s.to_string(),
            _ => match self.iface.as_deref() {
                Some(s) => s.to_string(),
                None => return err_resp(id, -32602, "config missing: iface"),
            },
        };
        match runner::down(&self.runner, &iface, &self.run_dir) {
            Ok(removed) => {
                if removed {
                    self.iface = None;
                }
                ok_resp(id, &format!("{{\"removed\":{removed}}}"))
            }
            Err(e) => err_resp(id, -32000, &e),
        }
    }

    fn handle_status(&mut self, id: Option<u64>, params: &JVal) -> String {
        let iface = match params.get("iface").and_then(|x| x.as_str()) {
            Some(s) => s.to_string(),
            None => match self.iface.as_deref() {
                Some(s) => s.to_string(),
                None => return ok_resp(id, "{\"state\":\"idle\"}"),
            },
        };
        match runner::status(&self.runner, &iface) {
            Ok(true) => ok_resp(
                id,
                &format!("{{\"state\":\"up\",\"iface\":{}}}", json_str(&iface)),
            ),
            Ok(false) => ok_resp(
                id,
                &format!("{{\"state\":\"absent\",\"iface\":{}}}", json_str(&iface)),
            ),
            Err(e) => err_resp(id, -32000, &e),
        }
    }

    /// Слушать-liberal один сокет до истечения ≤2 с или SIGTERM.
    pub fn serve(&mut self, sock: &Path) -> io::Result<()> {
        let server = UdsNdjsonServer::bind(sock)?;
        hiawan_plugin_sdk::ready::mark_ready(&sock.to_string_lossy())?;
        server.set_nonblocking(true)?;
        while !self.expired() && !signal::shutdown_requested() {
            match server.try_accept() {
                Ok(Some(mut conn)) => {
                    if let Ok(lines) = conn.read_lines() {
                        for line in lines {
                            if line.len() > MAX_FRAME {
                                continue;
                            }
                            if let Some(reply) = self.handle_line(&line) {
                                let _ = conn.send_line(&reply);
                            }
                        }
                    }
                }
                Ok(None) => std::thread::sleep(Duration::from_millis(20)),
                Err(_) => break,
            }
        }
        hiawan_plugin_sdk::ready::clear_ready(&sock.to_string_lossy());
        Ok(())
    }
}

pub fn ok_resp(id: Option<u64>, result: &str) -> String {
    format!(
        "{{\"jsonrpc\":\"2.0\",\"id\":{},\"result\":{result}}}",
        id.map(|n| n.to_string())
            .unwrap_or_else(|| "null".to_string())
    )
}

pub fn err_resp(id: Option<u64>, code: i32, message: &str) -> String {
    format!(
        "{{\"jsonrpc\":\"2.0\",\"id\":{},\"error\":{{\"code\":{code},\"message\":{}}}}}",
        id.map(|n| n.to_string())
            .unwrap_or_else(|| "null".to_string()),
        json_str(message)
    )
}

fn json_str(s: &str) -> String {
    format!("\"{}\"", escape(s))
}

pub fn escape(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for ch in s.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if (c as u32) < 0x20 => out.push_str(&format!("\\u{:04x}", c as u32)),
            c => out.push(c),
        }
    }
    out
}

#[cfg(test)]
#[path = "rpc_tests.rs"]
mod rpc_tests;
