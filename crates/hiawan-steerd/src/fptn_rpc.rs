//! JSON-RPC 2.0 NDJSON клиент для `/run/hiawan/plugins/fptn.sock`.
//! Неблокирующий AF_UNIX connect/read/write, ретраи, разбор ответов и нотификаций.

use serde_json::{json, Value};
use std::collections::VecDeque;
use std::fmt;
use std::io;
use std::os::unix::io::RawFd;
use std::path::{Path, PathBuf};
use std::string::{String, ToString};
use std::vec::Vec;

pub const MAX_FRAME_BYTES: usize = 16 * 1024;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum FptnRpcError {
    Io(String),
    BadJson,
    FrameTooLarge,
    NotConnected,
    Remote { code: i64, message: String },
    BadResponse(String),
}

impl fmt::Display for FptnRpcError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            FptnRpcError::Io(e) => write!(f, "fptn rpc io: {e}"),
            FptnRpcError::BadJson => write!(f, "fptn rpc: некорректный JSON"),
            FptnRpcError::FrameTooLarge => write!(f, "fptn rpc: кадр > {MAX_FRAME_BYTES}"),
            FptnRpcError::NotConnected => write!(f, "fptn rpc: нет соединения"),
            FptnRpcError::Remote { code, message } => write!(f, "fptn rpc error {code}: {message}"),
            FptnRpcError::BadResponse(m) => write!(f, "fptn rpc: некорректный ответ: {m}"),
        }
    }
}

impl std::error::Error for FptnRpcError {}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FptnStartResult {
    pub tun: String,
    pub ipv4: Option<String>,
    pub ipv6: Option<String>,
    pub peer: Option<String>,
    pub dns: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FptnStatus {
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
pub struct FptnStateNotif {
    pub state: String,
    pub tun: Option<String>,
    pub ipv4: Option<String>,
    pub ipv6: Option<String>,
    pub reason: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FptnStatsNotif {
    pub rx_bytes: u64,
    pub tx_bytes: u64,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum FptnEvent {
    StartOk {
        id: u64,
        result: FptnStartResult,
    },
    StopOk {
        id: u64,
        stopped: bool,
    },
    StatusOk {
        id: u64,
        status: FptnStatus,
    },
    State(FptnStateNotif),
    Stats(FptnStatsNotif),
    Error {
        id: Option<u64>,
        error: FptnRpcError,
    },
}

#[derive(Debug)]
pub struct FptnRpcClient {
    path: PathBuf,
    fd: Option<RawFd>,
    read_buf: Vec<u8>,
    write_buf: VecDeque<u8>,
    next_id: u64,
    pub connected: bool,
    pub connecting: bool,
}

impl FptnRpcClient {
    pub fn new(path: impl Into<PathBuf>) -> Self {
        FptnRpcClient {
            path: path.into(),
            fd: None,
            read_buf: Vec::new(),
            write_buf: VecDeque::new(),
            next_id: 1,
            connected: false,
            connecting: false,
        }
    }

    pub fn path(&self) -> &Path {
        &self.path
    }

    pub fn fd(&self) -> Option<RawFd> {
        self.fd
    }

    pub fn wants_write(&self) -> bool {
        !self.write_buf.is_empty()
    }

    pub fn close(&mut self) {
        if let Some(fd) = self.fd.take() {
            unsafe { libc::close(fd) };
        }
        self.connected = false;
        self.connecting = false;
        self.read_buf.clear();
        self.write_buf.clear();
    }

    /// Попытка неблокирующего connect. Возвращает Ok(true) если fd создан
    /// (подключение завершено или в процессе EINPROGRESS), Ok(false) если
    /// сокета нет/не готов. fd нужно зарегистрировать в epoll при Some(fd).
    pub fn try_connect(&mut self) -> Result<bool, FptnRpcError> {
        if self.fd.is_some() {
            return Ok(true);
        }
        let fd = unsafe {
            libc::socket(
                libc::AF_UNIX,
                libc::SOCK_STREAM | libc::SOCK_NONBLOCK | libc::SOCK_CLOEXEC,
                0,
            )
        };
        if fd < 0 {
            return Err(FptnRpcError::Io(io::Error::last_os_error().to_string()));
        }
        let path_bytes = self.path.as_os_str().as_encoded_bytes();
        let mut addr: libc::sockaddr_un = unsafe { std::mem::zeroed() };
        addr.sun_family = libc::AF_UNIX as libc::sa_family_t;
        if path_bytes.is_empty() || path_bytes.len() >= addr.sun_path.len() {
            unsafe { libc::close(fd) };
            return Err(FptnRpcError::Io("bad socket path".into()));
        }
        for (i, b) in path_bytes.iter().enumerate() {
            addr.sun_path[i] = *b as libc::c_char;
        }
        let addr_len =
            (std::mem::size_of::<libc::sa_family_t>() + path_bytes.len() + 1) as libc::socklen_t;
        let rc = unsafe {
            libc::connect(
                fd,
                &addr as *const libc::sockaddr_un as *const libc::sockaddr,
                addr_len,
            )
        };
        if rc == 0 {
            self.fd = Some(fd);
            self.connected = true;
            self.connecting = false;
            return Ok(true);
        }
        let err = io::Error::last_os_error();
        match err.raw_os_error() {
            Some(libc::EINPROGRESS) => {
                self.fd = Some(fd);
                self.connected = false;
                self.connecting = true;
                Ok(true)
            }
            Some(libc::ENOENT) | Some(libc::ECONNREFUSED) => {
                unsafe { libc::close(fd) };
                Ok(false)
            }
            _ => {
                unsafe { libc::close(fd) };
                Err(FptnRpcError::Io(err.to_string()))
            }
        }
    }

    /// Завершить неблокирующий connect после EPOLLOUT. Возвращает true если готов.
    pub fn finish_connect(&mut self) -> Result<bool, FptnRpcError> {
        if !self.connecting {
            return Ok(self.connected);
        }
        let Some(fd) = self.fd else { return Ok(false) };
        let mut err: libc::c_int = 0;
        let mut len: libc::socklen_t = std::mem::size_of::<libc::c_int>() as libc::socklen_t;
        let rc = unsafe {
            libc::getsockopt(
                fd,
                libc::SOL_SOCKET,
                libc::SO_ERROR,
                &mut err as *mut _ as *mut libc::c_void,
                &mut len,
            )
        };
        if rc < 0 {
            let e = io::Error::last_os_error();
            self.close();
            return Err(FptnRpcError::Io(e.to_string()));
        }
        if err == 0 {
            self.connecting = false;
            self.connected = true;
            return Ok(true);
        }
        self.close();
        if err == libc::ENOENT || err == libc::ECONNREFUSED {
            return Ok(false);
        }
        Err(FptnRpcError::Io(
            io::Error::from_raw_os_error(err).to_string(),
        ))
    }

    fn queue_line(&mut self, line: &str) {
        self.write_buf.extend(line.as_bytes());
        self.write_buf.push_back(b'\n');
    }

    fn alloc_id(&mut self) -> u64 {
        let id = self.next_id;
        self.next_id = self.next_id.saturating_add(1).max(1);
        id
    }

    pub fn send_start(
        &mut self,
        access_token: &str,
        vpn_dns: &[String],
        fwmark: u32,
    ) -> Result<u64, FptnRpcError> {
        if self.fd.is_none() {
            return Err(FptnRpcError::NotConnected);
        }
        let id = self.alloc_id();
        let msg = json!({
            "jsonrpc": "2.0",
            "id": id,
            "method": "fptn.start",
            "params": {
                "access_token": access_token,
                "vpn_dns": vpn_dns,
                "fwmark": fwmark,
            }
        });
        self.queue_line(&msg.to_string());
        Ok(id)
    }

    pub fn send_stop(&mut self) -> Result<u64, FptnRpcError> {
        if self.fd.is_none() {
            return Err(FptnRpcError::NotConnected);
        }
        let id = self.alloc_id();
        let msg = json!({
            "jsonrpc": "2.0",
            "id": id,
            "method": "fptn.stop",
            "params": {}
        });
        self.queue_line(&msg.to_string());
        Ok(id)
    }

    pub fn send_status(&mut self) -> Result<u64, FptnRpcError> {
        if self.fd.is_none() {
            return Err(FptnRpcError::NotConnected);
        }
        let id = self.alloc_id();
        let msg = json!({
            "jsonrpc": "2.0",
            "id": id,
            "method": "fptn.status",
            "params": {}
        });
        self.queue_line(&msg.to_string());
        Ok(id)
    }

    pub fn flush_write(&mut self) -> Result<(), FptnRpcError> {
        let Some(fd) = self.fd else {
            return Err(FptnRpcError::NotConnected);
        };
        while !self.write_buf.is_empty() {
            let (front, back) = self.write_buf.as_slices();
            let chunk = if !front.is_empty() { front } else { back };
            let n = unsafe {
                libc::send(
                    fd,
                    chunk.as_ptr() as *const libc::c_void,
                    chunk.len(),
                    libc::MSG_NOSIGNAL,
                )
            };
            if n < 0 {
                let e = io::Error::last_os_error();
                if e.kind() == io::ErrorKind::WouldBlock {
                    return Ok(());
                }
                self.close();
                return Err(FptnRpcError::Io(e.to_string()));
            }
            let n = n as usize;
            for _ in 0..n {
                self.write_buf.pop_front();
            }
        }
        Ok(())
    }

    pub fn read_events(&mut self) -> Result<Vec<FptnEvent>, FptnRpcError> {
        let Some(fd) = self.fd else {
            return Err(FptnRpcError::NotConnected);
        };
        let mut tmp = [0u8; 4096];
        loop {
            let n = unsafe {
                libc::recv(
                    fd,
                    tmp.as_mut_ptr() as *mut libc::c_void,
                    tmp.len(),
                    libc::MSG_DONTWAIT,
                )
            };
            if n < 0 {
                let e = io::Error::last_os_error();
                if e.kind() == io::ErrorKind::WouldBlock {
                    break;
                }
                self.close();
                return Err(FptnRpcError::Io(e.to_string()));
            }
            if n == 0 {
                self.close();
                return Err(FptnRpcError::Io("eof".to_string()));
            }
            self.read_buf.extend_from_slice(&tmp[..n as usize]);
            if self.read_buf.len() > MAX_FRAME_BYTES * 4 {
                self.close();
                return Err(FptnRpcError::FrameTooLarge);
            }
        }
        self.drain_events()
    }

    fn drain_events(&mut self) -> Result<Vec<FptnEvent>, FptnRpcError> {
        let mut out = Vec::new();
        while let Some(pos) = self.read_buf.iter().position(|b| *b == b'\n') {
            let line: Vec<u8> = self.read_buf.drain(..=pos).collect();
            let line = &line[..line.len().saturating_sub(1)];
            if line.is_empty() || line.iter().all(|b| b.is_ascii_whitespace()) {
                continue;
            }
            if line.len() > MAX_FRAME_BYTES {
                out.push(FptnEvent::Error {
                    id: None,
                    error: FptnRpcError::FrameTooLarge,
                });
                continue;
            }
            let text = match std::str::from_utf8(line) {
                Ok(s) => s,
                Err(_) => {
                    out.push(FptnEvent::Error {
                        id: None,
                        error: FptnRpcError::BadJson,
                    });
                    continue;
                }
            };
            out.push(parse_event(text));
        }
        Ok(out)
    }
}

fn parse_event(text: &str) -> FptnEvent {
    let v: Value = match serde_json::from_str(text) {
        Ok(v) => v,
        Err(_) => {
            return FptnEvent::Error {
                id: None,
                error: FptnRpcError::BadJson,
            }
        }
    };
    let id = v.get("id").and_then(|x| x.as_u64());
    if let Some(err) = v.get("error") {
        let code = err.get("code").and_then(|c| c.as_i64()).unwrap_or(-1);
        let message = err
            .get("message")
            .and_then(|m| m.as_str())
            .unwrap_or("error")
            .to_string();
        return FptnEvent::Error {
            id,
            error: FptnRpcError::Remote { code, message },
        };
    }
    if let Some(method) = v.get("method").and_then(|m| m.as_str()) {
        let params = v.get("params").cloned().unwrap_or(Value::Null);
        return match method {
            "fptn.state" => match parse_state_notif(&params) {
                Ok(n) => FptnEvent::State(n),
                Err(e) => FptnEvent::Error { id: None, error: e },
            },
            "fptn.stats" => match parse_stats_notif(&params) {
                Ok(n) => FptnEvent::Stats(n),
                Err(e) => FptnEvent::Error { id: None, error: e },
            },
            _ => FptnEvent::Error {
                id,
                error: FptnRpcError::BadResponse(format!("unknown method {method}")),
            },
        };
    }
    let Some(result) = v.get("result") else {
        return FptnEvent::Error {
            id,
            error: FptnRpcError::BadResponse("no result/method/error".into()),
        };
    };
    let Some(id) = id else {
        return FptnEvent::Error {
            id: None,
            error: FptnRpcError::BadResponse("result without id".into()),
        };
    };
    // Heuristic: distinguish by fields.
    if result.get("stopped").is_some() {
        let stopped = result
            .get("stopped")
            .and_then(|b| b.as_bool())
            .unwrap_or(false);
        return FptnEvent::StopOk { id, stopped };
    }
    if result.get("rx_bytes").is_some() && result.get("state").is_some() {
        return match parse_status(result) {
            Ok(s) => FptnEvent::StatusOk { id, status: s },
            Err(e) => FptnEvent::Error {
                id: Some(id),
                error: e,
            },
        };
    }
    if result.get("tun").is_some() {
        return match parse_start_result(result) {
            Ok(r) => FptnEvent::StartOk { id, result: r },
            Err(e) => FptnEvent::Error {
                id: Some(id),
                error: e,
            },
        };
    }
    FptnEvent::Error {
        id: Some(id),
        error: FptnRpcError::BadResponse("unknown result".into()),
    }
}

fn opt_string(v: &Value, k: &str) -> Option<String> {
    match v.get(k) {
        Some(Value::String(s)) => Some(s.clone()),
        _ => None,
    }
}

fn parse_start_result(v: &Value) -> Result<FptnStartResult, FptnRpcError> {
    let tun =
        opt_string(v, "tun").ok_or_else(|| FptnRpcError::BadResponse("missing tun".into()))?;
    let dns = match v.get("dns") {
        Some(Value::Array(a)) => a
            .iter()
            .filter_map(|x| x.as_str().map(|s| s.to_string()))
            .collect(),
        _ => Vec::new(),
    };
    Ok(FptnStartResult {
        tun,
        ipv4: opt_string(v, "ipv4"),
        ipv6: opt_string(v, "ipv6"),
        peer: opt_string(v, "peer"),
        dns,
    })
}

fn parse_status(v: &Value) -> Result<FptnStatus, FptnRpcError> {
    let state =
        opt_string(v, "state").ok_or_else(|| FptnRpcError::BadResponse("missing state".into()))?;
    Ok(FptnStatus {
        state,
        tun: opt_string(v, "tun"),
        ipv4: opt_string(v, "ipv4"),
        ipv6: opt_string(v, "ipv6"),
        peer: opt_string(v, "peer"),
        rx_bytes: v.get("rx_bytes").and_then(|x| x.as_u64()).unwrap_or(0),
        tx_bytes: v.get("tx_bytes").and_then(|x| x.as_u64()).unwrap_or(0),
        uptime_sec: v.get("uptime_sec").and_then(|x| x.as_u64()).unwrap_or(0),
    })
}

fn parse_state_notif(v: &Value) -> Result<FptnStateNotif, FptnRpcError> {
    let state =
        opt_string(v, "state").ok_or_else(|| FptnRpcError::BadResponse("missing state".into()))?;
    Ok(FptnStateNotif {
        state,
        tun: opt_string(v, "tun"),
        ipv4: opt_string(v, "ipv4"),
        ipv6: opt_string(v, "ipv6"),
        reason: opt_string(v, "reason"),
    })
}

fn parse_stats_notif(v: &Value) -> Result<FptnStatsNotif, FptnRpcError> {
    Ok(FptnStatsNotif {
        rx_bytes: v.get("rx_bytes").and_then(|x| x.as_u64()).unwrap_or(0),
        tx_bytes: v.get("tx_bytes").and_then(|x| x.as_u64()).unwrap_or(0),
    })
}

impl Drop for FptnRpcClient {
    fn drop(&mut self) {
        self.close();
    }
}

#[cfg(test)]
mod tests;
