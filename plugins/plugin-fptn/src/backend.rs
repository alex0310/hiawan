//! Реальный FPTN backend: фоновый поток туннеля + снимок состояния для RPC.

use crate::rpc::{FptnBackend, StartParams, StartResult, StateNotif, StatsNotif, StatusResult};

#[path = "backend/deps.rs"]
mod deps;
use deps::{RealTunnelDeps, TunnelDeps, TunnelTun};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::{Duration, Instant};

/// Upstream FPTN default decoy SNI (`FPTN_DEFAULT_SNI` in CMakeLists.txt).
/// The FPTN server selects a cached decoy ServerHello by this name; an IP
/// literal would make rustls omit the SNI extension entirely and leave the
/// server with no decoy to answer (`login: no decoy ServerHello`).
const DEFAULT_DECOY_SNI: &str = "google.com";

/// Upstream tokens contain up to ~18 nodes. Racing all of them avoids a
/// hard-coded "first N" bias when early nodes have dead decoys. The stack
/// below is small enough to keep 18 workers under the supervisor's 16 MB
/// address-space limit.
const MAX_LOGIN_CANDIDATES: usize = 18;

/// Номер попытки для ротации стратегий `rolling`/`dual`/`triple`/`browser`.
static ROTATION: AtomicUsize = AtomicUsize::new(0);

#[derive(Clone, Debug)]
pub struct TunnelSnapshot {
    pub state: String,
    pub tun: Option<String>,
    pub ipv4: Option<String>,
    pub ipv6: Option<String>,
    pub peer: Option<String>,
    pub rx_bytes: u64,
    pub tx_bytes: u64,
    pub started_at: Option<Instant>,
    pub last_state_sent: String,
    pub last_stats_rx: u64,
    pub last_stats_tx: u64,
}

impl Default for TunnelSnapshot {
    fn default() -> Self {
        TunnelSnapshot {
            state: "down".into(),
            tun: None,
            ipv4: None,
            ipv6: None,
            peer: None,
            rx_bytes: 0,
            tx_bytes: 0,
            started_at: None,
            last_state_sent: String::new(),
            last_stats_rx: 0,
            last_stats_tx: 0,
        }
    }
}

pub struct RealFptnBackend {
    stop: Arc<AtomicBool>,
    snap: Arc<Mutex<TunnelSnapshot>>,
    worker: Option<thread::JoinHandle<()>>,
}

impl RealFptnBackend {
    pub fn new() -> Self {
        RealFptnBackend {
            stop: Arc::new(AtomicBool::new(false)),
            snap: Arc::new(Mutex::new(TunnelSnapshot::default())),
            worker: None,
        }
    }

    fn stop_worker(&mut self) {
        self.stop.store(true, Ordering::Relaxed);
        if let Some(h) = self.worker.take() {
            let _ = h.join();
        }
        self.stop.store(false, Ordering::Relaxed);
    }
}

impl Default for RealFptnBackend {
    fn default() -> Self {
        Self::new()
    }
}

impl Drop for RealFptnBackend {
    fn drop(&mut self) {
        self.stop_worker();
    }
}

impl FptnBackend for RealFptnBackend {
    fn start(&mut self, params: StartParams) -> Result<StartResult, String> {
        self.stop_worker();
        {
            let mut g = self
                .snap
                .lock()
                .map_err(|_| "snapshot lock poisoned".to_string())?;
            *g = TunnelSnapshot {
                state: "starting".into(),
                ..TunnelSnapshot::default()
            };
        }
        let stop = Arc::clone(&self.stop);
        let snap = Arc::clone(&self.snap);
        let (tx, rx) = std::sync::mpsc::channel::<Result<StartResult, String>>();
        let h = thread::Builder::new()
            .name("fptn-worker".into())
            .spawn(move || worker_main(params, stop, snap, tx))
            .map_err(spawn_error)?;
        self.worker = Some(h);
        match rx.recv_timeout(Duration::from_secs(30)) {
            Ok(r) => r,
            Err(_) => {
                self.stop_worker();
                Err("fptn start timeout".into())
            }
        }
    }

    fn stop(&mut self) -> Result<bool, String> {
        self.stop_worker();
        if let Ok(mut g) = self.snap.lock() {
            g.state = "down".into();
            g.tun = None;
        }
        Ok(true)
    }

    fn status(&mut self) -> StatusResult {
        let g = self.snap.lock().unwrap_or_else(|e| e.into_inner());
        let uptime = g.started_at.map(|s| s.elapsed().as_secs()).unwrap_or(0);
        StatusResult {
            state: g.state.clone(),
            tun: g.tun.clone(),
            ipv4: g.ipv4.clone(),
            ipv6: g.ipv6.clone(),
            peer: g.peer.clone(),
            rx_bytes: g.rx_bytes,
            tx_bytes: g.tx_bytes,
            uptime_sec: uptime,
        }
    }

    fn poll_state(&mut self) -> Option<StateNotif> {
        let mut g = self.snap.lock().ok()?;
        if g.state == g.last_state_sent {
            return None;
        }
        g.last_state_sent = g.state.clone();
        Some(StateNotif {
            state: g.state.clone(),
            tun: g.tun.clone(),
            ipv4: g.ipv4.clone(),
            ipv6: g.ipv6.clone(),
            reason: None,
        })
    }

    fn poll_stats(&mut self) -> Option<StatsNotif> {
        let mut g = self.snap.lock().ok()?;
        if g.rx_bytes == g.last_stats_rx && g.tx_bytes == g.last_stats_tx {
            return None;
        }
        g.last_stats_rx = g.rx_bytes;
        g.last_stats_tx = g.tx_bytes;
        Some(StatsNotif {
            rx_bytes: g.rx_bytes,
            tx_bytes: g.tx_bytes,
        })
    }
}

fn worker_main(
    params: StartParams,
    stop: Arc<AtomicBool>,
    snap: Arc<Mutex<TunnelSnapshot>>,
    tx: std::sync::mpsc::Sender<Result<StartResult, String>>,
) {
    worker_main_with(RealTunnelDeps, params, stop, snap, tx);
}

///-worker_main с инъецированными зависимостями: тесты проверяют success-путь
/// без TLS-сервера и `/dev/net/tun`.
fn worker_main_with<D: TunnelDeps + Send + 'static>(
    deps: D,
    params: StartParams,
    stop: Arc<AtomicBool>,
    snap: Arc<Mutex<TunnelSnapshot>>,
    tx: std::sync::mpsc::Sender<Result<StartResult, String>>,
) {
    // §10.1: часы роутера часто расходятся до DHCP/NTP; синхронизируем время
    // до логина и DNS, иначе obfuscator отвергает корректный ответ сервера.
    let _ = crate::time::sync_at_startup();
    let lifetime = crate::strategy::parse_lifetime(&params.tunnel_lifetime);
    let mut first = true;
    while !stop.load(Ordering::Relaxed) {
        match setup_tunnel_with(&deps, &params, &snap) {
            Ok((result, tun, ws, assigned)) => {
                if first {
                    let _ = tx.send(Ok(result));
                    first = false;
                }
                relay_loop(
                    tun,
                    ws,
                    assigned,
                    params.keepalive_idle,
                    lifetime,
                    &stop,
                    &snap,
                );
                if let Ok(mut g) = snap.lock() {
                    g.state = "reconnecting".into();
                }
            }
            Err(e) => {
                if first {
                    let _ = tx.send(Err(e));
                    first = false;
                }
                if let Ok(mut g) = snap.lock() {
                    g.state = "error".into();
                }
            }
        }
        if stop.load(Ordering::Relaxed) {
            break;
        }
        std::thread::sleep(Duration::from_millis(500));
    }
}

struct Assigned {
    ip4: Option<std::net::Ipv4Addr>,
    ip6: Option<std::net::Ipv6Addr>,
}

#[path = "backend/login.rs"]
mod login;
pub(crate) use login::login_race;
#[cfg(test)]
pub(crate) use login::pick_login_candidates;
pub(crate) use login::select_login_target_with_strategy;

fn setup_tunnel_with<D: TunnelDeps>(
    deps: &D,
    params: &StartParams,
    snap: &Arc<Mutex<TunnelSnapshot>>,
) -> Result<(StartResult, D::Tun, D::Ws, Assigned), String> {
    let cfg = ctx(
        "token",
        crate::config::ClientConfig::parse_token(&params.access_token),
    )?;
    let rotation = ROTATION.fetch_add(1, Ordering::Relaxed);
    let (candidates, sni) = select_login_target_with_strategy(
        &cfg,
        &params.preferred_server,
        &params.sni,
        crate::strategy::parse(&params.connection_strategy),
        rotation,
    )?;
    let reality =
        crate::types::CensorshipStrategy::from_bypass_method(&params.bypass_method).is_reality();
    let (server, token) = deps.login(
        &candidates,
        &sni,
        &cfg.username,
        &cfg.password,
        reality,
        Duration::from_secs(8),
        params.fwmark,
    )?;
    let (dns4, dns6) = ctx(
        "dns",
        deps.dns(
            &server.host,
            server.port,
            &sni,
            &token,
            reality,
            Duration::from_secs(10),
            params.fwmark,
        ),
    )?;
    let (ws, a) = ctx(
        "ws",
        deps.ws(
            &server.host,
            server.port,
            &sni,
            &token,
            reality,
            params.fwmark,
            Duration::from_secs(10),
        ),
    )?;
    let tun_name = "tun-fptn0".to_string();
    let mut tun = ctx("tun", deps.open_tun(&tun_name))?;
    ctx("mtu", tun.set_mtu(1400))?;
    let ipv4 = parse_cidr(&a.ipv4, 24);
    let ipv6 = parse_cidr_v6(&a.ipv6, 64);
    if let Some((ip, pfx)) = ipv4 {
        ctx("ipv4", tun.set_ipv4(ip, pfx))?;
    }
    if let Some((ip, pfx)) = ipv6 {
        let _ = tun.set_ipv6(ip, pfx);
    }
    ctx("tun up", tun.set_up())?;
    let ipv4_str = cidr_str(ipv4);
    let ipv6_str = cidr_str(ipv6);
    let peer = format!("{}:{}", server.host, server.port);
    let mut dns_out = params.vpn_dns.clone();
    if dns_out.is_empty() {
        if !dns4.is_empty() {
            dns_out.push(dns4);
        }
        if !dns6.is_empty() {
            dns_out.push(dns6);
        }
    }
    let assigned = Assigned {
        ip4: ipv4.map(|(ip, _)| ip),
        ip6: ipv6.map(|(ip, _)| ip),
    };
    if let Ok(mut g) = snap.lock() {
        g.state = "connected".into();
        g.tun = Some(tun_name.clone());
        g.ipv4 = ipv4_str.clone();
        g.ipv6 = ipv6_str.clone();
        g.peer = Some(peer.clone());
        g.started_at = Some(Instant::now());
    }
    let result = StartResult {
        tun: tun_name,
        ipv4: ipv4_str,
        ipv6: ipv6_str,
        peer: Some(peer),
        dns: dns_out,
    };
    Ok((result, tun, ws, assigned))
}

/// Add the same `prefix: error` context used by the tunnel setup steps, with a
/// single implementation that can be tested without a TUN device.
fn ctx<T, E: std::fmt::Display>(prefix: &str, result: Result<T, E>) -> Result<T, String> {
    match result {
        Ok(v) => Ok(v),
        Err(e) => Err(format!("{prefix}: {e}")),
    }
}

/// Format a parsed CIDR the same way for IPv4 and IPv6.
fn cidr_str<T: std::fmt::Display>(value: Option<(T, u8)>) -> Option<String> {
    value.map(|(ip, pfx)| format!("{ip}/{pfx}"))
}

fn spawn_error(e: std::io::Error) -> String {
    e.to_string()
}

fn parse_cidr(s: &str, default_pfx: u8) -> Option<(std::net::Ipv4Addr, u8)> {
    let s = s.trim();
    if s.is_empty() {
        return None;
    }
    if let Some((ip, pfx)) = s.split_once('/') {
        let ip = ip.parse().ok()?;
        let pfx = pfx.parse().ok().unwrap_or(default_pfx);
        return Some((ip, pfx));
    }
    Some((s.parse().ok()?, default_pfx))
}

fn parse_cidr_v6(s: &str, default_pfx: u8) -> Option<(std::net::Ipv6Addr, u8)> {
    let s = s.trim();
    if s.is_empty() {
        return None;
    }
    if let Some((ip, pfx)) = s.split_once('/') {
        let ip = ip.parse().ok()?;
        let pfx = pfx.parse().ok().unwrap_or(default_pfx);
        return Some((ip, pfx));
    }
    Some((s.parse().ok()?, default_pfx))
}
include!("backend_relay.rs");

#[cfg(test)]
#[path = "backend_tests.rs"]
mod tests;

#[cfg(test)]
#[path = "backend/setup_tests.rs"]
mod setup_tests;
