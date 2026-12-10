//! Runtime-интеграция fptn: JSON-RPC клиент + rtnetlink маршруты/правила.
//! Вызывается из супервизора/демона; без бизнес-решений вне жизненного цикла fptn.

use crate::fptn_rpc::{FptnEvent, FptnRpcClient, FptnStartParams, FptnStartResult, FptnStatsNotif};
use crate::plugins::FptnPluginConfig;
use crate::rtnetlink::{self, Rtnetlink};
use std::os::unix::io::RawFd;
use std::path::PathBuf;
use std::string::String;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FptnPhase {
    Idle,
    WaitingSocket,
    Connecting,
    Starting,
    Running,
    Stopping,
    Failed,
}

#[derive(Debug)]
pub struct FptnRuntime {
    pub cfg: Option<FptnPluginConfig>,
    /// Last configured plugin; retained after `configure(None)` so that
    /// routes/rules can still be removed when the plugin is disabled.
    pub last_cfg: Option<FptnPluginConfig>,
    pub client: FptnRpcClient,
    pub phase: FptnPhase,
    pub tun: Option<String>,
    pub has_ipv6: bool,
    pub pending_start_id: Option<u64>,
    pub pending_stop_id: Option<u64>,
    pub next_connect_ms: u64,
    /// Последние ответы fptn.check/probe/domains (для метрик/диагностики).
    pub last_check_ok: bool,
    pub last_probe_rtt_ms: u64,
    pub domains_count: usize,
    pub epfd: Option<RawFd>,
    pub registered_fd: Option<RawFd>,
}

impl FptnRuntime {
    pub fn new(sock_path: PathBuf) -> Self {
        FptnRuntime {
            cfg: None,
            last_cfg: None,
            client: FptnRpcClient::new(sock_path),
            phase: FptnPhase::Idle,
            tun: None,
            has_ipv6: false,
            pending_start_id: None,
            pending_stop_id: None,
            next_connect_ms: 0,
            last_check_ok: false,
            last_probe_rtt_ms: 0,
            domains_count: 0,
            epfd: None,
            registered_fd: None,
        }
    }

    pub fn set_epfd(&mut self, epfd: RawFd) {
        self.epfd = Some(epfd);
    }

    pub fn desired_fd(&self) -> Option<RawFd> {
        self.client.fd()
    }

    pub fn sync_epoll(&mut self, log: &mut dyn FnMut(&str)) {
        let Some(epfd) = self.epfd else { return };
        let desired = self.client.fd();
        if self.registered_fd == desired {
            if let Some(fd) = desired {
                // update events for EPOLLOUT if needed
                let mut ev: libc::epoll_event = unsafe { std::mem::zeroed() };
                ev.events = (libc::EPOLLIN | libc::EPOLLERR | libc::EPOLLHUP) as u32;
                if self.client.connecting || self.client.wants_write() {
                    ev.events |= libc::EPOLLOUT as u32;
                }
                ev.u64 = fd as u64;
                unsafe { libc::epoll_ctl(epfd, libc::EPOLL_CTL_MOD, fd, &mut ev) };
            }
            return;
        }
        if let Some(old) = self.registered_fd.take() {
            unsafe { libc::epoll_ctl(epfd, libc::EPOLL_CTL_DEL, old, std::ptr::null_mut()) };
        }
        if let Some(fd) = desired {
            let mut ev: libc::epoll_event = unsafe { std::mem::zeroed() };
            ev.events = (libc::EPOLLIN | libc::EPOLLERR | libc::EPOLLHUP | libc::EPOLLOUT) as u32;
            ev.u64 = fd as u64;
            let rc = unsafe { libc::epoll_ctl(epfd, libc::EPOLL_CTL_ADD, fd, &mut ev) };
            if rc != 0 {
                log(&format!(
                    "fptn: epoll add fd={fd}: {}",
                    std::io::Error::last_os_error()
                ));
            } else {
                self.registered_fd = Some(fd);
            }
        }
    }

    pub fn configure(&mut self, cfg: Option<FptnPluginConfig>) {
        if cfg.is_some() {
            self.last_cfg = cfg.clone();
        }
        self.cfg = cfg;
    }

    pub fn on_plugin_started(&mut self, now_ms: u64, log: &mut dyn FnMut(&str)) {
        if self.cfg.is_none() {
            return;
        }
        self.phase = FptnPhase::WaitingSocket;
        self.next_connect_ms = now_ms;
        self.pending_start_id = None;
        self.pending_stop_id = None;
        self.tun = None;
        self.has_ipv6 = false;
        self.client.close();
        self.sync_epoll(log);
    }

    pub fn on_plugin_stopping(&mut self, rt: &mut Rtnetlink, log: &mut dyn FnMut(&str)) {
        if matches!(self.phase, FptnPhase::Idle) {
            return;
        }
        // Try graceful stop if connected.
        if self.client.connected {
            let _ = self.client.send_stop();
            let _ = self.client.flush_write();
            self.phase = FptnPhase::Stopping;
        }
        self.cleanup_routes(rt, log);
        self.client.close();
        self.sync_epoll(log);
        self.phase = FptnPhase::Idle;
        self.pending_start_id = None;
        self.pending_stop_id = None;
    }

    pub fn tick(&mut self, now_ms: u64, log: &mut dyn FnMut(&str)) {
        if self.cfg.is_none() {
            return;
        }
        if matches!(self.phase, FptnPhase::WaitingSocket | FptnPhase::Failed)
            && now_ms >= self.next_connect_ms
        {
            match self.client.try_connect() {
                Ok(true) => {
                    self.phase = if self.client.connected {
                        FptnPhase::Starting
                    } else {
                        FptnPhase::Connecting
                    };
                    self.sync_epoll(log);
                    if self.client.connected {
                        self.send_start(log);
                    }
                }
                Ok(false) => {
                    self.next_connect_ms = now_ms.saturating_add(1000);
                }
                Err(e) => {
                    log(&format!("fptn: connect: {e}"));
                    self.next_connect_ms = now_ms.saturating_add(1000);
                }
            }
        }
        self.sync_epoll(log);
    }

    fn send_start(&mut self, log: &mut dyn FnMut(&str)) {
        let Some(cfg) = self.cfg.clone() else { return };
        // Control-plane сокеты плагина (login/DNS/WS) должны ходить напрямую:
        // метка туннеля нужна только для data-пакетов через TUN. upstream-клиент
        // не ставит SO_MARK на эти сокеты; с меткой хендшейк зависает.
        let fwmark = 0u32;
        let params = FptnStartParams {
            keepalive_idle: cfg.keepalive_idle,
            access_token: cfg.access_token,
            vpn_dns: cfg.vpn_dns,
            fwmark,
            sni: cfg.sni,
            preferred_server: cfg.preferred_server,
            connection_strategy: cfg.connection_strategy.clone(),
            bypass_method: cfg.bypass_method.clone(),
            tunnel_lifetime: cfg.tunnel_lifetime,
        };
        match self.client.send_start(&params) {
            Ok(id) => {
                self.pending_start_id = Some(id);
                self.phase = FptnPhase::Starting;
                if let Err(e) = self.client.flush_write() {
                    log(&format!("fptn: send start: {e}"));
                }
            }
            Err(e) => {
                log(&format!("fptn: send start: {e}"));
                self.phase = FptnPhase::Failed;
                self.next_connect_ms = 0;
            }
        }
    }

    pub fn handle_fd_event(&mut self, rt: &mut Rtnetlink, now_ms: u64, log: &mut dyn FnMut(&str)) {
        if self.client.fd().is_none() {
            return;
        }
        if self.client.connecting {
            match self.client.finish_connect() {
                Ok(true) => {
                    log("fptn: rpc connected");
                    self.send_start(log);
                }
                Ok(false) => {
                    self.phase = FptnPhase::WaitingSocket;
                    self.next_connect_ms = now_ms.saturating_add(1000);
                    self.sync_epoll(log);
                    return;
                }
                Err(e) => {
                    log(&format!("fptn: connect finish: {e}"));
                    self.phase = FptnPhase::WaitingSocket;
                    self.next_connect_ms = now_ms.saturating_add(1000);
                    self.sync_epoll(log);
                    return;
                }
            }
        }
        if self.client.wants_write() {
            if let Err(e) = self.client.flush_write() {
                log(&format!("fptn: write: {e}"));
                self.on_rpc_lost(rt, now_ms, log);
                return;
            }
        }
        match self.client.read_events() {
            Ok(events) => {
                for ev in events {
                    self.handle_event(ev, rt, now_ms, log);
                }
            }
            Err(e) => {
                log(&format!("fptn: read: {e}"));
                self.on_rpc_lost(rt, now_ms, log);
                return;
            }
        }
        self.sync_epoll(log);
    }

    fn handle_event(
        &mut self,
        ev: FptnEvent,
        rt: &mut Rtnetlink,
        now_ms: u64,
        log: &mut dyn FnMut(&str),
    ) {
        match ev {
            FptnEvent::StartOk { id, result } => {
                if self.pending_start_id != Some(id) {
                    return;
                }
                self.pending_start_id = None;
                self.on_start_ok(result, rt, log);
            }
            FptnEvent::StopOk { .. } => {
                self.pending_stop_id = None;
            }
            FptnEvent::StatusOk { .. } => {}
            FptnEvent::State(n) => {
                log(&format!("fptn: state {}", n.state));
                match n.state.as_str() {
                    "connected" => {
                        if let Some(tun) = n.tun.clone() {
                            self.tun = Some(tun.clone());
                            self.has_ipv6 = n.ipv6.is_some() || self.has_ipv6;
                            // Имя TUN при реконнекте может не измениться, но
                            // ядро удаляет маршруты при пересоздании устройства.
                            self.apply_routes(rt, &tun, log);
                        }
                        self.phase = FptnPhase::Running;
                    }
                    "error" => {
                        log(&format!("fptn: error state: {:?}", n.reason));
                        self.cleanup_routes(rt, log);
                        self.phase = FptnPhase::Failed;
                        self.next_connect_ms = now_ms.saturating_add(1000);
                    }
                    "reconnecting" => {
                        // keep routes until error/stop; tun may change later
                    }
                    _ => {}
                }
            }
            FptnEvent::Stats(st) => {
                // Stats приходят каждые 5 с: это дешёвый самовосстановитель
                // на случай, если маршрут в table 102 исчез вместе с TUN.
                self.ensure_routes(rt, log);
                log(&format_stats(&st));
            }
            FptnEvent::CheckOk {
                servers, endpoints, ..
            } => {
                self.last_check_ok = true;
                log(&format!(
                    "fptn: check ok servers={servers} endpoints={endpoints}"
                ));
            }
            FptnEvent::ProbeOk { rtt_ms, .. } => {
                self.last_probe_rtt_ms = rtt_ms;
                log(&format!("fptn: probe rtt_ms={rtt_ms}"));
            }
            FptnEvent::DomainsOk { domains, .. } => {
                self.domains_count = domains.len();
                log(&format!("fptn: domains={}", domains.len()));
            }
            FptnEvent::Error { error, .. } => {
                log(&format!("fptn: rpc error: {error}"));
                self.cleanup_routes(rt, log);
                self.phase = FptnPhase::Failed;
                self.next_connect_ms = now_ms.saturating_add(1000);
            }
        }
    }

    fn on_start_ok(
        &mut self,
        result: FptnStartResult,
        rt: &mut Rtnetlink,
        log: &mut dyn FnMut(&str),
    ) {
        if result.tun.is_empty() || (result.ipv4.is_none() && result.ipv6.is_none()) {
            log("fptn: start result missing tun/ip, not applying routes");
            self.phase = FptnPhase::Failed;
            return;
        }
        self.tun = Some(result.tun.clone());
        self.has_ipv6 = result.ipv6.is_some();
        self.apply_routes(rt, &result.tun, log);
        self.phase = FptnPhase::Running;
    }

    fn apply_routes(&mut self, rt: &mut Rtnetlink, tun: &str, log: &mut dyn FnMut(&str)) {
        let Some(cfg) = self.cfg.clone() else { return };
        match rtnetlink::apply_fptn_routing(rt, &cfg, tun, self.has_ipv6) {
            Ok(()) => log(&format!(
                "fptn: routes applied tun={tun} table={}",
                cfg.table()
            )),
            Err(e) => log(&format!("fptn: route apply failed: {e}")),
        }
    }

    /// Идемпотентное (NLM_F_REPLACE/ignore EEXIST) повторное наложение
    /// маршрутов и ip rule. Молча при успехе, чтобы не засорять журнал.
    fn ensure_routes(&self, rt: &mut Rtnetlink, log: &mut dyn FnMut(&str)) {
        if !matches!(self.phase, FptnPhase::Running) {
            return;
        }
        let (Some(cfg), Some(tun)) = (self.cfg.as_ref(), self.tun.as_deref()) else {
            return;
        };
        if let Err(e) = rtnetlink::apply_tunnel_routing(
            rt,
            rtnetlink::TunnelRouteIds::new(cfg.route_id),
            tun,
            self.has_ipv6,
        ) {
            log(&format!("fptn: route refresh failed: {e}"));
        }
    }

    pub fn cleanup_routes(&mut self, rt: &mut Rtnetlink, log: &mut dyn FnMut(&str)) {
        // Use `last_cfg` when the plugin was just removed from the spec:
        // `cfg` is already None, but the rule/table still exist in the kernel.
        let Some(cfg) = self.cfg.clone().or_else(|| self.last_cfg.clone()) else {
            return;
        };
        if self.tun.is_some()
            || matches!(
                self.phase,
                FptnPhase::Running
                    | FptnPhase::Starting
                    | FptnPhase::Stopping
                    | FptnPhase::Failed
                    | FptnPhase::Idle
            )
        {
            rtnetlink::cleanup_fptn_routing(rt, &cfg, self.tun.as_deref(), self.has_ipv6);
            log(&format!("fptn: routes cleaned up table={}", cfg.table()));
        }
        self.tun = None;
        self.has_ipv6 = false;
    }

    fn on_rpc_lost(&mut self, rt: &mut Rtnetlink, now_ms: u64, log: &mut dyn FnMut(&str)) {
        self.cleanup_routes(rt, log);
        self.client.close();
        self.sync_epoll(log);
        if self.cfg.is_some() {
            self.phase = FptnPhase::WaitingSocket;
            self.next_connect_ms = now_ms.saturating_add(1000);
        } else {
            self.phase = FptnPhase::Idle;
        }
    }

    pub fn on_plugin_crash(&mut self, rt: &mut Rtnetlink, now_ms: u64, log: &mut dyn FnMut(&str)) {
        log("fptn: plugin crash/exit, cleaning routes");
        self.cleanup_routes(rt, log);
        self.client.close();
        self.sync_epoll(log);
        self.pending_start_id = None;
        self.pending_stop_id = None;
        if self.cfg.is_some() {
            self.phase = FptnPhase::WaitingSocket;
            self.next_connect_ms = now_ms.saturating_add(1000);
        } else {
            self.phase = FptnPhase::Idle;
        }
    }

    pub fn shutdown(&mut self, rt: &mut Rtnetlink, log: &mut dyn FnMut(&str)) {
        if self.client.connected {
            let _ = self.client.send_stop();
            let _ = self.client.flush_write();
        }
        self.cleanup_routes(rt, log);
        self.client.close();
        self.sync_epoll(log);
        self.phase = FptnPhase::Idle;
    }
}

impl Default for FptnRuntime {
    fn default() -> Self {
        Self::new(crate::plugins::plugin_socket_path("fptn"))
    }
}

/// Stats are emitted by the plugin every 5 s; logging them makes the
/// connected lifecycle observable via `hiawan-ctl logs` without exposing
/// any token material.
fn format_stats(st: &FptnStatsNotif) -> String {
    format!("fptn: stats rx={} tx={}", st.rx_bytes, st.tx_bytes)
}

#[cfg(test)]
mod tests;
