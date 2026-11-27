//! Жизненный цикл `plugin-box`: RPC `box.start` → обобщённый rtnetlink-конвейер.
//! Одна ответственность: мост между резидентным плагином и таблицами маршрутов.

use crate::fptn_rpc::{BoxStartParams, FptnEvent, FptnRpcClient};
use crate::fptn_runtime::FptnPhase;
use crate::plugins::{plugin_socket_path, BoxPluginConfig};
use crate::rtnetlink::{apply_tunnel_routing, cleanup_tunnel_routing, Rtnetlink, TunnelRouteIds};

pub struct BoxRuntime {
    client: FptnRpcClient,
    pub phase: FptnPhase,
    pub tun: Option<String>,
    pub has_ipv6: bool,
    cfg: Option<BoxPluginConfig>,
    pending_start: Option<u64>,
    pending_stop: Option<u64>,
    epfd: Option<i32>,
    registered_fd: Option<i32>,
}

fn ignore_log(_message: &str) {}

impl std::fmt::Debug for BoxRuntime {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("BoxRuntime")
            .field("phase", &self.phase)
            .field("tun", &self.tun)
            .field("configured", &self.cfg.is_some())
            .finish()
    }
}

impl Default for BoxRuntime {
    fn default() -> Self {
        Self::new()
    }
}

impl BoxRuntime {
    pub fn new() -> Self {
        BoxRuntime {
            client: FptnRpcClient::with_prefix(plugin_socket_path("box"), "box"),
            phase: FptnPhase::Idle,
            tun: None,
            has_ipv6: false,
            cfg: None,
            pending_start: None,
            pending_stop: None,
            epfd: None,
            registered_fd: None,
        }
    }

    pub fn set_epfd(&mut self, epfd: i32) {
        self.epfd = Some(epfd);
    }

    pub fn sync_epoll(&mut self, log: &mut dyn FnMut(&str)) {
        let Some(epfd) = self.epfd else {
            return;
        };
        let desired = self.client.fd();
        if self.registered_fd == desired {
            if let Some(fd) = desired {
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
            if unsafe { libc::epoll_ctl(epfd, libc::EPOLL_CTL_ADD, fd, &mut ev) } != 0 {
                log(&format!("box: epoll add fd={fd}"));
            } else {
                self.registered_fd = Some(fd);
            }
        }
    }

    pub fn close_client(&mut self) {
        self.client.close();
        self.sync_epoll(&mut ignore_log);
    }

    pub fn configure(&mut self, cfg: Option<BoxPluginConfig>) {
        self.cfg = cfg;
    }

    pub fn fd(&self) -> Option<i32> {
        self.client.fd()
    }

    pub fn registered_fd(&self) -> Option<i32> {
        self.registered_fd.or_else(|| self.fd())
    }

    pub fn is_configured(&self) -> bool {
        self.cfg.is_some()
    }

    pub fn on_plugin_started(&mut self) {
        let Some(cfg) = &self.cfg else {
            return;
        };
        if !self.client.try_connect().unwrap_or(false) {
            return;
        }
        let params = BoxStartParams {
            profile: cfg.profile_json.clone(),
            outbound_kind: match serde_json::from_str::<serde_json::Value>(&cfg.profile_json) {
                Ok(v) => match v.get("outbound_kind").and_then(|x| x.as_str()) {
                    Some(kind) => kind.to_string(),
                    None => "socks5".to_string(),
                },
                Err(_) => "socks5".to_string(),
            },
            fwmark: (cfg.route_id as u32) << 16,
            config_path: crate::plugins::plugin_config_path("box")
                .to_string_lossy()
                .into_owned(),
        };
        match self.client.send_box_start(&params) {
            Ok(id) => {
                self.pending_start = Some(id);
                self.phase = FptnPhase::Starting;
                let _ = self.client.flush_write();
            }
            Err(_) => self.phase = FptnPhase::Failed,
        }
    }

    pub fn tick(&mut self) {
        if self.phase == FptnPhase::Idle || self.phase == FptnPhase::Failed {
            return;
        }
        if self.client.fd().is_none() {
            let _ = self.client.try_connect();
        }
        let _ = self.client.flush_write();
        self.sync_epoll(&mut ignore_log);
    }

    pub fn handle_fd_event(&mut self, rt: &mut Rtnetlink, log: &mut dyn FnMut(&str)) {
        for event in self.client.read_events().unwrap_or_default() {
            match event {
                FptnEvent::StartOk { id, result } => {
                    if self.pending_start != Some(id) {
                        continue;
                    }
                    self.pending_start = None;
                    if result.tun.is_empty() || (result.ipv4.is_none() && result.ipv6.is_none()) {
                        log("box: start response without tun/address");
                        self.phase = FptnPhase::Failed;
                        continue;
                    }
                    self.tun = Some(result.tun.clone());
                    self.has_ipv6 = result.ipv6.is_some();
                    if let Some(cfg) = &self.cfg {
                        let ids = TunnelRouteIds::new(cfg.route_id);
                        if let Err(e) = apply_tunnel_routing(rt, ids, &result.tun, self.has_ipv6) {
                            log(&format!("box: routing: {e}"));
                            self.phase = FptnPhase::Failed;
                            continue;
                        }
                    }
                    self.phase = FptnPhase::Running;
                    log(&format!("box: up tun={}", result.tun));
                }
                FptnEvent::StopOk { .. } => {
                    self.pending_stop = None;
                    self.cleanup_routes(rt, log);
                    self.phase = FptnPhase::Idle;
                }
                FptnEvent::Error { error, .. } => {
                    log(&format!("box: rpc error: {error}"));
                    self.cleanup_routes(rt, log);
                    self.phase = FptnPhase::Failed;
                }
                _ => {}
            }
        }
    }

    pub fn cleanup_routes(&mut self, rt: &mut Rtnetlink, _log: &mut dyn FnMut(&str)) {
        if let Some(cfg) = &self.cfg {
            cleanup_tunnel_routing(
                rt,
                TunnelRouteIds::new(cfg.route_id),
                self.tun.as_deref(),
                self.has_ipv6,
            );
        }
        self.tun = None;
        self.has_ipv6 = false;
    }

    pub fn on_plugin_stopping(&mut self, rt: &mut Rtnetlink, log: &mut dyn FnMut(&str)) {
        if self.client.fd().is_some() {
            match self.client.send_stop() {
                Ok(id) => self.pending_stop = Some(id),
                Err(e) => log(&format!("box: stop rpc: {e}")),
            }
        }
        self.cleanup_routes(rt, log);
        self.phase = FptnPhase::Stopping;
    }

    pub fn on_plugin_crash(&mut self, rt: &mut Rtnetlink, log: &mut dyn FnMut(&str)) {
        self.cleanup_routes(rt, log);
        self.phase = FptnPhase::Failed;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn lifecycle_without_config_is_noop() {
        let mut rt = BoxRuntime::new();
        assert!(!rt.is_configured());
        assert!(rt.fd().is_none());
        rt.on_plugin_started();
        rt.tick();
        assert_eq!(rt.phase, FptnPhase::Idle);
        let mut logs = Vec::new();
        let mut capture = |m: &str| logs.push(m.to_string());
        capture("probe");
        let mut net = crate::rtnetlink::test_pair();
        rt.cleanup_routes(&mut net, &mut capture);
        drop(capture);
        assert_eq!(logs, vec!["probe"]);
    }

    #[test]
    fn configured_lifecycle_applies_tunnel_routing() {
        use std::io::{BufRead, BufReader, Write};
        use std::os::fd::IntoRawFd;
        use std::os::unix::net::UnixStream;

        let mut runtime = BoxRuntime::new();
        runtime.configure(Some(BoxPluginConfig {
            output_name: "box".into(),
            profile_json: r#"{"outbound_kind":"socks5"}"#.into(),
            route_id: 2,
        }));
        assert!(runtime.is_configured());
        assert!(format!("{runtime:?}").contains("BoxRuntime"));
        let epfd = unsafe { libc::epoll_create1(0) };
        runtime.set_epfd(epfd);
        let (local, mut peer) = UnixStream::pair().unwrap();
        runtime.client.set_fd_for_test(local.into_raw_fd(), true);
        runtime.on_plugin_started();
        assert_eq!(runtime.phase, FptnPhase::Starting);
        let mut reader = BufReader::new(peer.try_clone().unwrap());
        let mut line = String::new();
        reader.read_line(&mut line).unwrap();
        let req: serde_json::Value = serde_json::from_str(line.trim()).unwrap();
        assert_eq!(req["method"], "box.start");
        let id = req["id"].as_u64().unwrap();
        peer.write_all(
            format!(
                "{{\"jsonrpc\":\"2.0\",\"id\":{id},\"result\":{{\"tun\":\"lo\",\"ipv4\":\"10.8.0.2/24\"}}}}\n"
            )
            .as_bytes(),
        )
        .unwrap();

        let mut logs = Vec::new();
        let mut capture = |m: &str| logs.push(m.to_string());
        capture("probe");
        let mut net = crate::rtnetlink::test_pair();
        runtime.handle_fd_event(&mut net, &mut capture);
        drop(capture);
        assert_eq!(runtime.phase, FptnPhase::Running);
        assert_eq!(runtime.tun.as_deref(), Some("lo"));
        assert!(logs.iter().any(|m| m.contains("box: up")));
        assert!(runtime.registered_fd().is_some());
        assert!(runtime.fd().is_some());
        let mut noop = |_m: &str| {};
        noop("probe");
        ignore_log("probe");
        runtime.tick();
        runtime.on_plugin_stopping(&mut net, &mut noop);
        assert_eq!(runtime.phase, FptnPhase::Stopping);
        runtime.on_plugin_crash(&mut net, &mut noop);
        assert_eq!(runtime.phase, FptnPhase::Failed);
        runtime.configure(None);
        assert!(!runtime.is_configured());
        runtime.close_client();
        unsafe { libc::close(epfd) };
    }

    #[test]
    fn default_matches_new() {
        let rt = BoxRuntime::default();
        assert_eq!(rt.phase, FptnPhase::Idle);
        assert!(rt.tun.is_none());
    }
}
