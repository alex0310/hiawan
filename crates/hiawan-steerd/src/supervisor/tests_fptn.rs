//! Тесты обвязки fptn в супервизоре: все вызовы работают на тестовом
//! netlink-канале и socketpair, без root и реальных маршрутов.

use super::*;
use crate::fptn_runtime::FptnPhase;
use crate::rtnetlink::test_pair;
use std::os::unix::io::IntoRawFd;
use std::os::unix::net::UnixStream;

fn log(_m: &str) {}

fn fptn_cfg() -> FptnPluginConfig {
    FptnPluginConfig {
        output_name: "f".into(),
        keepalive_idle: None,
        access_token: String::new(),
        vpn_dns: Vec::new(),
        route_id: 1,
        sni: String::new(),
        preferred_server: String::new(),
        connection_strategy: String::new(),
        bypass_method: String::new(),
        tunnel_lifetime: String::new(),
        enable_split_tunnel: false,
        split_tunnel_mode: String::new(),
        split_tunnel_domains_file: String::new(),
        exclude_tunnel_networks: Vec::new(),
    }
}

#[test]
fn fptn_supervisor_helpers_drive_runtime_on_test_transport() {
    let mut s = PluginSupervisor::new();
    s.set_epfd(-1);
    assert_eq!(s.fptn.epfd, Some(-1));
    assert_eq!(s.fptn_fd(), None);
    log("покрытие логгера");

    s.rt = Some(test_pair());
    s.fptn.configure(Some(fptn_cfg()));
    s.fptn.phase = FptnPhase::Running;
    s.fptn.tun = Some("tun-fptn0".into());

    // Нет fd клиента: обработчик события завершается сразу.
    s.handle_fptn_fd(1000, &mut log);
    assert_eq!(s.fptn_fd(), None);

    // С fd клиента tick_fptn синхронизирует epoll (невалидный fd только логирует).
    let (local, _peer) = UnixStream::pair().unwrap();
    let fd = local.into_raw_fd();
    s.fptn.client.set_fd_for_test(fd, false);
    assert_eq!(s.fptn_fd(), Some(fd));
    s.tick_fptn(1000, &mut log);

    s.fptn_cleanup_routes(&mut log);
    s.fptn_on_stopping(&mut log);
    s.fptn_on_crash(1000, &mut log);
    assert_eq!(s.fptn.phase, FptnPhase::WaitingSocket);
}
