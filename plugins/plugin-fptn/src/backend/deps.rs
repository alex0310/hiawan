//! Инъекция зависимостей для `setup_tunnel`: сетевые вызовы и TUN отделены
//! от чистой логики настройки туннеля, чтобы后者 покрывалась тестами.

use super::login::login_race;
use super::{RelayTun, RelayWs};
use crate::ctrl::AssignedIps;
use std::io;
use std::net::{Ipv4Addr, Ipv6Addr};
use std::time::Duration;

/// Операции настройки TUN, необходимые `setup_tunnel` до старта relay-петли.
pub(crate) trait TunnelTun: RelayTun {
    fn set_mtu(&mut self, mtu: i32) -> io::Result<()>;
    fn set_ipv4(&mut self, addr: Ipv4Addr, prefix: u8) -> io::Result<()>;
    fn set_ipv6(&mut self, addr: Ipv6Addr, prefix: u8) -> io::Result<()>;
    fn set_up(&mut self) -> io::Result<()>;
}

impl TunnelTun for crate::tun::Tun {
    fn set_mtu(&mut self, mtu: i32) -> io::Result<()> {
        crate::tun::Tun::set_mtu(self, mtu)
    }
    fn set_ipv4(&mut self, addr: Ipv4Addr, prefix: u8) -> io::Result<()> {
        crate::tun::Tun::set_ipv4(self, addr, prefix)
    }
    fn set_ipv6(&mut self, addr: Ipv6Addr, prefix: u8) -> io::Result<()> {
        crate::tun::Tun::set_ipv6(self, addr, prefix)
    }
    fn set_up(&mut self) -> io::Result<()> {
        crate::tun::Tun::set_up(self)
    }
}

/// Все внешние операции `setup_tunnel` в одном объекте. Тесты подставляют
/// свои реализации, не поднимая TLS-сервер и `/dev/net/tun`.
pub(crate) trait TunnelDeps {
    type Tun: TunnelTun;
    type Ws: RelayWs;

    #[allow(clippy::too_many_arguments)]
    fn login(
        &self,
        candidates: &[crate::config::ServerInfo],
        sni: &str,
        username: &str,
        password: &str,
        reality: bool,
        timeout: Duration,
        fwmark: u32,
    ) -> Result<(crate::config::ServerInfo, String), String>;

    #[allow(clippy::too_many_arguments)]
    fn dns(
        &self,
        host: &str,
        port: u16,
        sni: &str,
        token: &str,
        reality: bool,
        timeout: Duration,
        fwmark: u32,
    ) -> io::Result<(String, String)>;

    #[allow(clippy::too_many_arguments)]
    fn ws(
        &self,
        host: &str,
        port: u16,
        sni: &str,
        token: &str,
        reality: bool,
        fwmark: u32,
        timeout: Duration,
    ) -> io::Result<(Self::Ws, AssignedIps)>;

    fn open_tun(&self, name: &str) -> io::Result<Self::Tun>;
}

/// Production-реализация: тонкие обёртки над реальными сетевыми вызовами.
#[derive(Clone, Copy, Debug, Default)]
pub(crate) struct RealTunnelDeps;

impl TunnelDeps for RealTunnelDeps {
    type Tun = crate::tun::Tun;
    type Ws = crate::transport::ws::WsClient;

    #[allow(clippy::too_many_arguments)]
    fn login(
        &self,
        candidates: &[crate::config::ServerInfo],
        sni: &str,
        username: &str,
        password: &str,
        reality: bool,
        timeout: Duration,
        fwmark: u32,
    ) -> Result<(crate::config::ServerInfo, String), String> {
        login_race(
            candidates, sni, username, password, reality, timeout, fwmark,
        )
    }

    #[allow(clippy::too_many_arguments)]
    fn dns(
        &self,
        host: &str,
        port: u16,
        sni: &str,
        token: &str,
        reality: bool,
        timeout: Duration,
        fwmark: u32,
    ) -> io::Result<(String, String)> {
        crate::api::dns_with_mark(host, port, sni, token, reality, timeout, fwmark)
    }

    #[allow(clippy::too_many_arguments)]
    fn ws(
        &self,
        host: &str,
        port: u16,
        sni: &str,
        token: &str,
        reality: bool,
        fwmark: u32,
        timeout: Duration,
    ) -> io::Result<(Self::Ws, AssignedIps)> {
        let mut ctrl =
            crate::ctrl::Controller::new_with_mark(host, port, sni, token, reality, fwmark);
        let ws = ctrl.connect_ws(None, None, timeout)?;
        let assigned = match ctrl.assigned() {
            Some(a) => a.clone(),
            None => return Err(io::Error::other("no IP assignment")),
        };
        Ok((ws, assigned))
    }

    fn open_tun(&self, name: &str) -> io::Result<Self::Tun> {
        crate::tun::Tun::open(name)
    }
}
