//! Обобщённая маршрутизация туннельных плагинов (fptn/box).
//! Вынесена из `rtnetlink.rs` по лимиту 500 строк.

use super::{IpRuleSpec, RouteFamily, RouteSpec, RtError, Rtnetlink};

/// Идентификаторы маршрутизации любого туннельного плагина (`fptn`, `box`).
/// Выводятся из `route_id` одинаково: `fwmark = route_id << 16`,
/// таблица `100+route_id`, правило `5100+route_id`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TunnelRouteIds {
    pub route_id: u8,
    pub table: u32,
    pub priority: u32,
}

impl TunnelRouteIds {
    pub fn new(route_id: u8) -> TunnelRouteIds {
        TunnelRouteIds {
            route_id,
            table: 100u32.saturating_add(route_id as u32),
            priority: 5100u32.saturating_add(route_id as u32),
        }
    }
}

/// Обобщённая накатка маршрутов/правил после успешного `*.start`.
pub fn apply_tunnel_routing(
    rt: &mut Rtnetlink,
    ids: TunnelRouteIds,
    tun: &str,
    has_ipv6: bool,
) -> Result<(), RtError> {
    let rule = IpRuleSpec::new(ids.route_id, ids.table, ids.priority);
    let v4 = RouteSpec::default_v4(ids.table, tun);
    rt.apply_route(&v4)?;
    rt.apply_rule(&rule, RouteFamily::V4)?;
    if has_ipv6 {
        let v6 = RouteSpec::default_v6(ids.table, tun);
        rt.apply_route(&v6)?;
        rt.apply_rule(&rule, RouteFamily::V6)?;
    }
    Ok(())
}

/// Обобщённая очистка (при stop/error/crash). Ошибки логирует вызывающий.
pub fn cleanup_tunnel_routing(
    rt: &mut Rtnetlink,
    ids: TunnelRouteIds,
    tun: Option<&str>,
    had_ipv6: bool,
) {
    let rule = IpRuleSpec::new(ids.route_id, ids.table, ids.priority);
    let _ = rt.del_rule(&rule, RouteFamily::V4);
    if had_ipv6 {
        let _ = rt.del_rule(&rule, RouteFamily::V6);
    }
    if let Some(tun) = tun {
        let v4 = RouteSpec::default_v4(ids.table, tun);
        let _ = rt.del_route(&v4);
        if had_ipv6 {
            let v6 = RouteSpec::default_v6(ids.table, tun);
            let _ = rt.del_route(&v6);
        }
    }
}
