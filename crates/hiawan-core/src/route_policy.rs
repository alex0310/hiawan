//! Политика «домен → route_id» для passive DNS-классификации (§21/§25).
//! Sans-I/O: только нормализация доменов и поиск по suffix, без файлов и syscall.
//! Правила приходят из спеки через системную обвязку (steerd).

use crate::dns_cache::IpAddr;
use alloc::collections::BTreeMap;
use alloc::string::{String, ToString};
use alloc::vec::Vec;

/// Маршрут, который не должен идти через туннель (основная таблица).
pub const DIRECT_ROUTE_ID: u8 = 0;

/// Сеть, для которой маршрут принудительно остаётся прямым.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Cidr {
    family: u8,
    network: [u8; 16],
    prefix: u8,
}

impl Cidr {
    pub fn new_v4(octets: [u8; 4], prefix: u8) -> Cidr {
        let mut network = [0u8; 16];
        network[..4].copy_from_slice(&octets);
        Cidr {
            family: 4,
            network,
            prefix: prefix.min(32),
        }
    }

    pub fn new_v6(bytes: [u8; 16], prefix: u8) -> Cidr {
        Cidr {
            family: 6,
            network: bytes,
            prefix: prefix.min(128),
        }
    }

    pub fn contains(&self, ip: &IpAddr) -> bool {
        let (net, addr, prefix) = match ip {
            IpAddr::V4(v4) if self.family == 4 => (&self.network[..4], &v4[..], self.prefix),
            IpAddr::V6(v6) if self.family == 6 => (&self.network[..], &v6[..], self.prefix),
            _ => return false,
        };
        let bits = prefix as usize;
        let whole = bits / 8;
        if net[..whole] != addr[..whole] {
            return false;
        }
        let rest = bits % 8;
        if rest == 0 {
            return true;
        }
        let mask = 0xffu8 << (8 - rest);
        net[whole] & mask == addr[whole] & mask
    }
}

/// Детерминированная карта доменов в идентификаторы маршрута.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RoutePolicy {
    domains: BTreeMap<String, u8>,
    /// Домены внешнего desync (zapret2): `external.desync_marks` из спеки.
    desync: BTreeMap<String, u32>,
    default_route_id: u8,
    direct_networks: Vec<Cidr>,
}

impl RoutePolicy {
    pub fn new(default_route_id: u8) -> RoutePolicy {
        RoutePolicy {
            domains: BTreeMap::new(),
            desync: BTreeMap::new(),
            default_route_id,
            direct_networks: Self::builtin_direct_networks(),
        }
    }

    pub fn default_route_id(&self) -> u8 {
        self.default_route_id
    }

    /// Для exclude-режима спеку задаёт туннель как маршрут по умолчанию.
    pub fn set_default_route(&mut self, route_id: u8) {
        self.default_route_id = route_id;
    }

    /// Дополнительные сети, которые всегда идут в основную таблицу. Встроенные
    /// локальные сети добавляются один раз в `new()` и сохраняются при apply.
    pub fn set_direct_networks(&mut self, networks: Vec<Cidr>) {
        self.direct_networks.extend(networks);
    }

    /// Локальные/приватные сети: их маршрутизация в туннель означает потерю
    /// управления роутером и LAN→LAN-связи. Действуют независимо от спеки.
    fn builtin_direct_networks() -> Vec<Cidr> {
        let mut loopback6 = [0u8; 16];
        loopback6[15] = 1;
        let mut link_local6 = [0u8; 16];
        link_local6[..2].copy_from_slice(&[0xfe, 0x80]);
        let mut unique_local6 = [0u8; 16];
        unique_local6[0] = 0xfc;
        alloc::vec![
            Cidr::new_v4([127, 0, 0, 0], 8),
            Cidr::new_v4([10, 0, 0, 0], 8),
            Cidr::new_v4([172, 16, 0, 0], 12),
            Cidr::new_v4([192, 168, 0, 0], 16),
            Cidr::new_v4([169, 254, 0, 0], 16),
            Cidr::new_v4([100, 64, 0, 0], 10),
            Cidr::new_v6(loopback6, 128),
            Cidr::new_v6(link_local6, 10),
            Cidr::new_v6(unique_local6, 7),
        ]
    }

    /// `Some(DIRECT_ROUTE_ID)`, если адрес попадает в сеть-исключение.
    pub fn route_id_for_addr(&self, ip: &IpAddr) -> Option<u8> {
        self.direct_networks
            .iter()
            .any(|net| net.contains(ip))
            .then_some(DIRECT_ROUTE_ID)
    }

    /// Добавить домен с внешней маркой desync (0 = не desync).
    pub fn add_desync_domain(&mut self, domain: &str, mark: u32) {
        let key = normalize_domain(domain);
        if !key.is_empty() && mark != 0 {
            self.desync.insert(key, mark);
        }
    }

    /// Внешняя марка desync для домена (самый длинный суффикс побеждает).
    pub fn desync_for(&self, domain: &str) -> Option<u32> {
        let host = normalize_domain(domain);
        if host.is_empty() {
            return None;
        }
        if let Some(mark) = self.desync.get(&host) {
            return Some(*mark);
        }
        let bytes = host.as_bytes();
        for (i, b) in bytes.iter().enumerate() {
            if *b == b'.' {
                if let Some(mark) = self.desync.get(&host[i + 1..]) {
                    return Some(*mark);
                }
                if let Some(mark) = self.desync.get(&host[i..]) {
                    return Some(*mark);
                }
            }
        }
        None
    }

    pub fn len(&self) -> usize {
        self.domains.len()
    }

    pub fn is_empty(&self) -> bool {
        self.domains.is_empty()
    }

    /// Добавить домен (или суффикс вида `.example.com`) с заданным route_id.
    /// Первое правило побеждает: повторная запись не перезаписывает маршрут,
    /// иначе более позднее правило (например, `list-inside-kvas` → FPTN)
    /// перебивало бы ранее заданный Zapret2-маршрут.
    pub fn add_domain(&mut self, domain: &str, route_id: u8) {
        let name = normalize_domain(domain);
        if !name.is_empty() {
            self.domains.entry(name).or_insert(route_id);
        }
    }

    /// Явно переопределить домен (используется split-tunnel конфигурацией
    /// FPTN, которая должна иметь приоритет над общими правилами).
    pub fn override_domain(&mut self, domain: &str, route_id: u8) {
        let name = normalize_domain(domain);
        if !name.is_empty() {
            self.domains.insert(name, route_id);
        }
    }

    /// Самый длинный совпавший суффикс побеждает; нет совпадения → default.
    pub fn route_id_for(&self, domain: &str) -> u8 {
        let host = normalize_domain(domain);
        if host.is_empty() {
            return self.default_route_id;
        }
        if let Some(id) = self.domains.get(&host) {
            return *id;
        }
        let bytes = host.as_bytes();
        let mut found = None;
        for (i, b) in bytes.iter().enumerate() {
            if *b == b'.' {
                // ключи в карте хранятся без ведущей точки — ищем суффикс после '.'
                if let Some(id) = self.domains.get(&host[i + 1..]) {
                    found = Some(*id);
                    break;
                }
                // но разрешаем и записи вида ".example.com"
                if let Some(id) = self.domains.get(&host[i..]) {
                    found = Some(*id);
                    break;
                }
            }
        }
        found.unwrap_or(self.default_route_id)
    }

    /// Список доменов в детерминированном порядке (для диагностики/тестов).
    pub fn domains(&self) -> Vec<(&str, u8)> {
        self.domains
            .iter()
            .map(|(d, id)| (d.as_str(), *id))
            .collect()
    }
}

/// Привести домен к нижнему регистру, убрать префикс `domain:` и завершающую точку.
pub fn normalize_domain(raw: &str) -> String {
    let mut s = raw.trim().to_ascii_lowercase();
    if let Some(rest) = s.strip_prefix("domain:") {
        s = rest.trim().to_string();
    }
    while s.ends_with('.') {
        s.pop();
    }
    s
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn normalize_domain_variants() {
        assert_eq!(normalize_domain("  EXAMPLE.COM. "), "example.com");
        assert_eq!(normalize_domain("domain:Sub.Example."), "sub.example");
        assert_eq!(normalize_domain(".."), "");
    }

    #[test]
    fn exact_and_longest_suffix_win() {
        let mut p = RoutePolicy::new(0);
        p.add_domain("example.com", 1);
        p.add_domain(".internal.example.com", 2);
        p.add_domain("exact.example.com", 3);
        assert_eq!(p.route_id_for("EXAMPLE.COM."), 1);
        assert_eq!(p.route_id_for("a.example.com"), 1);
        assert_eq!(p.route_id_for("host.internal.example.com"), 2);
        assert_eq!(p.route_id_for("exact.example.com"), 3);
        assert_eq!(p.route_id_for("unknown.net"), 0);
    }

    #[test]
    fn empty_policy_uses_default_and_ignores_empty_keys() {
        let p = RoutePolicy::new(1);
        assert!(p.is_empty());
        assert_eq!(p.len(), 0);
        assert_eq!(p.route_id_for(""), 1);
        assert_eq!(p.route_id_for("x.example"), 1);
        let mut p = RoutePolicy::new(0);
        p.add_domain("  . ", 5);
        assert!(p.is_empty());
        assert!(p.domains().is_empty());
    }

    #[test]
    fn cidr_matches_only_its_own_family_and_prefix() {
        let v4 = Cidr::new_v4([10, 0, 0, 0], 8);
        assert!(v4.contains(&IpAddr::V4([10, 1, 2, 3])));
        assert!(!v4.contains(&IpAddr::V4([11, 1, 2, 3])));
        assert!(!v4.contains(&IpAddr::V6([0; 16])));

        let mut v6net = [0u8; 16];
        v6net[..4].copy_from_slice(&[0x20, 0x01, 0x0d, 0xb8]);
        let v6 = Cidr::new_v6(v6net, 32);
        let mut inside = v6net;
        inside[15] = 1;
        assert!(v6.contains(&IpAddr::V6(inside)));
        let mut outside = v6net;
        outside[3] = 0xb9;
        assert!(!v6.contains(&IpAddr::V6(outside)));
        assert!(!v6.contains(&IpAddr::V4([0x20, 0x01, 0x0d, 0xb8])));

        // Не байт-выровненные префиксы: младшие биты маскируются.
        let v4_partial = Cidr::new_v4([10, 20, 0, 0], 20);
        assert!(v4_partial.contains(&IpAddr::V4([10, 20, 15, 9])));
        assert!(!v4_partial.contains(&IpAddr::V4([10, 20, 16, 9])));
        let mut v6_partial_net = [0u8; 16];
        v6_partial_net[..4].copy_from_slice(&[0x20, 0x01, 0x0d, 0xb8]);
        let v6_partial = Cidr::new_v6(v6_partial_net, 36);
        let mut v6_inside = v6_partial_net;
        v6_inside[4] = 0x0f;
        assert!(v6_partial.contains(&IpAddr::V6(v6_inside)));
        let mut v6_outside = v6_partial_net;
        v6_outside[4] = 0x10;
        assert!(!v6_partial.contains(&IpAddr::V6(v6_outside)));
    }

    #[test]
    fn direct_networks_force_wan_and_default_can_be_changed() {
        let mut p = RoutePolicy::new(1);
        p.set_direct_networks(Vec::from([Cidr::new_v4([192, 168, 0, 0], 16)]));
        assert_eq!(p.route_id_for_addr(&IpAddr::V4([192, 168, 10, 1])), Some(0));
        // Встроенные локальные сети действуют даже без FPTN split-tunnel.
        assert_eq!(p.route_id_for_addr(&IpAddr::V4([10, 0, 0, 1])), Some(0));
        p.set_default_route(2);
        assert_eq!(p.default_route_id(), 2);
    }

    #[test]
    fn builtin_local_networks_survive_empty_spec_and_apply() {
        let mut p = RoutePolicy::new(1);
        for ip in [
            IpAddr::V4([127, 0, 0, 1]),
            IpAddr::V4([192, 168, 1, 1]),
            IpAddr::V4([172, 16, 0, 1]),
            IpAddr::V4([169, 254, 1, 1]),
            IpAddr::V4([100, 64, 0, 1]),
        ] {
            assert_eq!(p.route_id_for_addr(&ip), Some(0), "{ip:?}");
        }
        let mut lo6 = [0u8; 16];
        lo6[15] = 1;
        assert_eq!(p.route_id_for_addr(&IpAddr::V6(lo6)), Some(0));
        assert_eq!(p.route_id_for_addr(&IpAddr::V4([8, 8, 8, 8])), None);
        p.set_direct_networks(Vec::new());
        assert_eq!(p.route_id_for_addr(&IpAddr::V4([192, 168, 1, 1])), Some(0));
    }

    #[test]
    fn first_rule_wins_and_override_domain_forces_split_tunnel() {
        let mut p = RoutePolicy::new(0);
        p.add_domain("a.example", 1);
        p.add_domain("A.EXAMPLE.", 2);
        assert_eq!(p.len(), 1);
        assert_eq!(p.route_id_for("a.example"), 1);
        p.override_domain("a.example", 2);
        assert_eq!(p.route_id_for("a.example"), 2);
        assert_eq!(p.default_route_id(), 0);
        assert_eq!(p.domains(), vec![("a.example", 2)]);
    }

    #[test]
    fn external_desync_domains_are_matched_by_suffix() {
        let mut p = RoutePolicy::new(1);
        p.add_desync_domain("youtube.com", 0x4000_0000);
        assert_eq!(p.desync_for("www.youtube.com"), Some(0x4000_0000));
        assert_eq!(p.desync_for("other.example"), None);
        p.add_desync_domain("bad.example", 0);
        assert_eq!(p.desync_for("bad.example"), None);
    }
}
