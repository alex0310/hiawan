//! Кэш «Domain → IP» (§21/§25, Sans-I/O, `#![no_std] + alloc`).
//! Одна связная ответственность: TTL + LRU + жёсткий лимит записей (OOM-safe)
//! и быстрое получение вердикта по IP назнащения до прихода TCP SYN.

use crate::mark;
use alloc::collections::BTreeMap;
use alloc::string::String;
use alloc::vec::Vec;

pub const DEFAULT_MAX_ENTRIES: usize = 4096;
pub const DEFAULT_MIN_TTL: u64 = 60;
pub const ROUTE_ID_WARP: u8 = 1;
/// WireGuard / AmneziaWG: ip rule 5103 → table 103.
pub const ROUTE_ID_AWG: u8 = 3;

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum IpAddr {
    V4([u8; 4]),
    V6([u8; 16]),
}

/// Компактный парсер IPv4/IPv6 без зависимости от `std::net`.
pub fn parse_ip(s: &str) -> Option<IpAddr> {
    // Некоторые DoH-апстримы отдают синтетические AAAA вида ::ffff:a.b.c.d.
    // Это тот же IPv4 — нормализуем, иначе запись падает как невалидная и
    // домен не попадает ни в кэш, ни в nft-набор маршрута.
    if let Some(v4) = s.strip_prefix("::ffff:") {
        if let Some(ip) = parse_ipv4(v4) {
            return Some(ip);
        }
    }
    if s.contains(':') {
        return parse_ipv6(s);
    }
    parse_ipv4(s)
}

fn parse_ipv4(s: &str) -> Option<IpAddr> {
    let mut out = [0u8; 4];
    let parts: Vec<&str> = s.split('.').collect();
    if parts.len() != 4 {
        return None;
    }
    for (i, p) in parts.iter().enumerate() {
        out[i] = p.parse::<u8>().ok()?;
    }
    Some(IpAddr::V4(out))
}

fn parse_ipv6(s: &str) -> Option<IpAddr> {
    let (head, tail) = match s.split_once("::") {
        Some((a, b)) => (a, Some(b)),
        None => (s, None),
    };
    let parse_group = |g: &str| -> Option<u16> {
        if g.is_empty() {
            return None;
        }
        u16::from_str_radix(g, 16).ok()
    };
    let mut left = Vec::new();
    for g in head.split(':').filter(|x| !x.is_empty()) {
        left.push((parse_group(g)? >> 8) as u8);
        left.push((parse_group(g)? & 0xff) as u8);
    }
    let mut right = Vec::new();
    if let Some(t) = tail {
        for g in t.split(':').filter(|x| !x.is_empty()) {
            right.push((parse_group(g)? >> 8) as u8);
            right.push((parse_group(g)? & 0xff) as u8);
        }
    }
    let mut out = [0u8; 16];
    if tail.is_some() {
        if left.len() + right.len() > 16 {
            return None;
        }
        out[..left.len()].copy_from_slice(&left);
        let start = 16 - right.len();
        out[start..].copy_from_slice(&right);
        Some(IpAddr::V6(out))
    } else {
        if left.len() != 16 {
            return None;
        }
        out.copy_from_slice(&left);
        Some(IpAddr::V6(out))
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DnsRecord {
    pub domain: String,
    pub ips: Vec<IpAddr>,
    pub ttl: u32,
    pub rcode: u8,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CacheEntry {
    pub domain: String,
    pub expires_at: u64,
    pub inserted_at: u64,
    pub last_used: u64,
    pub route_id: u8,
    pub matched_rule_id: u32,
    /// Внешняя марка desync (zapret2) из `external.desync_marks`.
    pub desync_mark: u32,
}

#[derive(Debug, Clone)]
pub struct DnsCache {
    entries: BTreeMap<IpAddr, CacheEntry>,
    max_entries: usize,
    min_ttl: u64,
}

impl DnsCache {
    pub fn new(max_entries: usize, min_ttl: u64) -> DnsCache {
        DnsCache {
            entries: BTreeMap::new(),
            max_entries: max_entries.max(1),
            min_ttl,
        }
    }

    pub fn len(&self) -> usize {
        self.entries.len()
    }

    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    /// Сбросить классификацию IP при смене политики маршрутизации.
    /// Иначе старые записи с прежним route_id перекрывают новый default
    /// до истечения TTL (кэш имеет приоритет при вынесении verdict).
    pub fn clear(&mut self) {
        self.entries.clear();
    }

    pub fn max_entries(&self) -> usize {
        self.max_entries
    }

    pub fn purge_expired(&mut self, now: u64) -> usize {
        let before = self.entries.len();
        self.entries.retain(|_, e| e.expires_at > now);
        before - self.entries.len()
    }

    /// Вставка результата резолвинга. Возвращает число добавленных IP.
    pub fn insert(
        &mut self,
        record: &DnsRecord,
        now: u64,
        route_id: u8,
        matched_rule_id: u32,
    ) -> usize {
        if record.rcode != 0 || record.ips.is_empty() {
            return 0;
        }
        self.purge_expired(now);
        let ttl = (record.ttl as u64).max(self.min_ttl);
        let mut added = 0;
        for ip in &record.ips {
            if !self.entries.contains_key(ip) && self.entries.len() >= self.max_entries {
                self.evict_lru();
            }
            self.entries.insert(
                *ip,
                CacheEntry {
                    domain: record.domain.clone(),
                    expires_at: now + ttl,
                    inserted_at: now,
                    last_used: now,
                    route_id,
                    matched_rule_id,
                    desync_mark: 0,
                },
            );
            added += 1;
        }
        added
    }

    fn evict_lru(&mut self) {
        let oldest = self
            .entries
            .iter()
            .min_by_key(|(_, e)| (e.last_used, e.inserted_at))
            .map(|(k, _)| *k);
        if let Some(k) = oldest {
            self.entries.remove(&k);
        }
    }

    pub fn lookup(&self, ip: &IpAddr, now: u64) -> Option<&CacheEntry> {
        self.entries.get(ip).filter(|e| e.expires_at > now)
    }

    /// Поиск с обновлением LRU (однопоточный `epoll`-цикл, `&mut self`).
    pub fn lookup_mut(&mut self, ip: &IpAddr, now: u64) -> Option<&CacheEntry> {
        let expired = self
            .entries
            .get(ip)
            .map(|e| e.expires_at <= now)
            .unwrap_or(true);
        if expired {
            self.entries.remove(ip);
            return None;
        }
        let e = self.entries.get_mut(ip)?;
        e.last_used = now;
        Some(e)
    }

    /// Пометить IP внешней маркой desync (например, 0x40000000 zapret2).
    pub fn set_desync(&mut self, ip: &IpAddr, now: u64, mark: u32) {
        if let Some(entry) = self.entries.get_mut(ip) {
            if entry.expires_at > now {
                entry.desync_mark = mark;
            }
        }
    }

    /// Мгновенный `ctmark` для совпадения IP: сохраняет младшие 16 бит
    /// OpenWrt, ставит route/tag и Bypass (§19 битовая карта).
    pub fn ctmark_for(
        &mut self,
        ip: &IpAddr,
        now: u64,
        current_ctmark: u32,
        tag: u8,
    ) -> Option<u32> {
        let entry = self.lookup_mut(ip, now)?;
        let route_id = entry.route_id;
        let desync_mark = entry.desync_mark;
        Some(mark::apply_mark(current_ctmark, route_id, tag, true, false) | desync_mark)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use alloc::string::ToString;

    fn rec(domain: &str, ips: &[IpAddr], ttl: u32) -> DnsRecord {
        DnsRecord {
            domain: domain.to_string(),
            ips: ips.to_vec(),
            ttl,
            rcode: 0,
        }
    }

    #[test]
    fn parse_ip_v4_and_v6() {
        assert_eq!(parse_ip("1.2.3.4"), Some(IpAddr::V4([1, 2, 3, 4])));
        assert_eq!(parse_ip("1.2.3.999"), None);
        assert_eq!(parse_ip("1.2.3"), None);
        assert_eq!(
            parse_ip("::1"),
            Some(IpAddr::V6([0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1]))
        );
        assert_eq!(
            parse_ip("2001:db8::1").unwrap(),
            parse_ip("2001:db8:0:0:0:0:0:1").unwrap()
        );
        assert!(parse_ip("gg::1").is_none());
    }

    #[test]
    fn insert_and_lookup_with_min_ttl_floor() {
        let mut c = DnsCache::new(10, 60);
        let ip = parse_ip("1.2.3.4").unwrap();
        assert_eq!(
            c.insert(&rec("a.example", &[ip], 5), 100, ROUTE_ID_WARP, 7),
            1
        );
        let e = c.lookup(&ip, 100).unwrap();
        assert_eq!(e.domain, "a.example");
        assert_eq!(e.expires_at, 160); // min_ttl = 60, а не 5
        assert_eq!(e.route_id, 1);
        assert_eq!(e.matched_rule_id, 7);
        assert!(!c.is_empty());
    }

    #[test]
    fn ttl_expiration_and_purge() {
        let mut c = DnsCache::new(10, 60);
        let ip = parse_ip("1.2.3.4").unwrap();
        c.insert(&rec("a", &[ip], 60), 0, 1, 0);
        assert!(c.lookup(&ip, 59).is_some());
        assert!(c.lookup(&ip, 60).is_none());
        assert_eq!(c.purge_expired(60), 1);
        assert!(c.is_empty());
        assert_eq!(c.purge_expired(1000), 0);
    }

    #[test]
    fn rcode_and_empty_ips_are_ignored() {
        let mut c = DnsCache::new(10, 60);
        let mut r = rec("a", &[parse_ip("1.1.1.1").unwrap()], 60);
        r.rcode = 3;
        assert_eq!(c.insert(&r, 0, 1, 0), 0);
        assert!(c.is_empty());
        let empty = rec("a", &[], 60);
        assert_eq!(c.insert(&empty, 0, 1, 0), 0);
    }

    #[test]
    fn lru_eviction_on_overflow() {
        let mut c = DnsCache::new(2, 60);
        let a = parse_ip("1.1.1.1").unwrap();
        let b = parse_ip("2.2.2.2").unwrap();
        let d = parse_ip("3.3.3.3").unwrap();
        c.insert(&rec("a", &[a], 300), 0, 1, 0);
        c.insert(&rec("b", &[b], 300), 1, 1, 0);
        // Обновляем a, чтобы самый старый стал b.
        assert!(c.lookup_mut(&a, 2).is_some());
        c.insert(&rec("d", &[d], 300), 3, 1, 0);
        assert_eq!(c.len(), 2);
        assert_eq!(c.max_entries(), 2);
        assert!(c.lookup(&b, 3).is_none(), "должен быть вытеснен b");
        assert!(c.lookup(&a, 3).is_some());
        assert!(c.lookup(&d, 3).is_some());
    }

    #[test]
    fn ctmark_for_preserves_openwrt_bits_and_sets_bypass() {
        let mut c = DnsCache::new(10, 60);
        let ip = parse_ip("9.9.9.9").unwrap();
        c.insert(&rec("warp", &[ip], 300), 0, ROUTE_ID_WARP, 0);
        let m = c.ctmark_for(&ip, 1, 0x0000_ABCD, 0x0F).unwrap();
        assert_eq!(mark::openwrt_bits(m), 0x0000_ABCD);
        assert_eq!(mark::route_id(m), ROUTE_ID_WARP);
        assert_eq!(mark::tag(m), 0x0F);
        assert!(mark::is_bypass(m));
        assert!(!mark::is_drop(m));
        assert_eq!(
            mark::hiawan_bits(m) & mark::HIAWAN_MARK_MASK,
            mark::hiawan_bits(m)
        );
    }

    #[test]
    fn ctmark_for_unknown_or_expired_ip_is_none() {
        let mut c = DnsCache::new(10, 60);
        let ip = parse_ip("8.8.8.8").unwrap();
        assert!(c.ctmark_for(&ip, 0, 0, 0).is_none());
        c.insert(&rec("x", &[ip], 60), 0, 1, 0);
        assert!(c.ctmark_for(&ip, 60, 0, 0).is_none());
        assert!(c.lookup_mut(&ip, 60).is_none());
    }

    #[test]
    fn defaults_are_sane_for_64mb_router() {
        assert_eq!(DEFAULT_MAX_ENTRIES, 4096);
        assert_eq!(DEFAULT_MIN_TTL, 60);
        let c = DnsCache::new(0, 60);
        assert_eq!(c.max_entries(), 1, "лимит не должен быть нулевым");
    }

    #[test]
    fn desync_mark_is_carried_into_ctmark() {
        let mut c = DnsCache::new(10, 60);
        let ip = parse_ip("9.8.7.6").unwrap();
        assert_eq!(c.insert(&rec("a.example", &[ip], 60), 100, 0, 0), 1);
        c.set_desync(&ip, 100, 0x4000_0000);
        let m = c.ctmark_for(&ip, 100, 0xdead, 3).unwrap();
        assert_ne!(m & 0x4000_0000, 0);
        assert_eq!(m & mark::HIAWAN_OPENWRT_MASK, 0xdead);
    }
}

#[cfg(test)]
mod mapped_tests {
    use super::*;

    #[test]
    fn parses_ipv4_mapped_ipv6_as_ipv4() {
        assert_eq!(parse_ip("::ffff:78.29.1.40"), parse_ip("78.29.1.40"));
        assert_eq!(
            parse_ip("::ffff:192.168.1.1"),
            Some(IpAddr::V4([192, 168, 1, 1]))
        );
        // Обычный IPv6 остаётся IPv6.
        assert!(matches!(parse_ip("2606:4700::1"), Some(IpAddr::V6(_))));
    }
    #[test]
    fn clear_removes_cached_classification() {
        let mut c = DnsCache::new(10, 60);
        let ip = parse_ip("1.2.3.4").unwrap();
        let record = DnsRecord {
            domain: "a.example".into(),
            ips: [ip].to_vec(),
            ttl: 300,
            rcode: 0,
        };
        c.insert(&record, 100, 0, 7);
        assert_eq!(c.len(), 1);
        c.clear();
        assert!(c.is_empty());
        assert!(c.lookup(&ip, 100).is_none());
    }
}
