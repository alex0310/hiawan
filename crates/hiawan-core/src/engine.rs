//! Детерминированный конечный автомат `SteerEngine` (§25, Sans-I/O).
//! Ни одного syscalls: на входе события, на выходе команды. Всё виртуальное
//! время приходит в `now_ms`, поэтому сценарные тесты воспроизводимы на хосте.

use crate::dns_cache::{parse_ip, DnsCache, DnsRecord, IpAddr, ROUTE_ID_WARP};
use crate::dpi;
use crate::explain::RouteHint;
use crate::mark;
use crate::route_policy::RoutePolicy;
use alloc::collections::BTreeMap;
use alloc::format;
use alloc::string::String;
use alloc::vec::Vec;

pub const DEFAULT_ROUTE_WAN: u8 = 0;
pub const DEFAULT_MAX_CACHE: usize = 4096;
pub const DEFAULT_MIN_TTL: u64 = 60;

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub struct FiveTuple {
    pub src_ip: [u8; 16],
    pub dst_ip: [u8; 16],
    pub src_port: u16,
    pub dst_port: u16,
    pub l4_proto: u8,
    pub l3_family: u8,
}

impl FiveTuple {
    pub fn dst_addr(&self) -> IpAddr {
        if self.l3_family == 2 {
            IpAddr::V4([
                self.dst_ip[0],
                self.dst_ip[1],
                self.dst_ip[2],
                self.dst_ip[3],
            ])
        } else {
            IpAddr::V6(self.dst_ip)
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum TimerId {
    CachePurge,
    Handshake(u32),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EngineEvent<'a> {
    PacketCaptured {
        ct_id: u32,
        tuple: FiveTuple,
        packet_num: u8,
        payload: &'a [u8],
        current_ctmark: u32,
        now_ms: u64,
    },
    DnsResolved {
        domain: &'a str,
        ips: &'a [IpAddr],
        ttl_sec: u32,
        now_ms: u64,
    },
    TimerExpired {
        timer_id: TimerId,
        now_ms: u64,
    },
    MetricsScrapeRequested,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum EngineAction {
    SetCtVerdict {
        ct_id: u32,
        tuple: FiveTuple,
        new_ctmark: u32,
    },
    ScheduleTimer {
        timer_id: TimerId,
        delay_ms: u64,
    },
    SendHttpMetricsResponse {
        body: Vec<u8>,
    },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct EngineCounters {
    pub packet_events: u64,
    pub dpi_hits: u64,
    pub verdicts: u64,
    pub dns_updates: u64,
    pub timers: u64,
    pub coexistence_conflict: u64,
}

#[derive(Debug, Clone)]
pub struct SteerEngine {
    cache: DnsCache,
    timers: BTreeMap<TimerId, u64>,
    counters: EngineCounters,
    policy: RoutePolicy,
    now_ms: u64,
}

impl SteerEngine {
    pub fn new() -> SteerEngine {
        SteerEngine {
            cache: DnsCache::new(DEFAULT_MAX_CACHE, DEFAULT_MIN_TTL),
            timers: BTreeMap::new(),
            counters: EngineCounters::default(),
            policy: RoutePolicy::new(ROUTE_ID_WARP),
            now_ms: 0,
        }
    }

    /// Заменить политику домен→route_id (вызывается после успешного apply).
    pub fn set_policy(&mut self, policy: RoutePolicy) {
        if self.policy != policy {
            // Кэш классифицировал IP по прежней политике и имеет приоритет
            // над default-маршрутом при verdict: без сброса смена `all`
            // действует только после истечения TTL записей.
            self.cache.clear();
        }
        self.policy = policy;
    }

    pub fn counters(&self) -> EngineCounters {
        self.counters
    }

    /// Подсказка для `explain`: маршрут из DNS-кэша/политики без мутации.
    pub fn route_hint(&self, query: &str) -> RouteHint {
        if let Some(ip) = parse_ip(query) {
            if let Some(entry) = self.cache.lookup(&ip, self.now_ms / 1000) {
                return RouteHint {
                    route_id: entry.route_id,
                    desync_mark: entry.desync_mark,
                    cached_domain: Some(entry.domain.clone()),
                };
            }
            if let Some(route_id) = self.policy.route_id_for_addr(&ip) {
                return RouteHint {
                    route_id,
                    desync_mark: 0,
                    cached_domain: None,
                };
            }
            return RouteHint {
                route_id: self.policy.default_route_id(),
                desync_mark: 0,
                cached_domain: None,
            };
        }
        RouteHint {
            route_id: self.policy.route_id_for(query),
            desync_mark: self.policy.desync_for(query).unwrap_or(0),
            cached_domain: None,
        }
    }

    pub fn cache_len(&self) -> usize {
        self.cache.len()
    }

    pub fn now_ms(&self) -> u64 {
        self.now_ms
    }

    /// Обработать одно событие и вернуть список команд.
    pub fn set_coexistence_conflict(&mut self, conflict: bool) {
        self.counters.coexistence_conflict = if conflict { 1 } else { 0 };
    }

    pub fn coexistence_conflict(&self) -> bool {
        self.counters.coexistence_conflict != 0
    }

    /// Обработать одно событие и вернуть список команд.
    pub fn handle(&mut self, event: EngineEvent<'_>) -> Vec<EngineAction> {
        let mut actions = Vec::new();
        match event {
            EngineEvent::DnsResolved {
                domain,
                ips,
                ttl_sec,
                now_ms,
            } => {
                self.now_ms = now_ms;
                let rec = DnsRecord {
                    domain: String::from(domain),
                    ips: ips.to_vec(),
                    ttl: ttl_sec,
                    rcode: 0,
                };
                let route_id = self.policy.route_id_for(domain);
                let added = self.cache.insert(&rec, now_ms / 1000, route_id, 0);
                if let Some(desync) = self.policy.desync_for(domain) {
                    for ip in &rec.ips {
                        self.cache.set_desync(ip, now_ms / 1000, desync);
                    }
                }
                self.counters.dns_updates += added as u64;
                let delay = (ttl_sec as u64 + 1) * 1000;
                self.timers.insert(TimerId::CachePurge, now_ms + delay);
                actions.push(EngineAction::ScheduleTimer {
                    timer_id: TimerId::CachePurge,
                    delay_ms: delay,
                });
            }
            EngineEvent::PacketCaptured {
                ct_id,
                tuple,
                packet_num,
                payload,
                current_ctmark,
                now_ms,
            } => {
                self.now_ms = now_ms;
                self.counters.packet_events += 1;
                if self.coexistence_conflict() {
                    let new_ctmark =
                        mark::apply_mark(current_ctmark, DEFAULT_ROUTE_WAN, 0, true, false);
                    self.counters.verdicts += 1;
                    actions.push(EngineAction::SetCtVerdict {
                        ct_id,
                        tuple,
                        new_ctmark,
                    });
                } else {
                    let tag = match dpi::parse_tls_client_hello(payload) {
                        Some(info) if info.sni.is_some() => {
                            self.counters.dpi_hits += 1;
                            0x0A
                        }
                        Some(_) => 0x01,
                        None => packet_num & 0x3f,
                    };
                    let now_sec = now_ms / 1000;
                    let new_ctmark = match self.policy.route_id_for_addr(&tuple.dst_addr()) {
                        // exclude_tunnel_networks: сеть-исключение всегда идёт в WAN,
                        // даже если DNS-кэш классифицировал её как туннельную.
                        Some(route) => mark::apply_mark(current_ctmark, route, tag, true, false),
                        None => {
                            match self.cache.ctmark_for(
                                &tuple.dst_addr(),
                                now_sec,
                                current_ctmark,
                                tag,
                            ) {
                                Some(m) => m,
                                None => mark::apply_mark(
                                    current_ctmark,
                                    // Нет записи в DNS-кэше (например, локальный
                                    // dnsmasq отвечает минуя hiawan) — используем
                                    // default политики из спеки. “Всё через WARP”
                                    // задаётся именно здесь; явные сети-исключения
                                    // уже отработаны в route_id_for_addr выше.
                                    self.policy.default_route_id(),
                                    tag,
                                    true,
                                    false,
                                ),
                            }
                        }
                    };
                    self.counters.verdicts += 1;
                    actions.push(EngineAction::SetCtVerdict {
                        ct_id,
                        tuple,
                        new_ctmark,
                    });
                }
            }
            EngineEvent::TimerExpired { timer_id, now_ms } => {
                self.now_ms = now_ms;
                self.counters.timers += 1;
                self.timers.remove(&timer_id);
                if timer_id == TimerId::CachePurge {
                    self.cache.purge_expired(now_ms / 1000);
                }
            }
            EngineEvent::MetricsScrapeRequested => {
                let c = self.counters;
                let body = format!(
                    "# TYPE hiawan_verdicts_total counter\nhiawan_verdicts_total {}\n# TYPE hiawan_dpi_hits_total counter\nhiawan_dpi_hits_total {}\n# TYPE hiawan_dns_cache_entries gauge\nhiawan_dns_cache_entries {}\n# TYPE hiawan_coexistence_conflict gauge\nhiawan_coexistence_conflict {}\n",
                    c.verdicts,
                    c.dpi_hits,
                    self.cache.len(),
                    c.coexistence_conflict
                );
                actions.push(EngineAction::SendHttpMetricsResponse {
                    body: body.into_bytes(),
                });
            }
        }
        actions
    }
}

impl Default for SteerEngine {
    fn default() -> SteerEngine {
        SteerEngine::new()
    }
}

#[cfg(test)]
mod tests;

/// Короткоживущие broadcast/multicast/не-TCP-UDP потоки (SSDP 1900, DHCP/DHCPv6,
/// mDNS, IGMP) не имеют стабильной conntrack-записи: к моменту ответа из
/// userspace `nf_ct_find` возвращает -ENOENT. Им не нужен verdict — пакет
/// проходит по flags bypass в nft, а spam в журнал уходит только из-за этой гонки.
pub fn is_ephemeral_flow(t: &FiveTuple) -> bool {
    if t.l4_proto != 6 && t.l4_proto != 17 {
        return true;
    }
    if t.src_port == 0 && t.dst_port == 0 {
        return true;
    }
    if t.l3_family == 2 {
        let d = t.dst_addr();
        if let IpAddr::V4(v4) = d {
            if v4[0] >= 224 || v4 == [255, 255, 255, 255] {
                return true;
            }
        }
        matches!(t.dst_port, 67 | 68 | 1900 | 5353 | 5355)
    } else if let IpAddr::V6(v6) = t.dst_addr() {
        if v6[0] == 0xff {
            return true;
        }
        matches!(t.dst_port, 546 | 547 | 1900 | 5353 | 5355)
    } else {
        true
    }
}
