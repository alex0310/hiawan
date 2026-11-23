//! Детерминированный конечный автомат `SteerEngine` (§25, Sans-I/O).
//! Ни одного syscalls: на входе события, на выходе команды. Всё виртуальное
//! время приходит в `now_ms`, поэтому сценарные тесты воспроизводимы на хосте.

use crate::dns_cache::{DnsCache, DnsRecord, IpAddr, ROUTE_ID_WARP};
use crate::dpi;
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
        self.policy = policy;
    }

    pub fn counters(&self) -> EngineCounters {
        self.counters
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
                                    DEFAULT_ROUTE_WAN,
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
mod tests {
    use super::*;
    use crate::route_policy::Cidr;

    fn tuple(dst: [u8; 4]) -> FiveTuple {
        let mut t = FiveTuple {
            src_ip: [0; 16],
            dst_ip: [0; 16],
            src_port: 12345,
            dst_port: 443,
            l4_proto: 6,
            l3_family: 2,
        };
        t.dst_ip[..4].copy_from_slice(&dst);
        t
    }

    fn hello(host: &[u8]) -> Vec<u8> {
        // Минимальный корректный ClientHello из dpi::tests (дублируем компактно).
        let mut ext = Vec::new();
        let ext_len = (5 + host.len()) as u16;
        ext.extend_from_slice(&0u16.to_be_bytes());
        ext.extend_from_slice(&ext_len.to_be_bytes());
        ext.extend_from_slice(&(3 + host.len() as u16).to_be_bytes());
        ext.push(0);
        ext.extend_from_slice(&(host.len() as u16).to_be_bytes());
        ext.extend_from_slice(host);
        let body_len = 2 + 32 + 1 + 2 + 2 + 1 + 1 + 2 + ext.len();
        let mut hs = vec![
            0x01,
            (body_len >> 16) as u8,
            (body_len >> 8) as u8,
            body_len as u8,
        ];
        hs.extend_from_slice(&[0x03, 0x03]);
        hs.extend_from_slice(&[0u8; 32]);
        hs.push(0);
        hs.extend_from_slice(&2u16.to_be_bytes());
        hs.extend_from_slice(&[0x13, 0x01]);
        hs.push(1);
        hs.push(0);
        hs.extend_from_slice(&(ext.len() as u16).to_be_bytes());
        hs.extend_from_slice(&ext);
        let mut rec = vec![0x16, 0x03, 0x01];
        rec.extend_from_slice(&(hs.len() as u16).to_be_bytes());
        rec.extend_from_slice(&hs);
        rec
    }

    #[test]
    fn five_tuple_dst_addr() {
        assert_eq!(tuple([1, 2, 3, 4]).dst_addr(), IpAddr::V4([1, 2, 3, 4]));
        let mut t = tuple([1, 2, 3, 4]);
        t.l3_family = 10;
        let mut expected = [0u8; 16];
        expected[..4].copy_from_slice(&[1, 2, 3, 4]);
        assert_eq!(t.dst_addr(), IpAddr::V6(expected));
    }

    #[test]
    fn dns_resolved_uses_configured_route_policy() {
        let mut e = SteerEngine::new();
        let mut policy = RoutePolicy::new(0);
        policy.add_domain("vpn.example", 2);
        e.set_policy(policy);
        let ip = IpAddr::V4([203, 0, 113, 5]);
        e.handle(EngineEvent::DnsResolved {
            domain: "host.vpn.example",
            ips: &[ip],
            ttl_sec: 60,
            now_ms: 1_000,
        });
        let actions = e.handle(EngineEvent::PacketCaptured {
            ct_id: 7,
            tuple: tuple([203, 0, 113, 5]),
            packet_num: 1,
            payload: &[],
            current_ctmark: 0,
            now_ms: 1_100,
        });
        let mark = match actions.first() {
            Some(EngineAction::SetCtVerdict { new_ctmark, .. }) => *new_ctmark,
            other => panic!("unexpected action: {other:?}"),
        };
        assert_eq!(mark::route_id(mark), 2);
        assert!(mark::is_bypass(mark));
    }

    #[test]
    fn excluded_network_overrides_dns_route() {
        let mut e = SteerEngine::new();
        let mut policy = RoutePolicy::new(0);
        policy.add_domain("vpn.example", 2);
        policy.set_direct_networks(Vec::from([Cidr::new_v4([203, 0, 113, 0], 24)]));
        e.set_policy(policy);

        let tunnel_ip = IpAddr::V4([198, 51, 100, 5]);
        let direct_ip = IpAddr::V4([203, 0, 113, 5]);
        e.handle(EngineEvent::DnsResolved {
            domain: "vpn.example",
            ips: &[tunnel_ip, direct_ip],
            ttl_sec: 60,
            now_ms: 1_000,
        });
        for (dst, expected) in [([198, 51, 100, 5], 2u8), ([203, 0, 113, 5], 0)] {
            let actions = e.handle(EngineEvent::PacketCaptured {
                ct_id: 7,
                tuple: tuple(dst),
                packet_num: 1,
                payload: &[],
                current_ctmark: 0,
                now_ms: 1_100,
            });
            let mark = match actions.first() {
                Some(EngineAction::SetCtVerdict { new_ctmark, .. }) => *new_ctmark,
                other => panic!("unexpected action: {other:?}"),
            };
            assert_eq!(mark::route_id(mark), expected);
        }
    }

    #[test]
    fn deterministic_scenario_dns_syn_hello_ttl() {
        let mut e = SteerEngine::new();
        let ip = IpAddr::V4([9, 9, 9, 9]);
        // 1. DNS-ответ.
        let a = e.handle(EngineEvent::DnsResolved {
            domain: "warp.example",
            ips: &[ip],
            ttl_sec: 60,
            now_ms: 1_000,
        });
        assert_eq!(a.len(), 1);
        assert_eq!(
            a[0],
            EngineAction::ScheduleTimer {
                timer_id: TimerId::CachePurge,
                delay_ms: 61_000
            }
        );
        assert_eq!(e.cache_len(), 1);

        // 2. TCP SYN (пустой payload) — verdict по DNS-кэшу.
        let a = e.handle(EngineEvent::PacketCaptured {
            ct_id: 7,
            tuple: tuple([9, 9, 9, 9]),
            packet_num: 1,
            payload: &[],
            current_ctmark: 0x0000_ABCD,
            now_ms: 1_100,
        });
        let m = match a[0] {
            EngineAction::SetCtVerdict { new_ctmark, .. } => new_ctmark,
            _ => panic!("ожидался verdict"),
        };
        assert_eq!(mark::openwrt_bits(m), 0x0000_ABCD);
        assert_eq!(mark::route_id(m), 1);
        assert!(mark::is_bypass(m));

        // 3. TLS ClientHello — DPI-hit, тег 0x0A.
        let h = hello(b"example.com");
        let a = e.handle(EngineEvent::PacketCaptured {
            ct_id: 7,
            tuple: tuple([9, 9, 9, 9]),
            packet_num: 2,
            payload: &h,
            current_ctmark: m,
            now_ms: 1_200,
        });
        let m2 = match a[0] {
            EngineAction::SetCtVerdict { new_ctmark, .. } => new_ctmark,
            _ => panic!("ожидался verdict"),
        };
        assert_eq!(mark::tag(m2), 0x0A);
        assert_eq!(mark::openwrt_bits(m2), 0x0000_ABCD);
        assert_eq!(e.counters().dpi_hits, 1);
        assert_eq!(e.counters().verdicts, 2);
        assert_eq!(e.now_ms(), 1_200);

        // 4. Метрики.
        let a = e.handle(EngineEvent::MetricsScrapeRequested);
        let body = match &a[0] {
            EngineAction::SendHttpMetricsResponse { body } => {
                String::from_utf8_lossy(body).into_owned()
            }
            _ => panic!("ожидались метрики"),
        };
        assert!(body.contains("hiawan_verdicts_total 2"));

        // 5. Продвигаем время на ttl+1 и проверяем истечение кэша.
        let a = e.handle(EngineEvent::TimerExpired {
            timer_id: TimerId::CachePurge,
            now_ms: 1_000 + 61_000,
        });
        assert!(a.is_empty());
        assert_eq!(e.cache_len(), 0);
        assert_eq!(e.counters().timers, 1);
    }

    #[test]
    fn coexistence_conflict_forces_wan_bypass_and_sets_metric() {
        let mut e = SteerEngine::new();
        e.set_coexistence_conflict(true);
        let a = e.handle(EngineEvent::PacketCaptured {
            ct_id: 1,
            tuple: tuple([8, 8, 4, 4]),
            packet_num: 1,
            payload: &hello(b"example.com"),
            current_ctmark: 0x0000_BEEF,
            now_ms: 1,
        });
        let m = match a[0] {
            EngineAction::SetCtVerdict { new_ctmark, .. } => new_ctmark,
            _ => panic!("ожидался verdict"),
        };
        assert_eq!(mark::route_id(m), DEFAULT_ROUTE_WAN);
        assert!(mark::is_bypass(m));
        assert_eq!(mark::openwrt_bits(m), 0x0000_BEEF);
        let body = match e.handle(EngineEvent::MetricsScrapeRequested).remove(0) {
            EngineAction::SendHttpMetricsResponse { body } => String::from_utf8(body).unwrap(),
            _ => panic!("metrics"),
        };
        assert!(body.contains("hiawan_coexistence_conflict 1"));
    }

    #[test]
    fn cache_miss_falls_back_to_wan_and_never_touches_foreign_bits() {
        let mut e = SteerEngine::new();
        let a = e.handle(EngineEvent::PacketCaptured {
            ct_id: 1,
            tuple: tuple([8, 8, 8, 8]),
            packet_num: 3,
            payload: &[],
            current_ctmark: 0x0000_BEEF,
            now_ms: 500,
        });
        let m = match a[0] {
            EngineAction::SetCtVerdict { new_ctmark, .. } => new_ctmark,
            _ => panic!("ожидался verdict"),
        };
        assert_eq!(mark::route_id(m), DEFAULT_ROUTE_WAN);
        assert_eq!(mark::openwrt_bits(m), 0x0000_BEEF);
        assert!(mark::is_bypass(m));
        assert!(!mark::is_drop(m));
    }

    #[test]
    fn default_engine_is_empty() {
        let e = SteerEngine::default();
        assert_eq!(e.counters(), EngineCounters::default());
        assert_eq!(e.cache_len(), 0);
        assert_eq!(e.now_ms(), 0);
        assert_eq!(DEFAULT_ROUTE_WAN, 0);
    }

    #[test]
    fn malformed_payload_does_not_panic() {
        let mut e = SteerEngine::new();
        for n in 0..40 {
            let payload = vec![0xffu8; n];
            let _ = e.handle(EngineEvent::PacketCaptured {
                ct_id: 1,
                tuple: tuple([1, 1, 1, 1]),
                packet_num: (n % 256) as u8,
                payload: &payload,
                current_ctmark: 0,
                now_ms: n as u64,
            });
        }
        assert_eq!(e.counters().packet_events, 40);
    }
}
