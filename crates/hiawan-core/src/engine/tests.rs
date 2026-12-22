//! Unit-тесты `engine` (§25).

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
fn cache_miss_uses_policy_default_and_never_touches_foreign_bits() {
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
    // При отсутствии DNS-кэша (локальный dnsmasq) работает default из спеки.
    assert_eq!(mark::route_id(m), ROUTE_ID_WARP);
    assert_eq!(mark::openwrt_bits(m), 0x0000_BEEF);
    assert!(mark::is_bypass(m));
    assert!(!mark::is_drop(m));
}

#[test]
fn cache_miss_honours_direct_policy_default() {
    let mut e = SteerEngine::new();
    e.set_policy(RoutePolicy::new(DEFAULT_ROUTE_WAN));
    let a = e.handle(EngineEvent::PacketCaptured {
        ct_id: 1,
        tuple: tuple([9, 9, 9, 9]),
        packet_num: 4,
        payload: &[],
        current_ctmark: 0,
        now_ms: 500,
    });
    let m = match a[0] {
        EngineAction::SetCtVerdict { new_ctmark, .. } => new_ctmark,
        _ => panic!("ожидался verdict"),
    };
    assert_eq!(mark::route_id(m), DEFAULT_ROUTE_WAN);
}

#[test]
fn direct_network_beats_tunnel_default_on_cache_miss() {
    let mut e = SteerEngine::new();
    let mut policy = RoutePolicy::new(ROUTE_ID_WARP);
    policy.set_direct_networks(vec![Cidr::new_v4([10, 0, 0, 0], 8)]);
    e.set_policy(policy);
    let a = e.handle(EngineEvent::PacketCaptured {
        ct_id: 1,
        tuple: tuple([10, 1, 2, 3]),
        packet_num: 5,
        payload: &[],
        current_ctmark: 0,
        now_ms: 500,
    });
    let m = match a[0] {
        EngineAction::SetCtVerdict { new_ctmark, .. } => new_ctmark,
        _ => panic!("ожидался verdict"),
    };
    assert_eq!(mark::route_id(m), DEFAULT_ROUTE_WAN);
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

#[test]
fn route_hint_uses_dns_cache_and_policy() {
    let mut e = SteerEngine::new();
    let ip = IpAddr::V4([203, 0, 113, 5]);
    let ips = [ip];
    e.handle(EngineEvent::DnsResolved {
        domain: "cache.example",
        ips: &ips,
        ttl_sec: 300,
        now_ms: 100_000,
    });
    let hint = e.route_hint("203.0.113.5");
    assert_eq!(hint.cached_domain.as_deref(), Some("cache.example"));
    assert_eq!(hint.route_id, 1);

    let mut policy = RoutePolicy::new(1);
    policy.add_domain("youtube.com", 0);
    policy.add_desync_domain("youtube.com", 0x4000_0000);
    e.set_policy(policy);
    let hint = e.route_hint("www.youtube.com");
    assert_eq!(hint.route_id, 0);
    assert_eq!(hint.desync_mark, 0x4000_0000);
    assert!(hint.zapret2_desync());
    assert!(hint.cached_domain.is_none());

    let hint = e.route_hint("127.0.0.1");
    assert_eq!(hint.route_id, 0);
    let hint = e.route_hint("unknown.example");
    assert_eq!(hint.route_id, 1);
}

#[test]
fn set_policy_invalidates_cache_only_on_change() {
    use crate::dns_cache::{IpAddr, ROUTE_ID_WARP};
    use crate::route_policy::RoutePolicy;
    let mut e = SteerEngine::new();
    let ip = IpAddr::V4([1, 2, 3, 4]);
    e.handle(EngineEvent::DnsResolved {
        domain: "a.example",
        ips: &[ip],
        ttl_sec: 300,
        now_ms: 1000,
    });
    assert_eq!(e.cache_len(), 1);
    let same = RoutePolicy::new(ROUTE_ID_WARP);
    e.set_policy(same);
    assert_eq!(e.cache_len(), 1);
    let changed = RoutePolicy::new(2);
    e.set_policy(changed);
    assert_eq!(e.cache_len(), 0);
    assert_eq!(e.route_hint("a.example").route_id, 2);
}

#[test]
fn ephemeral_flows_are_filtered_out() {
    let mut t = FiveTuple {
        src_ip: [0; 16],
        dst_ip: [0; 16],
        src_port: 12345,
        dst_port: 443,
        l4_proto: 6,
        l3_family: 2,
    };
    assert!(!is_ephemeral_flow(&t));
    t.dst_port = 1900;
    t.l4_proto = 17;
    assert!(is_ephemeral_flow(&t));
    t.dst_port = 443;
    t.dst_ip = [224, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0];
    assert!(is_ephemeral_flow(&t));
    t.dst_ip = [0; 16];
    t.l4_proto = 2;
    assert!(is_ephemeral_flow(&t));
    t.l4_proto = 6;
    t.src_port = 0;
    t.dst_port = 0;
    assert!(is_ephemeral_flow(&t));
}
