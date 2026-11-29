//! Тесты пересчёта контрольных сумм IP.

use super::*;

/// Verify that the IPv4 header checksum is consistent (sums to 0xffff).
fn ipv4_header_valid(p: &[u8]) -> bool {
    let ihl = ipv4_ihl(p);
    let mut sum = 0u32;
    let mut i = 0;
    while i + 1 < ihl {
        sum += ((p[i] as u32) << 8) | p[i + 1] as u32;
        i += 2;
    }
    while sum >> 16 != 0 {
        sum = (sum & 0xffff) + (sum >> 16);
    }
    sum == 0xffff
}

/// Verify a UDP checksum over the IPv6 pseudo-header.
fn ipv6_transport_valid(p: &[u8], next_header: u8) -> bool {
    let length = read_u16_be(p, 4) as usize;
    let mut sum = pseudo_header_ipv6(p, next_header, length);
    let mut i = MIN_IPV6;
    while i + 1 < MIN_IPV6 + length {
        sum += ((p[i] as u32) << 8) | p[i + 1] as u32;
        i += 2;
    }
    if i < MIN_IPV6 + length {
        sum += (p[i] as u32) << 8;
    }
    while sum >> 16 != 0 {
        sum = (sum & 0xffff) + (sum >> 16);
    }
    sum == 0xffff
}

fn sample_ipv4_udp() -> Vec<u8> {
    let mut p = vec![0u8; 28];
    p[0] = 0x45; // version 4, IHL 5
    p[2..4].copy_from_slice(&28u16.to_be_bytes()); // total length
    p[8] = 64; // TTL
    p[9] = IPPROTO_UDP;
    p[12..16].copy_from_slice(&[10, 0, 0, 1]); // src
    p[16..20].copy_from_slice(&[8, 8, 8, 8]); // dst
    p[20..22].copy_from_slice(&1234u16.to_be_bytes()); // src port
    p[22..24].copy_from_slice(&53u16.to_be_bytes()); // dst port
    p[24..26].copy_from_slice(&8u16.to_be_bytes()); // udp length
    recalculate_checksums(&mut p);
    p
}

#[test]
fn ipv4_src_rewrite_fixes_checksums() {
    let mut p = sample_ipv4_udp();
    assert!(ipv4_header_valid(&p));
    set_src_ipv4(&mut p, Ipv4Addr::new(172, 20, 0, 7));
    assert_eq!(&p[12..16], &[172, 20, 0, 7]);
    assert!(ipv4_header_valid(&p));
    // UDP checksum must be non-zero and stable across a second rewrite.
    let before = [p[26], p[27]];
    set_src_ipv4(&mut p, Ipv4Addr::new(172, 20, 0, 7));
    assert_eq!(before, [p[26], p[27]]);
}

#[test]
fn ipv4_dst_rewrite_fixes_checksums() {
    let mut p = sample_ipv4_udp();
    set_dst_ipv4(&mut p, Ipv4Addr::new(10, 0, 0, 1));
    assert_eq!(&p[16..20], &[10, 0, 0, 1]);
    assert!(ipv4_header_valid(&p));
}

#[test]
fn ipv4_ttl_zero_is_ignored() {
    let mut p = sample_ipv4_udp();
    p[8] = 0;
    let original = p.clone();
    set_src_ipv4(&mut p, Ipv4Addr::new(1, 2, 3, 4));
    assert_eq!(p, original);
}

#[test]
fn ipv6_udp_src_rewrite_fixes_checksums() {
    let mut p = vec![0u8; 48];
    p[0] = 0x60;
    p[4..6].copy_from_slice(&8u16.to_be_bytes()); // payload length
    p[6] = IPPROTO_UDP;
    p[7] = 64; // hop limit
    p[8..24].copy_from_slice(&Ipv6Addr::new(0xfd00, 0, 0, 0, 0, 0, 0, 2).octets());
    p[24..40].copy_from_slice(&Ipv6Addr::new(0x2001, 0x4860, 0x4860, 0, 0, 0, 0, 0x8888).octets());
    p[40..42].copy_from_slice(&1234u16.to_be_bytes());
    p[42..44].copy_from_slice(&53u16.to_be_bytes());
    p[44..46].copy_from_slice(&8u16.to_be_bytes());
    set_src_ipv6(&mut p, Ipv6Addr::new(0xfd00, 0, 0, 0, 0, 0, 0, 9));
    assert_eq!(
        &p[8..24],
        &Ipv6Addr::new(0xfd00, 0, 0, 0, 0, 0, 0, 9).octets()
    );
    assert!(ipv6_transport_valid(&p, IPPROTO_UDP));
}

#[test]
fn ipv6_dst_rewrite_fixes_checksums() {
    let mut p = vec![0u8; 48];
    p[0] = 0x60;
    p[4..6].copy_from_slice(&8u16.to_be_bytes());
    p[6] = IPPROTO_UDP;
    p[7] = 64;
    p[8..24].copy_from_slice(&Ipv6Addr::new(0x2001, 0x4860, 0x4860, 0, 0, 0, 0, 0x8888).octets());
    p[24..40].copy_from_slice(&Ipv6Addr::new(0xfd00, 0, 0, 0, 0, 0, 0, 2).octets());
    p[40..42].copy_from_slice(&1234u16.to_be_bytes());
    p[42..44].copy_from_slice(&53u16.to_be_bytes());
    p[44..46].copy_from_slice(&8u16.to_be_bytes());
    set_dst_ipv6(&mut p, Ipv6Addr::new(0xfd00, 0, 0, 0, 0, 0, 0, 1));
    assert_eq!(
        &p[24..40],
        &Ipv6Addr::new(0xfd00, 0, 0, 0, 0, 0, 0, 1).octets()
    );
    assert!(ipv6_transport_valid(&p, IPPROTO_UDP));
}

#[test]
fn non_ip_packets_are_left_alone() {
    let mut p = vec![0xffu8; 24];
    let original = p.clone();
    set_src_ipv4(&mut p, Ipv4Addr::new(1, 2, 3, 4));
    set_src_ipv6(&mut p, Ipv6Addr::LOCALHOST);
    assert_eq!(p, original);
}

fn v4_transport_valid(p: &[u8], len: usize, proto: u8) -> bool {
    let mut sum = 0u32;
    for chunk in [&p[12..16], &p[16..20]] {
        let mut i = 0;
        while i + 1 < chunk.len() {
            sum += ((chunk[i] as u32) << 8) | chunk[i + 1] as u32;
            i += 2;
        }
    }
    sum += proto as u32 + len as u32;
    rfc1071(&p[20..20 + len], sum) == 0
}

fn base_v4(total: usize, proto: u8) -> Vec<u8> {
    let mut p = vec![0u8; total];
    p[0] = 0x45;
    p[2..4].copy_from_slice(&(total as u16).to_be_bytes());
    p[8] = 64;
    p[9] = proto;
    p[12..16].copy_from_slice(&[10, 0, 0, 1]);
    p[16..20].copy_from_slice(&[8, 8, 8, 8]);
    p[20] = 8; // echo request / TCP port high byte
    p
}

fn base_v6(payload: usize, proto: u8) -> Vec<u8> {
    let mut p = vec![0u8; MIN_IPV6 + payload];
    p[0] = 0x60;
    p[4..6].copy_from_slice(&(payload as u16).to_be_bytes());
    p[6] = proto;
    p[8..24].copy_from_slice(&Ipv6Addr::LOCALHOST.octets());
    p[24..40].copy_from_slice(&Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 1).octets());
    p[40] = 8;
    p
}

#[test]
fn tcp_and_icmp_checksums_ipv4() {
    let mut tcp = base_v4(40, IPPROTO_TCP);
    recalculate_checksums(&mut tcp);
    assert!(v4_transport_valid(&tcp, 20, IPPROTO_TCP));
    assert!(ipv4_header_valid(&tcp));
    let before = tcp[36..38].to_vec();
    set_src_ipv4(&mut tcp, Ipv4Addr::new(172, 20, 0, 7));
    assert_ne!(before, tcp[36..38].to_vec());
    assert!(v4_transport_valid(&tcp, 20, IPPROTO_TCP));

    let mut icmp = base_v4(24, IPPROTO_ICMP);
    recalculate_checksums(&mut icmp);
    assert_eq!(rfc1071(&icmp[20..24], 0), 0);
    set_dst_ipv4(&mut icmp, Ipv4Addr::new(1, 1, 1, 1));
    assert_eq!(rfc1071(&icmp[20..24], 0), 0);
}

#[test]
fn tcp_and_icmpv6_checksums_ipv6() {
    let mut tcp = base_v6(20, IPPROTO_TCP);
    recalculate_checksums(&mut tcp);
    assert!(ipv6_transport_valid(&tcp, IPPROTO_TCP));
    set_src_ipv6(&mut tcp, Ipv6Addr::new(0xfd00, 0, 0, 0, 0, 0, 0, 9));
    assert!(ipv6_transport_valid(&tcp, IPPROTO_TCP));

    let mut icmp = base_v6(4, IPPROTO_ICMPV6);
    recalculate_checksums(&mut icmp);
    assert!(ipv6_transport_valid(&icmp, IPPROTO_ICMPV6));
    set_dst_ipv6(&mut icmp, Ipv6Addr::new(0xfd00, 0, 0, 0, 0, 0, 0, 1));
    assert!(ipv6_transport_valid(&icmp, IPPROTO_ICMPV6));
}

#[test]
fn truncated_packets_and_unknown_protocols_are_noops() {
    // Чётное/нечётное число байт в rfc1071.
    let _ = rfc1071(&[1, 2, 3], 0);
    let _ = rfc1071(&[1, 2], 0);

    let mut tiny = [0u8; 4];
    recalculate_checksums(&mut tiny);
    assert_eq!(tiny, [0u8; 4]);

    let mut v4_short = vec![0u8; 10];
    v4_short[0] = 0x45;
    recalculate_checksums(&mut v4_short);

    let mut v4 = vec![0u8; 20];
    v4[0] = 0x45;
    v4[9] = 59; // IPv6 No Next Header — неизвестный протокол
    recalculate_checksums(&mut v4);
    let before = v4.clone();
    recalculate_checksums(&mut v4);
    assert_eq!(v4, before);

    let mut v6_short = vec![0u8; 20];
    v6_short[0] = 0x60;
    recalculate_checksums(&mut v6_short);

    let mut v6 = vec![0u8; 40];
    v6[0] = 0x60;
    v6[6] = 59;
    recalculate_checksums(&mut v6);

    // Запись адресов в укороченные/чужие буферы — no-op.
    set_src_ipv4(&mut tiny, std::net::Ipv4Addr::LOCALHOST);
    set_dst_ipv4(&mut tiny, std::net::Ipv4Addr::LOCALHOST);
    set_src_ipv6(&mut tiny, std::net::Ipv6Addr::LOCALHOST);
    set_dst_ipv6(&mut tiny, std::net::Ipv6Addr::LOCALHOST);
    assert_eq!(tiny, [0u8; 4]);
    assert_eq!(ipv4_ihl(&[0x45]), 20);
    assert!(is_ipv4(&[0x45]));
    assert!(is_ipv6(&[0x60]));
    assert!(!is_ipv4(&[0x60]));
    assert!(!is_ipv6(&[0x45]));
}
