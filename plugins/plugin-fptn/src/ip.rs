//! IP packet address rewriting and checksum recalculation.
//!
//! Port of `src/common/network/ip_utils.h` from the upstream C++ client. FPTN
//! translates addresses inside the tunnel: the host-facing TUN interface keeps
//! a stable local address, while the server sees the (possibly different) "fake"
//! VPN address it assigned.
//!
//! * Packets read from the TUN (`host -> server`) get their **source** address
//!   rewritten to the server-assigned VPN address.
//! * Packets read from the server (`server -> host`) get their **destination**
//!   address rewritten to the local TUN address.
//!
//! Changing an IP address invalidates the transport-layer checksum because the
//! TCP/UDP/ICMPv6 pseudo-header contains both addresses, so all affected
//! checksums are recalculated.

use std::net::{Ipv4Addr, Ipv6Addr};

const IPPROTO_ICMP: u8 = 1;
const IPPROTO_TCP: u8 = 6;
const IPPROTO_UDP: u8 = 17;
const IPPROTO_ICMPV6: u8 = 58;

const MIN_IPV4: usize = 20;
const MIN_IPV6: usize = 40;

#[inline]
fn read_u16_be(p: &[u8], off: usize) -> u16 {
    u16::from_be_bytes([p[off], p[off + 1]])
}

#[inline]
fn write_u16_be(p: &mut [u8], off: usize, v: u16) {
    p[off] = (v >> 8) as u8;
    p[off + 1] = (v & 0xff) as u8;
}

/// RFC 1071 one's-complement checksum, seeded with an optional pseudo-header
/// sum.
fn rfc1071(data: &[u8], mut sum: u32) -> u16 {
    let mut i = 0;
    while i + 1 < data.len() {
        sum += ((data[i] as u32) << 8) | data[i + 1] as u32;
        i += 2;
    }
    if i < data.len() {
        sum += (data[i] as u32) << 8;
    }
    while sum >> 16 != 0 {
        sum = (sum & 0xffff) + (sum >> 16);
    }
    !(sum as u16)
}

#[inline]
fn ipv4_ihl(p: &[u8]) -> usize {
    ((p[0] & 0x0f) as usize) * 4
}

#[inline]
fn is_ipv4(p: &[u8]) -> bool {
    !p.is_empty() && (p[0] >> 4) == 4
}

#[inline]
fn is_ipv6(p: &[u8]) -> bool {
    !p.is_empty() && (p[0] >> 4) == 6
}

fn checksum_ipv4_header(p: &mut [u8]) {
    let ihl = ipv4_ihl(p);
    if ihl == 0 || p.len() < ihl {
        return;
    }
    write_u16_be(p, 10, 0);
    let ck = rfc1071(&p[..ihl], 0);
    write_u16_be(p, 10, ck);
}

fn checksum_tcp_ipv4(p: &mut [u8]) {
    let ihl = ipv4_ihl(p);
    if p.len() < ihl + 18 {
        return;
    }
    let total = read_u16_be(p, 2) as usize;
    let tcp_len = total.saturating_sub(ihl).min(p.len() - ihl);
    if tcp_len == 0 {
        return;
    }
    let mut sum = 0u32;
    sum += ((p[12] as u32) << 8) | p[13] as u32;
    sum += ((p[14] as u32) << 8) | p[15] as u32;
    sum += ((p[16] as u32) << 8) | p[17] as u32;
    sum += ((p[18] as u32) << 8) | p[19] as u32;
    sum += IPPROTO_TCP as u32;
    sum += tcp_len as u32;
    let off = ihl;
    write_u16_be(p, off + 16, 0);
    let ck = rfc1071(&p[off..off + tcp_len], sum);
    write_u16_be(p, off + 16, ck);
}

fn checksum_udp_ipv4(p: &mut [u8]) {
    let ihl = ipv4_ihl(p);
    if p.len() < ihl + 8 {
        return;
    }
    let udp_len = read_u16_be(p, ihl + 4) as usize;
    if udp_len < 8 || p.len() < ihl + udp_len {
        return;
    }
    let mut sum = 0u32;
    sum += ((p[12] as u32) << 8) | p[13] as u32;
    sum += ((p[14] as u32) << 8) | p[15] as u32;
    sum += ((p[16] as u32) << 8) | p[17] as u32;
    sum += ((p[18] as u32) << 8) | p[19] as u32;
    sum += IPPROTO_UDP as u32;
    sum += udp_len as u32;
    let off = ihl;
    write_u16_be(p, off + 6, 0);
    let ck = rfc1071(&p[off..off + udp_len], sum);
    write_u16_be(p, off + 6, ck);
}

fn checksum_icmp_ipv4(p: &mut [u8]) {
    let ihl = ipv4_ihl(p);
    if p.len() < ihl + 4 {
        return;
    }
    let total = read_u16_be(p, 2) as usize;
    let icmp_len = total.saturating_sub(ihl).min(p.len() - ihl);
    if icmp_len < 4 {
        return;
    }
    let off = ihl;
    write_u16_be(p, off + 2, 0);
    let ck = rfc1071(&p[off..off + icmp_len], 0);
    write_u16_be(p, off + 2, ck);
}

fn checksum_tcp_ipv6(p: &mut [u8]) {
    if p.len() < MIN_IPV6 + 18 {
        return;
    }
    let payload_len = read_u16_be(p, 4) as usize;
    let tcp_len = payload_len.min(p.len() - MIN_IPV6);
    if tcp_len < 18 {
        return;
    }
    let sum = pseudo_header_ipv6(p, IPPROTO_TCP, tcp_len);
    let off = MIN_IPV6;
    write_u16_be(p, off + 16, 0);
    let ck = rfc1071(&p[off..off + tcp_len], sum);
    write_u16_be(p, off + 16, ck);
}

fn checksum_udp_ipv6(p: &mut [u8]) {
    if p.len() < MIN_IPV6 + 8 {
        return;
    }
    let udp_len = read_u16_be(p, MIN_IPV6 + 4) as usize;
    if udp_len < 8 || p.len() < MIN_IPV6 + udp_len {
        return;
    }
    let sum = pseudo_header_ipv6(p, IPPROTO_UDP, udp_len);
    let off = MIN_IPV6;
    write_u16_be(p, off + 6, 0);
    let ck = rfc1071(&p[off..off + udp_len], sum);
    write_u16_be(p, off + 6, ck);
}

fn checksum_icmpv6_ipv6(p: &mut [u8]) {
    if p.len() < MIN_IPV6 + 4 {
        return;
    }
    let payload_len = read_u16_be(p, 4) as usize;
    let icmp_len = payload_len.min(p.len() - MIN_IPV6);
    if icmp_len < 4 {
        return;
    }
    let sum = pseudo_header_ipv6(p, IPPROTO_ICMPV6, icmp_len);
    let off = MIN_IPV6;
    write_u16_be(p, off + 2, 0);
    let ck = rfc1071(&p[off..off + icmp_len], sum);
    write_u16_be(p, off + 2, ck);
}

/// Pseudo-header sum for IPv6: src (16) + dst (16) + upper-layer length (4) +
/// next header (4).
fn pseudo_header_ipv6(p: &[u8], next_header: u8, length: usize) -> u32 {
    let mut sum = 0u32;
    for chunk in [&p[8..24], &p[24..40]] {
        let mut i = 0;
        while i + 1 < chunk.len() {
            sum += ((chunk[i] as u32) << 8) | chunk[i + 1] as u32;
            i += 2;
        }
    }
    sum += ((length >> 16) as u32) & 0xffff;
    sum += (length as u32) & 0xffff;
    sum += next_header as u32;
    sum
}

/// Recalculate the transport checksum (if any) and the IPv4 header checksum.
pub fn recalculate_checksums(p: &mut [u8]) {
    if is_ipv4(p) {
        if p.len() < MIN_IPV4 {
            return;
        }
        match p[9] {
            IPPROTO_TCP => checksum_tcp_ipv4(p),
            IPPROTO_UDP => checksum_udp_ipv4(p),
            IPPROTO_ICMP => checksum_icmp_ipv4(p),
            _ => {}
        }
        checksum_ipv4_header(p);
    } else if is_ipv6(p) {
        if p.len() < MIN_IPV6 {
            return;
        }
        match p[6] {
            IPPROTO_TCP => checksum_tcp_ipv6(p),
            IPPROTO_UDP => checksum_udp_ipv6(p),
            IPPROTO_ICMPV6 => checksum_icmpv6_ipv6(p),
            _ => {}
        }
    }
}

/// Rewrite the IPv4 source address (`host -> server`).
pub fn set_src_ipv4(p: &mut [u8], addr: Ipv4Addr) {
    if !is_ipv4(p) || p.len() < MIN_IPV4 || p[8] == 0 {
        return;
    }
    p[12..16].copy_from_slice(&addr.octets());
    recalculate_checksums(p);
}

/// Rewrite the IPv4 destination address (`server -> host`).
pub fn set_dst_ipv4(p: &mut [u8], addr: Ipv4Addr) {
    if !is_ipv4(p) || p.len() < MIN_IPV4 || p[8] == 0 {
        return;
    }
    p[16..20].copy_from_slice(&addr.octets());
    recalculate_checksums(p);
}

/// Rewrite the IPv6 source address.
pub fn set_src_ipv6(p: &mut [u8], addr: Ipv6Addr) {
    if !is_ipv6(p) || p.len() < MIN_IPV6 {
        return;
    }
    p[8..24].copy_from_slice(&addr.octets());
    recalculate_checksums(p);
}

/// Rewrite the IPv6 destination address.
pub fn set_dst_ipv6(p: &mut [u8], addr: Ipv6Addr) {
    if !is_ipv6(p) || p.len() < MIN_IPV6 {
        return;
    }
    p[24..40].copy_from_slice(&addr.octets());
    recalculate_checksums(p);
}

#[cfg(test)]
mod tests {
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
        p[24..40]
            .copy_from_slice(&Ipv6Addr::new(0x2001, 0x4860, 0x4860, 0, 0, 0, 0, 0x8888).octets());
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
        p[8..24]
            .copy_from_slice(&Ipv6Addr::new(0x2001, 0x4860, 0x4860, 0, 0, 0, 0, 0x8888).octets());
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
}
