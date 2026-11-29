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
#[path = "ip_tests.rs"]
mod tests;
