//! Проба точки MASQUE без TUN (порт `wb_mq_probe`): IPv4 + ICMP echo к
//! 1.1.1.1 от адреса туннеля — прямо датаграммой CONNECT-IP.

use crate::varint::{put_varint, varint_len};

/// Целевой адрес пробы: эхо Cloudflare.
pub const PROBE_TARGET: [u8; 4] = [1, 1, 1, 1];

/// Контрольная сумма Internet (RFC 1071).
pub fn checksum16(p: &[u8]) -> u16 {
    let mut s: u32 = 0;
    let mut i = 0;
    while i + 1 < p.len() {
        s += u32::from(p[i]) << 8 | u32::from(p[i + 1]);
        i += 2;
    }
    if p.len() % 2 == 1 {
        s += u32::from(p[p.len() - 1]) << 8;
    }
    while s >> 16 != 0 {
        s = (s & 0xffff) + (s >> 16);
    }
    !(s as u16)
}

/// Разбор IPv4-адреса без libc: ровно четыре октета 0..255.
pub fn parse_ipv4(s: &str) -> Option<[u8; 4]> {
    let mut out = [0u8; 4];
    let mut parts = s.split('.');
    for slot in &mut out {
        let part = parts.next()?;
        if part.is_empty() || part.len() > 3 || !part.bytes().all(|b| b.is_ascii_digit()) {
            return None;
        }
        *slot = part.parse::<u16>().ok().filter(|v| *v <= 255)? as u8;
    }
    parts.next().is_none().then_some(out)
}

/// ICMP echo request: заголовок 8 байт + один байт данных.
/// Идентификатор и последовательность — большие endian.
fn icmp_echo(id: u16, seq: u16) -> [u8; 8] {
    let mut ic = [0u8; 8];
    ic[0] = 8; // echo request
    ic[4] = (id >> 8) as u8;
    ic[5] = id as u8;
    ic[6] = (seq >> 8) as u8;
    ic[7] = seq as u8;
    let s = checksum16(&ic);
    ic[2] = (s >> 8) as u8;
    ic[3] = s as u8;
    ic
}

/// Датаграмма CONNECT-IP с IPv4 ICMP echo к 1.1.1.1 от `src` (без префикса).
pub fn probe_datagram(qsid: u64, src_ipv4: &str, id: u16) -> Option<Vec<u8>> {
    let src = parse_ipv4(src_ipv4)?;
    let mut out = Vec::with_capacity(20 + 8 + varint_len(0x3f));
    let mut head = [0u8; 8];
    let n = put_varint(&mut head, qsid);
    out.extend_from_slice(&head[..n]);
    out.push(0x00); // Context ID 0
                    // IPv4 заголовок: total 28, TTL 64, proto ICMP.
    let mut ip = [0u8; 20];
    ip[0] = 0x45;
    ip[2] = 0;
    ip[3] = 28;
    ip[8] = 64;
    ip[9] = 1;
    ip[12..16].copy_from_slice(&src);
    ip[16..20].copy_from_slice(&PROBE_TARGET);
    let s = checksum16(&ip);
    ip[10] = (s >> 8) as u8;
    ip[11] = s as u8;
    out.extend_from_slice(&ip);
    out.extend_from_slice(&icmp_echo(id, 1));
    Some(out)
}

/// Ответ пробы: IPv4 ICMP echo reply c нашим идентификатором.
pub fn probe_reply_is_ours(pkt: &[u8], id: u16) -> bool {
    if pkt.len() < 28 || pkt[0] >> 4 != 4 {
        return false;
    }
    let hl = usize::from(pkt[0] & 0x0f) * 4;
    if pkt.len() < hl + 8 || pkt[9] != 1 || pkt[hl] != 0 {
        return false; // не ICMP echo reply
    }
    u16::from_be_bytes([pkt[hl + 4], pkt[hl + 5]]) == id
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn checksum_known_values() {
        // 0x00f6 + 0xf7f1 = 0xf8e7; инверсия — 0x0718.
        assert_eq!(checksum16(&[0x00, 0xf6, 0xf7, 0xf1]), 0x0718);
        // Нечётная длина обрабатывает последний байт как старший.
        let a = checksum16(&[0x01]);
        let b = checksum16(&[0x01, 0x00]);
        assert_eq!(a, b);
        // Все единицы: свёртка даёт 0xffff, инверсия — 0x0000.
        assert_eq!(checksum16(&[0xff, 0xff, 0xff, 0xff]), 0x0000);
    }

    #[test]
    fn ipv4_parse() {
        assert_eq!(parse_ipv4("172.16.0.2"), Some([172, 16, 0, 2]));
        assert_eq!(parse_ipv4("256.1.1.1"), None);
        assert_eq!(parse_ipv4("1.1.1"), None);
        assert_eq!(parse_ipv4(""), None);
        assert_eq!(parse_ipv4("1.1.1.1."), None);
        assert_eq!(parse_ipv4("1.1.1.1.5"), None);
    }

    #[test]
    fn datagram_and_reply_roundtrip() {
        let d = probe_datagram(0, "172.16.0.2", 0x1234).unwrap();
        // Датаграмма: Quarter Stream ID (0) + Context ID + пакет 28 байт.
        assert_eq!(&d[..2], &[0x00, 0x00]);
        assert_eq!(d.len(), 2 + 20 + 8);
        let pkt = &d[2..];
        assert_eq!(pkt[0] >> 4, 4);
        assert_eq!(pkt[9], 1);
        assert_eq!(&pkt[16..20], &PROBE_TARGET);
        // Ответ с тем же id принимается, с другим — нет.
        let mut reply = pkt.to_vec();
        let h = hl(&reply);
        reply[h] = 0; // echo reply
        assert!(probe_reply_is_ours(&reply, 0x1234));
        assert!(!probe_reply_is_ours(&reply, 0x4321));
        reply[0] = 0x64; // IPv6-подобный nibble
        assert!(!probe_reply_is_ours(&reply, 0x1234));
    }

    fn hl(p: &[u8]) -> usize {
        usize::from(p[0] & 0x0f) * 4
    }

    #[test]
    fn probe_needs_valid_source() {
        assert!(probe_datagram(3, "10.0.0.1", 1).is_some());
        assert!(probe_datagram(3, "300.0.0.1", 1).is_none());
        assert!(probe_datagram(3, "", 1).is_none());
    }
}
