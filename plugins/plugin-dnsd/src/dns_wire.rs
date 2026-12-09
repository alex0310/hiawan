//! Минимальный DNS wire-парсер (RFC 1035) на стеке.

use std::fmt;

pub const MAX_DNS_UDP: usize = 1500;
pub const DNS_HEADER_LEN: usize = 12;
pub const TYPE_A: u16 = 1;
pub const TYPE_AAAA: u16 = 28;
pub const CLASS_IN: u16 = 1;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DnsAnswer {
    pub domain: String,
    pub ips: Vec<String>,
    pub ttl: u32,
    pub rcode: u8,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum WireError {
    Short,
    BadName,
    CompressionLoop,
    BadUtf8,
}

impl fmt::Display for WireError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            WireError::Short => write!(f, "short dns packet"),
            WireError::BadName => write!(f, "bad dns name"),
            WireError::CompressionLoop => write!(f, "dns compression loop"),
            WireError::BadUtf8 => write!(f, "bad utf8 in name"),
        }
    }
}

impl std::error::Error for WireError {}

pub fn rcode(packet: &[u8]) -> u8 {
    if packet.len() < 4 {
        0
    } else {
        packet[3] & 0x0F
    }
}

pub fn qdcount(packet: &[u8]) -> u16 {
    u16_at(packet, 4).unwrap_or(0)
}

pub fn ancount(packet: &[u8]) -> u16 {
    u16_at(packet, 6).unwrap_or(0)
}

fn u16_at(buf: &[u8], off: usize) -> Option<u16> {
    if off + 2 > buf.len() {
        return None;
    }
    Some(u16::from_be_bytes([buf[off], buf[off + 1]]))
}

fn u32_at(buf: &[u8], off: usize) -> Option<u32> {
    if off + 4 > buf.len() {
        return None;
    }
    Some(u32::from_be_bytes([
        buf[off],
        buf[off + 1],
        buf[off + 2],
        buf[off + 3],
    ]))
}

/// Разбор QNAME с защитой от петель сжатия. Возвращает (имя, следующий offset после имени в исходной позиции).
pub fn parse_qname(packet: &[u8], start: usize) -> Result<(String, usize), WireError> {
    let mut labels: Vec<String> = Vec::new();
    let mut off = start;
    let mut next_off: Option<usize> = None;
    let mut jumps: u32 = 0;
    let mut seen = [usize::MAX; 32];
    let mut seen_n = 0usize;
    loop {
        if off >= packet.len() {
            return Err(WireError::Short);
        }
        let len = packet[off];
        if len == 0 {
            off += 1;
            if next_off.is_none() {
                next_off = Some(off);
            }
            break;
        }
        if (len & 0xC0) == 0xC0 {
            if off + 1 >= packet.len() {
                return Err(WireError::Short);
            }
            let ptr = (((len & 0x3F) as usize) << 8) | (packet[off + 1] as usize);
            if next_off.is_none() {
                next_off = Some(off + 2);
            }
            if ptr >= packet.len() {
                return Err(WireError::BadName);
            }
            jumps += 1;
            if jumps > 32 || seen[..seen_n].contains(&ptr) {
                return Err(WireError::CompressionLoop);
            }
            if seen_n < seen.len() {
                seen[seen_n] = ptr;
                seen_n += 1;
            }
            off = ptr;
            continue;
        }
        if (len & 0xC0) != 0 {
            return Err(WireError::BadName);
        }
        let l = len as usize;
        off += 1;
        if off + l > packet.len() {
            return Err(WireError::Short);
        }
        let label = std::str::from_utf8(&packet[off..off + l]).map_err(|_| WireError::BadUtf8)?;
        labels.push(label.to_ascii_lowercase());
        off += l;
    }
    let name = labels.join(".");
    Ok((name, next_off.unwrap_or(off)))
}

/// Извлечь домен из первого Question.
pub fn question_domain(packet: &[u8]) -> Result<String, WireError> {
    if packet.len() < DNS_HEADER_LEN {
        return Err(WireError::Short);
    }
    if qdcount(packet) == 0 {
        return Err(WireError::BadName);
    }
    let (name, _off) = parse_qname(packet, DNS_HEADER_LEN)?;
    Ok(name)
}

/// Разобрать ответ: домен, A/AAAA IPs, минимальный TTL из Answer RR с A/AAAA.
pub fn parse_answer(packet: &[u8]) -> Result<DnsAnswer, WireError> {
    if packet.len() < DNS_HEADER_LEN {
        return Err(WireError::Short);
    }
    let rc = rcode(packet);
    let qd = qdcount(packet) as usize;
    let an = ancount(packet) as usize;
    let mut off = DNS_HEADER_LEN;
    let mut domain = String::new();
    for i in 0..qd {
        let (name, next) = parse_qname(packet, off)?;
        if i == 0 {
            domain = name;
        }
        off = next;
        if off + 4 > packet.len() {
            return Err(WireError::Short);
        }
        off += 4; // qtype + qclass
    }
    let mut ips: Vec<String> = Vec::new();
    let mut min_ttl: Option<u32> = None;
    for _ in 0..an {
        let (_name, next) = parse_qname(packet, off)?;
        off = next;
        if off + 10 > packet.len() {
            return Err(WireError::Short);
        }
        let rtype = u16_at(packet, off).ok_or(WireError::Short)?;
        let rclass = u16_at(packet, off + 2).ok_or(WireError::Short)?;
        let ttl = u32_at(packet, off + 4).ok_or(WireError::Short)?;
        let rdlen = u16_at(packet, off + 8).ok_or(WireError::Short)? as usize;
        off += 10;
        if off + rdlen > packet.len() {
            return Err(WireError::Short);
        }
        if rclass == CLASS_IN && (rtype == TYPE_A || rtype == TYPE_AAAA) {
            min_ttl = Some(min_ttl.map_or(ttl, |m: u32| m.min(ttl)));
            if rtype == TYPE_A && rdlen == 4 {
                ips.push(format!(
                    "{}.{}.{}.{}",
                    packet[off],
                    packet[off + 1],
                    packet[off + 2],
                    packet[off + 3]
                ));
            } else if rtype == TYPE_AAAA && rdlen == 16 {
                let mut b = [0u8; 16];
                b.copy_from_slice(&packet[off..off + 16]);
                // Синтетическая AAAA ::ffff:a.b.c.d — это тот же IPv4, который
                // уже есть в A-записи. Такой адрес мешает маршрутизации по IP.
                let mapped = b[..10].iter().all(|v| *v == 0) && b[10] == 0xff && b[11] == 0xff;
                if !mapped {
                    ips.push(std::net::Ipv6Addr::from(b).to_string());
                }
            }
        }
        off += rdlen;
    }
    Ok(DnsAnswer {
        domain,
        ips,
        ttl: min_ttl.unwrap_or(0),
        rcode: rc,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn hdr(qd: u16, an: u16, rcode: u8) -> Vec<u8> {
        let mut p = vec![0u8; 12];
        p[2] = 0x81;
        p[3] = rcode; // QR+RD+RA
        p[4..6].copy_from_slice(&qd.to_be_bytes());
        p[6..8].copy_from_slice(&an.to_be_bytes());
        p
    }

    fn push_qname(p: &mut Vec<u8>, name: &str) {
        for label in name.split('.') {
            if label.is_empty() {
                continue;
            }
            p.push(label.len() as u8);
            p.extend_from_slice(label.as_bytes());
        }
        p.push(0);
    }

    fn push_question(p: &mut Vec<u8>, name: &str, qtype: u16) {
        push_qname(p, name);
        p.extend_from_slice(&qtype.to_be_bytes());
        p.extend_from_slice(&1u16.to_be_bytes());
    }

    fn push_rr_a(p: &mut Vec<u8>, name: &str, ttl: u32, ip: [u8; 4]) {
        push_qname(p, name);
        p.extend_from_slice(&1u16.to_be_bytes()); // A
        p.extend_from_slice(&1u16.to_be_bytes()); // IN
        p.extend_from_slice(&ttl.to_be_bytes());
        p.extend_from_slice(&4u16.to_be_bytes());
        p.extend_from_slice(&ip);
    }

    fn push_rr_aaaa(p: &mut Vec<u8>, name: &str, ttl: u32, ip: [u8; 16]) {
        push_qname(p, name);
        p.extend_from_slice(&28u16.to_be_bytes());
        p.extend_from_slice(&1u16.to_be_bytes());
        p.extend_from_slice(&ttl.to_be_bytes());
        p.extend_from_slice(&16u16.to_be_bytes());
        p.extend_from_slice(&ip);
    }

    #[test]
    fn parse_simple_a_answer() {
        let mut p = hdr(1, 1, 0);
        push_question(&mut p, "example.com", 1);
        push_rr_a(&mut p, "example.com", 300, [1, 2, 3, 4]);
        let a = parse_answer(&p).unwrap();
        assert_eq!(a.domain, "example.com");
        assert_eq!(a.ips, vec!["1.2.3.4"]);
        assert_eq!(a.ttl, 300);
        assert_eq!(a.rcode, 0);
    }

    #[test]
    fn parse_aaaa_and_min_ttl() {
        let mut p = hdr(1, 2, 0);
        push_question(&mut p, "e.com", 28);
        push_rr_aaaa(
            &mut p,
            "e.com",
            120,
            [0, 1, 0, 2, 0, 3, 0, 4, 0, 5, 0, 6, 0, 7, 0, 8],
        );
        push_rr_a(&mut p, "e.com", 60, [9, 8, 7, 6]);
        let a = parse_answer(&p).unwrap();
        assert_eq!(a.ttl, 60);
        assert_eq!(a.ips.len(), 2);
        assert!(a.ips[1] == "9.8.7.6");
    }

    #[test]
    fn parse_compression_pointer() {
        let mut p = hdr(1, 1, 0);
        push_question(&mut p, "example.com", 1);
        // answer name as pointer to offset 12 (start of question name)
        p.extend_from_slice(&[0xC0, 12]);
        p.extend_from_slice(&1u16.to_be_bytes());
        p.extend_from_slice(&1u16.to_be_bytes());
        p.extend_from_slice(&300u32.to_be_bytes());
        p.extend_from_slice(&4u16.to_be_bytes());
        p.extend_from_slice(&[5, 6, 7, 8]);
        let a = parse_answer(&p).unwrap();
        assert_eq!(a.domain, "example.com");
        assert_eq!(a.ips, vec!["5.6.7.8"]);
    }

    #[test]
    fn compression_loop_detected() {
        // pointer to itself
        let mut p = hdr(1, 0, 0);
        p.extend_from_slice(&[0xC0, 12]);
        p.extend_from_slice(&1u16.to_be_bytes());
        p.extend_from_slice(&1u16.to_be_bytes());
        let e = parse_answer(&p).unwrap_err();
        assert!(matches!(e, WireError::CompressionLoop | WireError::BadName));
    }

    #[test]
    fn short_packet_errors() {
        assert!(matches!(parse_answer(&[0u8; 3]), Err(WireError::Short)));
        assert!(matches!(question_domain(&[0u8; 3]), Err(WireError::Short)));
        assert_eq!(rcode(&[0; 3]), 0);
    }

    #[test]
    fn question_domain_extracts_name() {
        let mut p = hdr(1, 0, 0);
        push_question(&mut p, "ExAmple.COM", 1);
        assert_eq!(question_domain(&p).unwrap(), "example.com");
    }

    #[test]
    fn rejects_bad_name_and_utf8() {
        let mut p = hdr(1, 0, 0);
        p.extend_from_slice(&[3, b'a', 0xFF, b'c', 0]); // invalid utf8
        p.extend_from_slice(&1u16.to_be_bytes());
        p.extend_from_slice(&1u16.to_be_bytes());
        assert!(parse_answer(&p).is_err());
    }

    #[test]
    fn wire_error_display() {
        for e in [
            WireError::Short,
            WireError::BadName,
            WireError::CompressionLoop,
            WireError::BadUtf8,
        ] {
            assert!(!e.to_string().is_empty());
        }
    }

    #[test]
    fn header_helpers() {
        let p = hdr(2, 3, 5);
        assert_eq!(qdcount(&p), 2);
        assert_eq!(ancount(&p), 3);
        assert_eq!(rcode(&p), 5);
        assert_eq!(qdcount(&[]), 0);
        assert_eq!(ancount(&[]), 0);
    }

    #[test]
    fn parse_qname_direct_and_loop() {
        let mut p = hdr(1, 0, 0);
        push_question(&mut p, "a.b", 1);
        let (name, off) = parse_qname(&p, 12).unwrap();
        assert_eq!(name, "a.b");
        assert!(off > 12);
        // two-node compression loop: ptr at 12 -> 14, ptr at 14 -> 12
        let mut bad = vec![0u8; 12];
        bad.extend_from_slice(&[0xC0, 14, 0xC0, 12]);
        assert!(matches!(
            parse_qname(&bad, 12),
            Err(WireError::CompressionLoop)
        ));
    }
}
