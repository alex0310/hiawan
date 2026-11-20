//! Чистые парсеры входящих фреймов (§25, Sans-I/O): Generic Netlink
//! `HIAWAN_CMD_PACKET_EVENT` и DNS NDJSON. Никаких syscalls, никаких паник
//! на произвольных байтах — всё через `get`/`checked_add`.

use alloc::string::String;
use alloc::vec::Vec;
use core::fmt;

pub const NLMSG_HDR_LEN: usize = 16;
pub const GENL_HDR_LEN: usize = 4;
pub const HIAWAN_CMD_PACKET_EVENT: u8 = 2;
pub const HIAWAN_ATTR_CT_ID: u16 = 1;
pub const HIAWAN_ATTR_PACKET_NUM: u16 = 2;
pub const HIAWAN_ATTR_PAYLOAD: u16 = 3;
pub const MAX_ATTRS: usize = 64;
pub const MAX_PAYLOAD: usize = 1500;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum IpcError {
    TooShort,
    BadAttr,
    BadJson,
    BadNumber,
}

impl fmt::Display for IpcError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            IpcError::TooShort => write!(f, "усечённый кадр"),
            IpcError::BadAttr => write!(f, "битый netlink-атрибут"),
            IpcError::BadJson => write!(f, "битый NDJSON"),
            IpcError::BadNumber => write!(f, "некорректное число"),
        }
    }
}

fn align4(n: usize) -> usize {
    (n + 3) & !3
}

/// Атрибуты netlink: `(type, value)` как срезы без копирования.
pub fn parse_nl_attrs(payload: &[u8]) -> Result<Vec<(u16, &[u8])>, IpcError> {
    let mut out = Vec::new();
    let mut off = 0usize;
    while off.saturating_add(4) <= payload.len() && out.len() < MAX_ATTRS {
        let len = u16::from_le_bytes([payload[off], payload[off + 1]]) as usize;
        let ty = u16::from_le_bytes([payload[off + 2], payload[off + 3]]);
        let end = off.checked_add(len).ok_or(IpcError::BadAttr)?;
        if len < 4 || end > payload.len() {
            return Err(IpcError::BadAttr);
        }
        out.push((ty, &payload[off + 4..end]));
        off = align4(end);
        if off <= end.saturating_sub(4) {
            break; // защита от отсутствия прогресса
        }
    }
    Ok(out)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct GenlPacketEvent<'a> {
    pub ct_id: u32,
    pub packet_num: u8,
    pub payload: &'a [u8],
}

pub fn decode_genl_packet_event(frame: &[u8]) -> Result<Option<GenlPacketEvent<'_>>, IpcError> {
    if frame.len() < NLMSG_HDR_LEN + GENL_HDR_LEN {
        return Err(IpcError::TooShort);
    }
    let total = u32::from_le_bytes([frame[0], frame[1], frame[2], frame[3]]) as usize;
    if total > frame.len() || total < NLMSG_HDR_LEN + GENL_HDR_LEN {
        return Err(IpcError::BadAttr);
    }
    if frame[NLMSG_HDR_LEN] != HIAWAN_CMD_PACKET_EVENT {
        return Ok(None);
    }
    let attrs = parse_nl_attrs(&frame[NLMSG_HDR_LEN + GENL_HDR_LEN..total])?;
    let mut ct_id = 0u32;
    let mut packet_num = 0u8;
    let mut payload: &[u8] = &[];
    for (t, v) in attrs {
        match t {
            HIAWAN_ATTR_CT_ID if v.len() >= 4 => {
                ct_id = u32::from_le_bytes([v[0], v[1], v[2], v[3]]);
            }
            HIAWAN_ATTR_PACKET_NUM if !v.is_empty() => packet_num = v[0],
            HIAWAN_ATTR_PAYLOAD => payload = &v[..v.len().min(MAX_PAYLOAD)],
            _ => {}
        }
    }
    Ok(Some(GenlPacketEvent {
        ct_id,
        packet_num,
        payload,
    }))
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DnsEvent<'a> {
    pub domain: &'a str,
    pub first_ip: Option<&'a str>,
    pub ttl: u32,
    pub rcode: u8,
}

fn json_str<'a>(line: &'a str, key: &str) -> Option<&'a str> {
    let pat = alloc::format!("\"{}\":\"", key);
    let start = line.find(&pat)? + pat.len();
    let rest = line.get(start..)?;
    let end = rest.find('"')?;
    rest.get(..end)
}

fn json_num(line: &str, key: &str) -> Result<u32, IpcError> {
    let pat = alloc::format!("\"{}\":", key);
    let start = line.find(&pat).ok_or(IpcError::BadJson)? + pat.len();
    let rest = line.get(start..).ok_or(IpcError::BadJson)?;
    let digits: String = rest.chars().take_while(|c| c.is_ascii_digit()).collect();
    if digits.is_empty() {
        return Err(IpcError::BadNumber);
    }
    digits.parse::<u32>().map_err(|_| IpcError::BadNumber)
}

/// Минималистичный NDJSON: `{ "domain", "ips", "ttl", "rcode" }`.
pub fn decode_dns_event(line: &str) -> Result<DnsEvent<'_>, IpcError> {
    let domain = json_str(line, "domain").ok_or(IpcError::BadJson)?;
    // Берём первый IP из массива без аллокации промежуточной структуры.
    let first_ip = (|| {
        let r = line.get(line.find("\"ips\"")?..)?;
        let open = r.find('[')?;
        let after = r.get(open + 1..)?.trim_start();
        if !after.starts_with('"') {
            return None;
        }
        let s = after.get(1..)?;
        let e = s.find('"')?;
        s.get(..e)
    })();
    Ok(DnsEvent {
        domain,
        first_ip,
        ttl: json_num(line, "ttl")?,
        rcode: json_num(line, "rcode")? as u8,
    })
}

/// Детерминированный прогон мутированных кадров (без nightly): инвариант — ни одной паники.
pub fn deterministic_no_panic_sweep(seed: u64, iterations: u32) -> usize {
    let mut state = seed | 1;
    let mut parsed = 0usize;
    let mut buf: Vec<u8> = Vec::with_capacity(256);
    for _ in 0..iterations {
        state = state
            .wrapping_mul(6_364_136_223_846_793_005)
            .wrapping_add(1);
        let len = (state % 257) as usize;
        buf.clear();
        for _ in 0..len {
            state = state
                .wrapping_mul(6_364_136_223_846_793_005)
                .wrapping_add(1);
            buf.push((state >> 33) as u8);
        }
        if decode_genl_packet_event(&buf).is_ok() {
            parsed += 1;
        }
        if let Ok(text) = core::str::from_utf8(&buf) {
            if decode_dns_event(text).is_ok() {
                parsed += 1;
            }
        }
    }
    parsed
}

#[cfg(test)]
mod tests {
    use super::*;
    use alloc::string::ToString;

    const LINE: &str = "{\"domain\":\"example.com\",\"ips\":[\"1.2.3.4\"],\"ttl\":300,\"rcode\":0}";

    #[test]
    fn error_display() {
        for e in [
            IpcError::TooShort,
            IpcError::BadAttr,
            IpcError::BadJson,
            IpcError::BadNumber,
        ] {
            assert!(!e.to_string().is_empty());
        }
    }

    #[test]
    fn dns_event_parses() {
        let e = decode_dns_event(LINE).unwrap();
        assert_eq!(e.domain, "example.com");
        assert_eq!(e.first_ip, Some("1.2.3.4"));
        assert_eq!(e.ttl, 300);
        assert_eq!(e.rcode, 0);
    }

    #[test]
    fn dns_event_rejects_bad_payloads() {
        assert_eq!(decode_dns_event("nope"), Err(IpcError::BadJson));
        assert_eq!(
            decode_dns_event("{\"domain\":\"x\"}"),
            Err(IpcError::BadJson)
        );
        assert_eq!(
            decode_dns_event("{\"domain\":\"x\",\"ttl\":1,\"rcode\":0}"),
            Ok(DnsEvent {
                domain: "x",
                first_ip: None,
                ttl: 1,
                rcode: 0
            })
        );
        assert_eq!(
            decode_dns_event("{\"domain\":\"x\",\"ttl\":x,\"rcode\":0}"),
            Err(IpcError::BadNumber)
        );
    }

    #[test]
    fn nl_attrs_and_genl_event() {
        let mut frame = vec![0u8; NLMSG_HDR_LEN + GENL_HDR_LEN];
        frame[0..4].copy_from_slice(&((NLMSG_HDR_LEN + GENL_HDR_LEN + 8) as u32).to_le_bytes());
        frame[NLMSG_HDR_LEN] = HIAWAN_CMD_PACKET_EVENT;
        let mut a = vec![8u8, 0];
        a.extend_from_slice(&HIAWAN_ATTR_CT_ID.to_le_bytes());
        a.extend_from_slice(&5u32.to_le_bytes());
        frame.extend_from_slice(&a);
        let ev = decode_genl_packet_event(&frame).unwrap().unwrap();
        assert_eq!(ev.ct_id, 5);
        assert_eq!(decode_genl_packet_event(&[0u8; 3]), Err(IpcError::TooShort));
    }

    #[test]
    fn bad_attr_length_is_error() {
        assert_eq!(parse_nl_attrs(&[0, 0, 0, 0]), Err(IpcError::BadAttr));
        assert!(parse_nl_attrs(&[]).unwrap().is_empty());
        assert_eq!(align4(5), 8);
        assert_eq!(MAX_ATTRS, 64);
    }

    #[test]
    fn fuzz_sweep_never_panics() {
        let _ = deterministic_no_panic_sweep(0x1234_5678, 2000);
    }
}
