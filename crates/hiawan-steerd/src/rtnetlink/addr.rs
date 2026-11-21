use super::RtError;
use std::vec::Vec;

pub(crate) fn parse_ipv4(s: &str) -> Result<(u8, [u8; 4]), RtError> {
    let (addr_s, prefix) = match s.split_once('/') {
        Some((a, p)) => (a, p.parse::<u8>().map_err(|_| RtError::BadAddr)?),
        None => (s, 32),
    };
    let mut octets = [0u8; 4];
    let mut i = 0;
    for part in addr_s.split('.') {
        if i >= 4 {
            return Err(RtError::BadAddr);
        }
        octets[i] = part.parse().map_err(|_| RtError::BadAddr)?;
        i += 1;
    }
    if i != 4 || prefix > 32 {
        return Err(RtError::BadAddr);
    }
    Ok((prefix, octets))
}

pub(crate) fn parse_ipv6(s: &str) -> Result<(u8, [u8; 16]), RtError> {
    let (addr_s, prefix) = match s.split_once('/') {
        Some((a, p)) => (a, p.parse::<u8>().map_err(|_| RtError::BadAddr)?),
        None => (s, 128),
    };
    if prefix > 128 {
        return Err(RtError::BadAddr);
    }
    let mut groups: Vec<u16> = Vec::new();
    let parts: Vec<&str> = addr_s.split("::").collect();
    if parts.len() > 2 {
        return Err(RtError::BadAddr);
    }
    let parse_side = |side: &str, out: &mut Vec<u16>| -> Result<(), RtError> {
        if side.is_empty() {
            return Ok(());
        }
        for g in side.split(':') {
            if g.is_empty() {
                return Err(RtError::BadAddr);
            }
            let v = u16::from_str_radix(g, 16).map_err(|_| RtError::BadAddr)?;
            out.push(v);
        }
        Ok(())
    };
    if parts.len() == 2 {
        parse_side(parts[0], &mut groups)?;
        let split = groups.len();
        parse_side(parts[1], &mut groups)?;
        let missing = 8usize.checked_sub(groups.len()).ok_or(RtError::BadAddr)?;
        let mut full = Vec::with_capacity(8);
        for (idx, g) in groups.iter().enumerate() {
            if idx == split {
                full.extend(std::iter::repeat_n(0u16, missing));
            }
            full.push(*g);
        }
        if split == groups.len() {
            full.extend(std::iter::repeat_n(0u16, missing));
        }
        groups = full;
    } else {
        parse_side(parts[0], &mut groups)?;
    }
    if groups.len() != 8 {
        return Err(RtError::BadAddr);
    }
    let mut out = [0u8; 16];
    for (i, g) in groups.iter().enumerate() {
        let b = g.to_be_bytes();
        out[i * 2] = b[0];
        out[i * 2 + 1] = b[1];
    }
    Ok((prefix, out))
}
