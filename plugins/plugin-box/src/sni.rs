//! Пассивный TLS ClientHello → SNI (§10.1 ТЗ). Чистый парсер без аллокаций
//! на входе: только валидный `server_name` extension возвращается как строка.
//! Поддерживается один TLS record, содержащий полный ClientHello.

/// Максимальная длина host_name из RFC 6066.
pub const MAX_HOST_LEN: usize = 253;

fn u16be(data: &[u8], at: usize) -> Option<u16> {
    let bytes = data.get(at..at.checked_add(2)?)?;
    Some(u16::from_be_bytes([bytes[0], bytes[1]]))
}

fn u24be(data: &[u8], at: usize) -> Option<usize> {
    let bytes = data.get(at..at.checked_add(3)?)?;
    Some(((bytes[0] as usize) << 16) | ((bytes[1] as usize) << 8) | bytes[2] as usize)
}

fn server_name(ext: &[u8]) -> Option<String> {
    let list_len = u16be(ext, 0)? as usize;
    if list_len.checked_add(2)? > ext.len() || ext.get(2) != Some(&0) {
        return None;
    }
    let host_len = u16be(ext, 3)? as usize;
    let end = host_len.checked_add(5)?;
    if host_len == 0 || host_len > MAX_HOST_LEN || end > ext.len() {
        return None;
    }
    let host = &ext[5..end];
    if !host
        .iter()
        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'.' | b'_' | b'*'))
    {
        return None;
    }
    String::from_utf8(host.to_vec()).ok()
}

/// Извлечь SNI из TLS ClientHello. `None` — не TLS, неполный или битый record.
pub fn parse_clienthello(data: &[u8]) -> Option<String> {
    if data.len() < 9 || data[0] != 0x16 || data[1] != 0x03 {
        return None;
    }
    let record_len = u16be(data, 3)? as usize;
    let record_end = 5usize.checked_add(record_len)?;
    if record_len < 4 || record_end > data.len() {
        return None;
    }
    let hs = &data[5..record_end];
    if hs[0] != 0x01 {
        return None;
    }
    let hs_len = u24be(hs, 1)?;
    let body_end = hs_len.checked_add(4)?;
    if body_end > hs.len() {
        return None;
    }
    let body = &hs[4..body_end];
    let mut at = 2usize.checked_add(32)?;
    if at >= body.len() {
        return None;
    }
    let session_len = *body.get(at)? as usize; // session_id length
    at = at.checked_add(1)?.checked_add(session_len)?;
    let cipher_len = u16be(body, at)? as usize;
    at = at.checked_add(2)?.checked_add(cipher_len)?; // cipher_suites
    let compression_len = *body.get(at)? as usize; // compression_methods length
    at = at.checked_add(1)?.checked_add(compression_len)?;
    let ext_len = u16be(body, at)? as usize;
    at = at.checked_add(2)?;
    let end = at.checked_add(ext_len)?;
    if end > body.len() {
        return None;
    }
    while at.checked_add(4)? <= end {
        let kind = u16be(body, at)?;
        let len = u16be(body, at.checked_add(2)?)? as usize;
        let start = at.checked_add(4)?;
        let stop = start.checked_add(len)?;
        if stop > end {
            return None;
        }
        if kind == 0 {
            return server_name(&body[start..stop]);
        }
        at = stop;
    }
    None
}

/// Тестовый ClientHello с extension `server_name`.
#[cfg(test)]
pub fn test_client_hello(host: &[u8]) -> Vec<u8> {
    let mut sni = Vec::new();
    sni.extend_from_slice(&((host.len() + 3) as u16).to_be_bytes());
    sni.push(0);
    sni.extend_from_slice(&(host.len() as u16).to_be_bytes());
    sni.extend_from_slice(host);
    let mut ext = vec![0, 0];
    ext.extend_from_slice(&(sni.len() as u16).to_be_bytes());
    ext.extend_from_slice(&sni);
    let mut body = Vec::new();
    body.extend_from_slice(&[0x03, 0x03]);
    body.extend_from_slice(&[0u8; 32]);
    body.push(0); // session_id
    body.extend_from_slice(&[0, 2, 0x13, 0x01]); // cipher suites
    body.push(1); // compression methods
    body.push(0);
    body.extend_from_slice(&(ext.len() as u16).to_be_bytes());
    body.extend_from_slice(&ext);
    let mut hs = vec![0x01, 0, 0, 0];
    hs[1..4].copy_from_slice(&(body.len() as u32).to_be_bytes()[1..4]);
    hs.extend_from_slice(&body);
    let mut out = vec![0x16, 0x03, 0x01, 0, 0];
    out[3..5].copy_from_slice(&(hs.len() as u16).to_be_bytes());
    out.extend_from_slice(&hs);
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn extracts_sni_and_ignores_other_extensions() {
        assert_eq!(
            parse_clienthello(&test_client_hello(b"sni.example")).as_deref(),
            Some("sni.example")
        );
        let mut ext = vec![0x00, 0x17, 0x00, 0x00]; // пустой extension перед server_name
        let mut sni = vec![0, 12, 0, 0, 9];
        sni.extend_from_slice(b"a.example");
        ext.extend_from_slice(&[0, 0]);
        ext.extend_from_slice(&(sni.len() as u16).to_be_bytes());
        ext.extend_from_slice(&sni);
        let mut body = Vec::new();
        body.extend_from_slice(&[0x03, 0x03]);
        body.extend_from_slice(&[0u8; 32]);
        body.push(0);
        body.extend_from_slice(&[0, 2, 0x13, 0x01]);
        body.push(1);
        body.push(0);
        body.extend_from_slice(&(ext.len() as u16).to_be_bytes());
        body.extend_from_slice(&ext);
        let mut hs = vec![0x01, 0, 0, 0];
        hs[1..4].copy_from_slice(&(body.len() as u32).to_be_bytes()[1..4]);
        hs.extend_from_slice(&body);
        let mut h = vec![0x16, 0x03, 0x01, 0, 0];
        h[3..5].copy_from_slice(&(hs.len() as u16).to_be_bytes());
        h.extend_from_slice(&hs);
        assert_eq!(parse_clienthello(&h).as_deref(), Some("a.example"));
    }

    #[test]
    fn rejects_malformed_records() {
        assert_eq!(
            parse_clienthello(&test_client_hello(b"a.example")[..8]),
            None
        );
        assert_eq!(parse_clienthello(&[]), None);
        let mut h = test_client_hello(b"a.example");
        h[0] = 0x17;
        assert_eq!(parse_clienthello(&h), None);
        let mut h = test_client_hello(b"a.example");
        h[5] = 0x02;
        assert_eq!(parse_clienthello(&h), None);
        let mut h = test_client_hello(b"a.example");
        h[3] = 0xff;
        assert_eq!(parse_clienthello(&h), None);
        let mut h = test_client_hello(b"a.example");
        let ext_len_at = h.len() - b"a.example".len() - 7;
        h[ext_len_at..ext_len_at + 2].copy_from_slice(&1u16.to_be_bytes());
        assert_eq!(parse_clienthello(&h), None);
    }

    #[test]
    fn rejects_bad_server_name_entries() {
        assert_eq!(server_name(&[0, 5, 0, 0, 1, b'x']), None); // list_len > ext
        assert_eq!(server_name(&[0, 1, 1, 0, 1, b'x']), None); // name_type != 0
        assert_eq!(server_name(&[0, 1, 0, 0, 0]), None); // пустой host
        assert_eq!(server_name(&[0, 1, 0, 0, 2, b'x', b' ']), None); // не hostname
        assert_eq!(server_name(&[0, 1, 0, 0, 2, b'x']), None); // урезанный host
        let too_long = vec![b'a'; MAX_HOST_LEN + 1];
        let mut ext = vec![0, 0, 0, 0, 0];
        ext[3..5].copy_from_slice(&(too_long.len() as u16).to_be_bytes());
        ext.extend_from_slice(&too_long);
        assert_eq!(server_name(&ext), None);
    }

    #[test]
    fn helpers_reject_truncated_input() {
        assert_eq!(u16be(&[1], 0), None);
        assert_eq!(u16be(&[1, 2], usize::MAX - 1), None);
        assert_eq!(u24be(&[1, 2], 0), None);
        assert_eq!(u24be(&[1, 2, 3], 0), Some(0x010203));
    }
}
