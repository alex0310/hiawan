//! Пассивный TLS ClientHello → SNI (§10.1 ТЗ). Разбор record'а delegated в
//! `hiawan_core::dpi` (§25, zero-copy no_std), здесь только валидация имени
//! и преобразование в `String`. Все тесты остаются на хосте.

use std::string::{String, ToString};

/// Максимальная длина host_name из RFC 6066.
pub const MAX_HOST_LEN: usize = 253;

fn valid_host(raw: &[u8]) -> Option<String> {
    if raw.is_empty() || raw.len() > MAX_HOST_LEN {
        return None;
    }
    if !raw
        .iter()
        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'.' | b'_' | b'*'))
    {
        return None;
    }
    core::str::from_utf8(raw).ok().map(ToString::to_string)
}

/// Извлечь SNI из TLS ClientHello. `None` — не TLS, неполный или битый record.
pub fn parse_clienthello(data: &[u8]) -> Option<String> {
    let hello = hiawan_core::dpi::parse_tls_client_hello(data)?;
    valid_host(hello.sni?)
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
        let mut ext = vec![0x00, 0x17, 0x00, 0x01, 0x00]; // непустой ext перед server_name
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
        assert_eq!(valid_host(&[]), None);
        assert_eq!(valid_host(b"x "), None); // не hostname
        let too_long = vec![b'a'; MAX_HOST_LEN + 1];
        assert_eq!(valid_host(&too_long), None);
        assert_eq!(
            valid_host(b"valid.example").as_deref(),
            Some("valid.example")
        );
    }
}
