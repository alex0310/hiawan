//! Zero-copy DPI-парсеры (§25 ТЗ): TLS ClientHello (SNI/ALPN/ECH) и QUIC
//! Initial (CRYPTO-фреймы). `#![no_std]`, без аллокаций, без `unwrap`/индексации
//! без проверок: любой входной массив байтов не должен вызывать панику.

use alloc::vec::Vec;

fn u8_at(d: &[u8], i: usize) -> Option<u8> {
    d.get(i).copied()
}

fn u16_at(d: &[u8], i: usize) -> Option<u16> {
    Some(u16::from_be_bytes([u8_at(d, i)?, u8_at(d, i + 1)?]))
}

fn u32_at(d: &[u8], i: usize) -> Option<u32> {
    Some(u32::from_be_bytes([
        u8_at(d, i)?,
        u8_at(d, i + 1)?,
        u8_at(d, i + 2)?,
        u8_at(d, i + 3)?,
    ]))
}

fn slice_at(d: &[u8], off: usize, len: usize) -> Option<&[u8]> {
    let end = off.checked_add(len)?;
    if end > d.len() {
        return None;
    }
    Some(&d[off..end])
}

fn add(a: usize, b: usize) -> Option<usize> {
    a.checked_add(b)
}

/// Переменная длина QUIC (упрощённо: 1/2/4/8 байт по старшим битам).
fn read_varint(d: &[u8], off: usize) -> Option<(u64, usize)> {
    let b0 = u8_at(d, off)?;
    let kind = b0 >> 6;
    if kind == 3 {
        let mut v = 0u64;
        for k in 0..8 {
            let b = u8_at(d, add(off, 1 + k)?)?;
            v = (v << 8) | b as u64;
        }
        Some((v & 0x3fff_ffff_ffff_ffff, 9))
    } else if kind == 2 {
        Some((
            u32::from_be_bytes([
                b0 & 0x3f,
                u8_at(d, off + 1)?,
                u8_at(d, off + 2)?,
                u8_at(d, off + 3)?,
            ]) as u64,
            4,
        ))
    } else if kind == 1 {
        Some((
            u16::from_be_bytes([b0 & 0x3f, u8_at(d, off + 1)?]) as u64,
            2,
        ))
    } else {
        Some((b0 as u64, 1))
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TlsClientHello<'a> {
    pub sni: Option<&'a [u8]>,
    pub alpn: Option<&'a [u8]>,
    pub has_ech: bool,
    pub server_name_list_len: u16,
}

/// SNI не обязан быть валидным UTF-8 — возвращаем сырые байты, вызывающий
/// решает, как их интерпретировать. Все длины проверяются до срезов.
pub fn parse_tls_client_hello(data: &[u8]) -> Option<TlsClientHello<'_>> {
    if u8_at(data, 0)? != 0x16 {
        return None; // TLS handshake record
    }
    let rec_len = u16_at(data, 3)? as usize;
    let _ = slice_at(data, 5, rec_len)?;
    if u8_at(data, 5)? != 0x01 {
        return None; // ClientHello
    }
    let hs_len = (u8_at(data, 6)? as usize) << 16
        | (u8_at(data, 7)? as usize) << 8
        | u8_at(data, 8)? as usize;
    if add(9, hs_len)? > data.len() {
        return None;
    }
    let mut p = 9usize;
    p = add(p, 2)?; // client_version
    p = add(p, 32)?; // random
    let sid_len = u8_at(data, p)? as usize;
    p = add(add(p, 1)?, sid_len)?;
    let cs_len = u16_at(data, p)? as usize;
    p = add(add(p, 2)?, cs_len)?;
    let comp_len = u8_at(data, p)? as usize;
    p = add(add(p, 1)?, comp_len)?;
    let ext_total = u16_at(data, p)? as usize;
    p = add(p, 2)?;
    let ext_end = add(p, ext_total)?;
    if ext_end > data.len() {
        return None;
    }
    let mut info = TlsClientHello {
        sni: None,
        alpn: None,
        has_ech: false,
        server_name_list_len: 0,
    };
    let mut q = p;
    let mut guard = 0u32;
    while q < ext_end && guard < 256 {
        guard += 1;
        let et = u16_at(data, q)?;
        let el = u16_at(data, add(q, 2)?)? as usize;
        let body = add(q, 4)?;
        if add(body, el)? > ext_end {
            return None;
        }
        match et {
            0x0000 => {
                // server_name_list_len(2) + name_type(1) + host_name_len(2) + host
                if el >= 5 {
                    let list_len = u16_at(data, body)?;
                    info.server_name_list_len = list_len;
                    let name_len = u16_at(data, add(body, 3)?)? as usize;
                    if let Some(s) = slice_at(data, add(body, 5)?, name_len) {
                        info.sni = Some(s);
                    }
                }
            }
            0x0010 => {
                // ALPN: list_len(2) + [len(1)+proto]...
                if el >= 3 {
                    let n = u8_at(data, add(body, 2)?)? as usize;
                    if let Some(s) = slice_at(data, add(body, 3)?, n) {
                        info.alpn = Some(s);
                    }
                }
            }
            0xfe0d => info.has_ech = true,
            _ => {}
        }
        q = add(body, el.min(ext_end - body))?;
        if q <= body {
            break; // защита от нулевого прогресса / зацикливания
        }
    }
    Some(info)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct QuicInitial<'a> {
    pub version: u32,
    pub dcid: &'a [u8],
    pub scid: &'a [u8],
    pub crypto: Option<&'a [u8]>,
    pub crypto_frames: u32,
}

pub fn parse_quic_initial(data: &[u8]) -> Option<QuicInitial<'_>> {
    let b0 = u8_at(data, 0)?;
    if b0 & 0xf0 != 0xc0 {
        return None; // long header, Initial
    }
    let version = u32_at(data, 1)?;
    let mut p = 5usize;
    let dcid_len = u8_at(data, p)? as usize;
    p = add(p, 1)?;
    let dcid = slice_at(data, p, dcid_len)?;
    p = add(p, dcid_len)?;
    let scid_len = u8_at(data, p)? as usize;
    p = add(p, 1)?;
    let scid = slice_at(data, p, scid_len)?;
    p = add(p, scid_len)?;
    let (token_len, n) = read_varint(data, p)?;
    p = add(p, n)?;
    p = add(p, token_len.min(data.len() as u64) as usize)?;
    let (_payload_len, n2) = read_varint(data, p)?;
    p = add(p, n2)?;
    let payload = &data[p.min(data.len())..];
    let mut crypto = None;
    let mut frames = 0u32;
    let mut q = 0usize;
    let mut guard = 0u32;
    while q < payload.len() && guard < 512 {
        guard += 1;
        let ft = payload[q];
        q = add(q, 1)?;
        if ft == 0x06 {
            // CRYPTO: offset(varint) + length(varint) + data
            if let Some((_off, n)) = read_varint(payload, q) {
                q = add(q, n)?;
                if let Some((len, n2)) = read_varint(payload, q) {
                    q = add(q, n2)?;
                    let l = len.min(payload.len().saturating_sub(q) as u64) as usize;
                    if let Some(s) = slice_at(payload, q, l) {
                        if crypto.is_none() {
                            crypto = Some(s);
                        }
                        frames += 1;
                    }
                    q = add(q, l)?;
                }
            }
        } else if ft == 0x00 || ft == 0x01 {
            // PADDING / PING — пропускаем
        } else {
            break; // неизвестный фрейм: не гадаем
        }
    }
    Some(QuicInitial {
        version,
        dcid,
        scid,
        crypto,
        crypto_frames: frames,
    })
}

/// Детерминированный «фазз-прогон» для `cargo test` (без nightly/libFuzzer).
/// Возвращает число успешно разобранных кадров; главный инвариант — отсутствие паник.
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
        if parse_tls_client_hello(&buf).is_some() {
            parsed += 1;
        }
        if parse_quic_initial(&buf).is_some() {
            parsed += 1;
        }
    }
    parsed
}

#[cfg(test)]
mod tests {
    use super::*;

    fn client_hello(host: &[u8]) -> Vec<u8> {
        let mut ext = Vec::new();
        let name_len = host.len() as u16;
        let list_len = (3 + host.len()) as u16;
        let ext_len = (2 + 3 + host.len()) as u16;
        ext.extend_from_slice(&0u16.to_be_bytes());
        ext.extend_from_slice(&ext_len.to_be_bytes());
        ext.extend_from_slice(&list_len.to_be_bytes());
        ext.push(0);
        ext.extend_from_slice(&name_len.to_be_bytes());
        ext.extend_from_slice(host);
        let mut hs = Vec::new();
        hs.push(0x01);
        let body_len = 2 + 32 + 1 + 2 + 2 + 1 + 1 + 2 + ext.len();
        hs.push((body_len >> 16) as u8);
        hs.push((body_len >> 8) as u8);
        hs.push(body_len as u8);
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
    fn parses_valid_client_hello_with_sni() {
        let hello = client_hello(b"example.com");
        let i = parse_tls_client_hello(&hello).unwrap();
        assert_eq!(i.sni, Some(&b"example.com"[..]));
        assert_eq!(i.server_name_list_len, 14);
        assert!(!i.has_ech);
    }

    #[test]
    fn invalid_utf8_sni_is_returned_as_bytes() {
        let hello = client_hello(&[0xff, 0xfe, 0x41]);
        let i = parse_tls_client_hello(&hello).unwrap();
        assert_eq!(i.sni, Some(&[0xff, 0xfe, 0x41][..]));
    }

    #[test]
    fn truncated_and_bogus_inputs_do_not_panic() {
        let prefix = [0x16u8, 0x03, 0x01, 0, 0, 0, 0, 0, 0];
        for n in 0..=prefix.len() {
            assert!(parse_tls_client_hello(&prefix[..n]).is_none());
        }
        assert!(parse_tls_client_hello(&[]).is_none());
        assert!(parse_tls_client_hello(&[0u8; 64]).is_none());
        assert!(parse_quic_initial(&[]).is_none());
        assert!(parse_quic_initial(&[0xff; 32]).is_none());
    }

    #[test]
    fn overflow_extension_length_is_rejected() {
        let mut hello = client_hello(b"a.example");
        // Испортим длину extensions на 0xFFFF.
        let n = hello.len();
        hello[n - 2] = 0xff;
        hello[n - 1] = 0xff;
        let _ = parse_tls_client_hello(&hello); // не паника, не важно Some/None
    }

    #[test]
    fn quic_initial_with_crypto_frame() {
        let mut p = vec![0xc0, 0, 0, 0, 1]; // version 1
        p.push(4); // dcid len
        p.extend_from_slice(&[1, 2, 3, 4]);
        p.push(0); // scid len
        p.push(0); // token len
        p.push(10); // payload len
        p.extend_from_slice(&[0x06, 0x00, 0x03, b'a', b'b', b'c']);
        p.extend_from_slice(&[0x00, 0x00]);
        let q = parse_quic_initial(&p).unwrap();
        assert_eq!(q.version, 1);
        assert_eq!(q.dcid, &[1, 2, 3, 4]);
        assert_eq!(q.crypto, Some(&b"abc"[..]));
        assert_eq!(q.crypto_frames, 1);
    }

    #[test]
    fn varint_and_helpers() {
        assert_eq!(read_varint(&[0x25], 0), Some((0x25, 1)));
        assert_eq!(read_varint(&[0x40, 0x25], 0), Some((0x25, 2)));
        assert_eq!(read_varint(&[], 0), None);
        assert_eq!(add(usize::MAX, 1), None);
        assert_eq!(slice_at(&[1, 2, 3], 1, 2), Some(&[2, 3][..]));
        assert_eq!(slice_at(&[1], 1, 99), None);
        assert_eq!(u16_at(&[0x12, 0x34], 0), Some(0x1234));
        assert_eq!(u32_at(&[1, 2, 3, 4], 0), Some(0x0102_0304));
    }

    fn hello_with_extensions(exts: &[(u16, &[u8])]) -> Vec<u8> {
        let mut ext = Vec::new();
        for (kind, data) in exts {
            ext.extend_from_slice(&kind.to_be_bytes());
            ext.extend_from_slice(&(data.len() as u16).to_be_bytes());
            ext.extend_from_slice(data);
        }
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
    fn client_hello_covers_alpn_ech_and_length_errors() {
        let hello = hello_with_extensions(&[(0x0010, &[0, 1, 1, b'h']), (0xfe0d, &[1, 2, 3])]);
        let i = parse_tls_client_hello(&hello).unwrap();
        assert_eq!(i.alpn, Some(&b"h"[..]));
        assert!(i.has_ech);

        let zero = hello_with_extensions(&[(0x0000, &[])]);
        assert!(parse_tls_client_hello(&zero).is_some());

        let mut bad_hs = client_hello(b"x");
        bad_hs[6..9].copy_from_slice(&[0xff, 0xff, 0xff]);
        assert!(parse_tls_client_hello(&bad_hs).is_none());

        let mut bad_ext = client_hello(b"x");
        bad_ext[50..52].copy_from_slice(&[0xff, 0xff]);
        assert!(parse_tls_client_hello(&bad_ext).is_none());

        let mut bad_len = hello_with_extensions(&[(0x0010, &[0, 1, 1, b'h'])]);
        bad_len[54..56].copy_from_slice(&[0xff, 0xff]);
        assert!(parse_tls_client_hello(&bad_len).is_none());
    }

    #[test]
    fn deterministic_fuzz_sweep_never_panics() {
        let n = deterministic_no_panic_sweep(0xDEAD_BEEF, 3000);
        let _ = n;
    }
}
