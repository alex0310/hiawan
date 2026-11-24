//! QPACK-lite: только то, что нужно Extended CONNECT (RFC 9204).
//! Энкодер — статические ссылки и литералы без Хаффмана (как в steer/wbmq.c:
//! `qf_nameref`/`qf_literal`); декодер — чтение `:status` из ответа,
//! включая трёхзначные цифры в кодировке Хаффмана HPACK (RFC 7541, прил. B).

/// Целое с префиксом `nbits` бит; `first` — старшие биты первого байта.
fn put_prefix(out: &mut [u8], first: u8, nbits: u8, v: u64) -> usize {
    let max = (1u64 << nbits) - 1;
    if v < max {
        out[0] = first | v as u8;
        return 1;
    }
    out[0] = first | max as u8;
    let mut rest = v - max;
    let mut n = 1usize;
    while rest >= 128 {
        out[n] = 0x80 | (rest & 0x7f) as u8;
        rest >>= 7;
        n += 1;
    }
    out[n] = rest as u8;
    n + 1
}

/// Читает целое с префиксом `nbits`; `None` — байт меньше длины.
fn get_prefix(p: &[u8], nbits: u8) -> Option<(u64, usize)> {
    if p.is_empty() {
        return None;
    }
    let max = (1u64 << nbits) - 1;
    let mut x = u64::from(p[0] & max as u8);
    if x < max {
        return Some((x, 1));
    }
    let mut sh = 0u32;
    for (i, b) in p.iter().enumerate().skip(1).take(8) {
        x += u64::from(b & 0x7f) << sh;
        sh += 7;
        if b & 0x80 == 0 {
            return Some((x, i + 1));
        }
    }
    None
}

/// Строка без Хаффмана: длина с префиксом `pbits`, затем байты.
fn put_str(out: &mut [u8], first: u8, pbits: u8, s: &str) -> usize {
    let b = s.as_bytes();
    let n = put_prefix(out, first, pbits, b.len() as u64);
    out[n..n + b.len()].copy_from_slice(b);
    n + b.len()
}

/// Блок полей запроса Extended CONNECT (см. steer/wbmq.c, `connect_fields`):
/// `:method CONNECT`, `:protocol cf-connect-ip`, `:scheme https`,
/// `:authority` — целевой хост, `:path /`, `capsule-protocol: ?1`,
/// пустой `user-agent` — как у клиента Cloudflare.
pub fn connect_headers(authority: &str, protocol: &str) -> Vec<u8> {
    let mut out = Vec::with_capacity(128);
    out.push(0x00); // Required Insert Count
    out.push(0x00); // Delta Base
    out.push(0xc0 | 15); // :method CONNECT — статическая 15
    let mut tmp = [0u8; 64];
    let n = put_str(&mut tmp, 0x20, 3, ":protocol");
    out.extend_from_slice(&tmp[..n]);
    let n = put_str(&mut tmp, 0x00, 7, protocol);
    out.extend_from_slice(&tmp[..n]);
    out.push(0xc0 | 23); // :scheme https — статическая 23
    let n = put_prefix(&mut tmp, 0x50, 4, 0); // :authority — статическая 0
    out.extend_from_slice(&tmp[..n]);
    let n = put_str(&mut tmp, 0x00, 7, authority);
    out.extend_from_slice(&tmp[..n]);
    out.push(0xc0 | 1); // :path / — статическая 1
    for (name, val) in [("capsule-protocol", "?1"), ("user-agent", "")] {
        let n = put_str(&mut tmp, 0x20, 3, name);
        out.extend_from_slice(&tmp[..n]);
        let n = put_str(&mut tmp, 0x00, 7, val);
        out.extend_from_slice(&tmp[..n]);
    }
    out
}

/// `:status` из статической таблицы QPACK; `-1` — не таблица.
fn status_static(idx: u64) -> i32 {
    const T: &[(u64, i32)] = &[
        (24, 103),
        (25, 200),
        (26, 304),
        (27, 404),
        (28, 503),
        (63, 100),
        (64, 204),
        (65, 206),
        (66, 302),
        (67, 400),
        (68, 403),
        (69, 421),
        (70, 425),
        (71, 500),
    ];
    T.iter()
        .find(|(i, _)| *i == idx)
        .map(|(_, st)| *st)
        .unwrap_or(-1)
}

/// Цифры кодом Хаффмана HPACK (только `0-9`, как у steer для `:status`).
fn huff_digits(p: &[u8]) -> Option<String> {
    let mut out = String::new();
    let mut bits = 0usize;
    let mut acc: u32 = 0;
    for &b in p {
        acc = (acc << 8) | u32::from(b);
        bits += 8;
        while bits >= 5 {
            let c5 = (acc >> (bits - 5)) & 0x1f;
            if c5 <= 2 {
                out.push(char::from(b'0' + c5 as u8));
                bits -= 5;
                continue;
            }
            if bits < 6 {
                break;
            }
            let c6 = (acc >> (bits - 6)) & 0x3f;
            if (0x19..=0x1f).contains(&c6) {
                out.push(char::from(b'3' + (c6 - 0x19) as u8));
                bits -= 6;
                continue;
            }
            if c5 == 0x1f {
                return Some(out); // набивка единицами — конец
            }
            return None;
        }
    }
    Some(out)
}

/// Код ответа из блока полей HEADERS; `None` — не разобран.
pub fn response_status(block: &[u8]) -> Option<u16> {
    let (mut p, mut used) = (block, 0usize);
    let (_, k) = get_prefix(p, 8)?; // Required Insert Count
    used += k;
    p = &p[k..];
    let (_, k) = get_prefix(p, 7)?; // Delta Base
    used += k;
    p = &p[k..];
    let _ = used;
    while !p.is_empty() {
        if p[0] & 0xc0 == 0xc0 {
            // Индексированное поле статической таблицы.
            let (idx, k) = get_prefix(p, 6)?;
            let st = status_static(idx);
            if st > 0 {
                return Some(st as u16);
            }
            p = &p[k..];
            continue;
        }
        if p[0] & 0xc0 == 0x40 {
            // Имя по ссылке: старший полубит — статическая таблица.
            let is_static = p[0] & 0x10 != 0;
            let (idx, k) = get_prefix(p, 4)?;
            let is_status = is_static && ((24..=28).contains(&idx) || (63..=71).contains(&idx));
            p = &p[k..];
            let huff = p[0] & 0x80 != 0;
            let (l, k) = get_prefix(p, 7)?;
            if p.len() < k + l as usize {
                return None;
            }
            let val = &p[k..k + l as usize];
            if is_status {
                let d = if huff {
                    huff_digits(val)?
                } else {
                    (l == 3)
                        .then(|| core::str::from_utf8(val).ok())??
                        .to_string()
                };
                return d.parse().ok();
            }
            p = &p[k + l as usize..];
            continue;
        }
        return None; // прочие формы до :status не ждём
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn connect_block_shape_matches_steer() {
        let b = connect_headers("cloudflareaccess.com", "cf-connect-ip");
        assert_eq!(b[0], 0x00);
        assert_eq!(b[1], 0x00);
        assert_eq!(b[2], 0xcf); // :method CONNECT
        assert!(b.windows(9).any(|w| w == b":protocol"));
        assert!(b.windows(13).any(|w| w == b"cf-connect-ip"));
        assert!(b.windows(20).any(|w| w == b"cloudflareaccess.com"));
        assert!(b.windows(16).any(|w| w == b"capsule-protocol"));
    }

    #[test]
    fn prefix_roundtrip() {
        let mut buf = [0u8; 16];
        for v in [0u64, 1, 14, 15, 16, 127, 128, 300] {
            let n = put_prefix(&mut buf, 0x00, 4, v);
            assert_eq!(get_prefix(&buf[..n + 1], 4), Some((v, n)));
        }
        assert_eq!(put_str(&mut buf, 0x00, 7, "abc"), 4);
        assert_eq!(&buf[..4], &[0x03, b'a', b'b', b'c']);
    }

    #[test]
    fn status_from_static_index() {
        let mut b = vec![0x00, 0x00, 0xd9]; // Required 0, Delta 0, idx 25
        b.push(0xa0); // набор единиц не нужен: блок кончился
        assert_eq!(response_status(&b), Some(200));
        assert_eq!(response_status(&[0x00, 0x00, 0xd8]), Some(103));
        assert_eq!(response_status(&[0x00, 0x00, 0x91]), None);
        assert_eq!(response_status(&[]), None);
    }

    #[test]
    fn status_from_name_ref_literal() {
        // :status через name-ref (статический idx 24) и литеральное значение.
        // Хаффман «200»: '2'=00010 '0'=00000 '0'=00000 + набивка → 0x10 0x01.
        let h = [0x00, 0x00, 0x5f, 0x09, 0x82, 0x10, 0x01, 0xff];
        assert_eq!(response_status(&h), Some(200));
        // То же без Хаффмана.
        let p = [0x00, 0x00, 0x5f, 0x09, 0x03, b'2', b'0', b'0'];
        assert_eq!(response_status(&p), Some(200));
        // Значение не из трёх цифр не разбирается.
        let bad = [0x00, 0x00, 0x5f, 0x09, 0x04, b'2', b'0', b'0', b'0'];
        assert_eq!(response_status(&bad), None);
        // Чужое имя (idx 3) не путается с :status.
        let other = [0x00, 0x00, 0x53, 0x03, b'2', b'0', b'0'];
        assert_eq!(response_status(&other), None);
    }

    #[test]
    fn huff_digits_only() {
        assert_eq!(huff_digits(&[0x10, 0x01]).as_deref(), Some("200"));
        assert_eq!(huff_digits(&[0xff, 0xff]).as_deref(), Some(""));
        assert_eq!(huff_digits(&[0x07]).as_deref(), Some("0"));
        assert_eq!(huff_digits(&[0x7c]).as_deref(), Some("9"));
        assert_eq!(huff_digits(&[0x3c]), None); // не цифра
        assert_eq!(huff_digits(&[]).as_deref(), Some(""));
    }
}
