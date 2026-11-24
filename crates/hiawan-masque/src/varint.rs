//! Целые QUIC (RFC 9000, п. 16).

/// Максимальное значение varint (2^62-1).
pub const VARINT_MAX: u64 = 0x3FFF_FFFF_FFFF_FFFF;

/// Кодирует `v` как QUIC varint; возвращается `[байты, длина]` в буфере.
/// Срез `out` обязан вмещать до 8 байт.
pub fn put_varint(out: &mut [u8], v: u64) -> usize {
    if v < 64 {
        out[0] = v as u8;
        1
    } else if v < 16384 {
        out[0] = 0x40 | (v >> 8) as u8;
        out[1] = v as u8;
        2
    } else if v < 1 << 30 {
        out[0] = 0x80 | (v >> 24) as u8;
        out[1] = (v >> 16) as u8;
        out[2] = (v >> 8) as u8;
        out[3] = v as u8;
        4
    } else if v <= VARINT_MAX {
        out[0] = 0xc0 | (v >> 56) as u8;
        for (i, slot) in out.iter_mut().enumerate() {
            *slot = (*slot & 0xc0) | (v >> (8 * (7 - i))) as u8;
        }
        8
    } else {
        0
    }
}

/// Длина varint по первому байту (None — не хватает байт).
pub fn varint_len(first: u8) -> usize {
    1usize << (first >> 6)
}

/// Читает varint из начала `p`; `None` — байт меньше длины или значение
/// больше `VARINT_MAX`.
pub fn get_varint(p: &[u8]) -> Option<(u64, usize)> {
    if p.is_empty() {
        return None;
    }
    let len = varint_len(p[0]);
    if p.len() < len {
        return None;
    }
    let mut v = u64::from(p[0] & 0x3f);
    for b in &p[1..len] {
        v = (v << 8) | u64::from(*b);
    }
    (v <= VARINT_MAX).then_some((v, len))
}

/// Длина байтов varint для значения (сколько займёт кодировка).
pub fn varint_size(v: u64) -> usize {
    match v {
        0..=63 => 1,
        64..=16383 => 2,
        16384..=1073741823 => 4,
        _ => 8,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn roundtrip_all_widths() {
        let cases: [(u64, [u8; 8], usize); 5] = [
            (0, [0x00, 0, 0, 0, 0, 0, 0, 0], 1),
            (63, [0x3f, 0, 0, 0, 0, 0, 0, 0], 1),
            (16383, [0x7f, 0xff, 0, 0, 0, 0, 0, 0], 2),
            (494878333, [0x9d, 0, 0, 0, 0, 0, 0, 0], 4),
            (
                VARINT_MAX,
                [0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff],
                8,
            ),
        ];
        for (v, mut buf, want_len) in cases {
            let n = put_varint(&mut buf, v);
            assert_eq!(n, want_len);
            let (back, l) = get_varint(&buf).unwrap();
            assert_eq!(back, v);
            assert_eq!(l, want_len);
            assert_eq!(varint_size(v), want_len);
            assert_eq!(varint_len(buf[0]), want_len);
        }
    }

    #[test]
    fn encoded_examples_from_rfc() {
        // RFC 9000, п. 16: канонические примеры кодирования.
        let pairs: [(u64, [u8; 8], usize); 4] = [
            (64, [0x40, 0x40, 0, 0, 0, 0, 0, 0], 2),
            (16383, [0x7f, 0xff, 0, 0, 0, 0, 0, 0], 2),
            (494878333, [0x9d, 0x7f, 0x3e, 0x7d, 0, 0, 0, 0], 4),
            (
                151288809941952652,
                [0xc2, 0x19, 0x7c, 0x5e, 0xff, 0x14, 0xe8, 0x8c],
                8,
            ),
        ];
        for (v, raw, want) in pairs {
            let mut buf = [0u8; 8];
            let n = put_varint(&mut buf, v);
            assert_eq!(n, want);
            assert_eq!(&buf[..n], &raw[..n]);
            assert_eq!(get_varint(&buf[..n]), Some((v, n)));
        }
    }

    #[test]
    fn rejects_bad_input() {
        assert_eq!(get_varint(&[]), None);
        assert_eq!(get_varint(&[0x25]), Some((0x25, 1)));
        assert_eq!(get_varint(&[0x7f]), None); // 2 байта, а есть 1
        assert_eq!(put_varint(&mut [0u8; 8], VARINT_MAX + 1), 0);
        assert_eq!(varint_size(64), 2);
    }
}
