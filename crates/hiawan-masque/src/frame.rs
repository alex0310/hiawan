//! HTTP/3 кадры (RFC 9114) и датаграммы CONNECT-IP (RFC 9297/9484).
//! Сборка — как в steer/wbmq.c: управляющий поток с SETTINGS
//! `{H3_DATAGRAM(0x33)=1, 0x276=1}`, QPACK-потоки с префиксами 0x02/0x03,
//! кадр HEADERS на первом двустороннем потоке; датаграмма —
//! `Quarter Stream ID + Context ID(0) + IP-пакет`.

use crate::varint::{get_varint, put_varint};

/// Типы кадров HTTP/3, которые здесь нужны.
pub const H3_DATA: u64 = 0x00;
pub const H3_HEADERS: u64 = 0x01;
pub const H3_SETTINGS: u64 = 0x04;
/// Префикс управляющего потока HTTP/3 (RFC 9114, 7.2.4).
pub const H3_CONTROL_PREFIX: u8 = 0x00;
/// Настройка H3_DATAGRAM (RFC 9220): включаем приём датаграмм.
pub const H3_DATAGRAM: u64 = 0x33;
/// Метка Cloudflare (steer: `SETTINGS {H3_DATAGRAM=1, 0x276=1}`).
pub const CF_SETTINGS_MARK: u64 = 0x276;

/// Префиксы потоков QPACK: энкодер 0x02, декодер 0x03.
pub const QPACK_ENCODER_PREFIX: u8 = 0x02;
pub const QPACK_DECODER_PREFIX: u8 = 0x03;

/// Первый кадр управляющего потока: префикс + SETTINGS c двумя записями.
pub fn control_stream_settings() -> Vec<u8> {
    let mut set = Vec::with_capacity(8);
    let mut tmp = [0u8; 8];
    let n = put_varint(&mut tmp, H3_DATAGRAM);
    set.extend_from_slice(&tmp[..n]);
    let n = put_varint(&mut tmp, 1);
    set.extend_from_slice(&tmp[..n]);
    let n = put_varint(&mut tmp, CF_SETTINGS_MARK);
    set.extend_from_slice(&tmp[..n]);
    let n = put_varint(&mut tmp, 1);
    set.extend_from_slice(&tmp[..n]);
    let mut out = Vec::with_capacity(2 + set.len());
    out.push(H3_CONTROL_PREFIX);
    let n = put_varint(&mut tmp, H3_SETTINGS);
    out.extend_from_slice(&tmp[..n]);
    let n = put_varint(&mut tmp, set.len() as u64);
    out.extend_from_slice(&tmp[..n]);
    out.extend_from_slice(&set);
    out
}

/// Кадр HEADERS с готовым блоком полей.
pub fn headers_frame(block: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(block.len() + 9);
    let mut tmp = [0u8; 8];
    let n = put_varint(&mut tmp, H3_HEADERS);
    out.extend_from_slice(&tmp[..n]);
    let n = put_varint(&mut tmp, block.len() as u64);
    out.extend_from_slice(&tmp[..n]);
    out.extend_from_slice(block);
    out
}

/// Один кадр из начала `p`; `None` — кадр ещё не целиком.
/// Возвращает `(тип, длина, полезная нагрузка, всего занято)`.
pub fn take_frame(p: &[u8]) -> Option<(u64, usize, &[u8], usize)> {
    let (ft, a) = get_varint(p)?;
    let (len, b) = get_varint(&p[a..])?;
    let len = len as usize;
    if p.len() < a + b + len {
        return None;
    }
    Some((ft, len, &p[a + b..a + b + len], a + b + len))
}

/// Датаграмма CONNECT-IP с произвольным Context ID (для тестов и будущих
/// расширений): `Quarter Stream ID` + `ctx` + пакет.
pub fn connect_datagram_ctx(qsid: u64, ctx: u64, packet: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(packet.len() + 9);
    let mut tmp = [0u8; 8];
    let n = put_varint(&mut tmp, qsid);
    out.extend_from_slice(&tmp[..n]);
    let n = put_varint(&mut tmp, ctx);
    out.extend_from_slice(&tmp[..n]);
    out.extend_from_slice(packet);
    out
}

/// Датаграмма CONNECT-IP: `Quarter Stream ID` потока запроса + `Context ID 0`
/// + сам пакет (RFC 9484, п. 4.3). `qsid = stream_id / 4`.
pub fn connect_datagram(qsid: u64, packet: &[u8]) -> Vec<u8> {
    connect_datagram_ctx(qsid, 0, packet)
}

/// Разбор датаграммы сервера: `(qsid, ctx, пакет)`; `None` — не наш поток/контекст.
pub fn parse_datagram(d: &[u8], want_qsid: u64) -> Option<(u64, u64, &[u8])> {
    let (qsid, a) = get_varint(d)?;
    if qsid != want_qsid {
        return None;
    }
    let (ctx, b) = get_varint(&d[a..])?;
    if ctx != 0 {
        return None;
    }
    Some((qsid, ctx, &d[a + b..]))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn settings_frame_shape() {
        let b = control_stream_settings();
        assert_eq!(b[0], H3_CONTROL_PREFIX);
        let (ft, len, payload, used) = take_frame(&b[1..]).unwrap();
        assert_eq!(ft, H3_SETTINGS);
        assert_eq!(len, payload.len());
        assert_eq!(used, b.len() - 1);
        // Две пары varint: 0x33=1 и 0x276=1.
        assert_eq!(get_varint(payload).unwrap().0, H3_DATAGRAM);
        let off = get_varint(payload).unwrap().1;
        assert_eq!(get_varint(&payload[off..]).unwrap().0, 1);
        let off = off + get_varint(&payload[off..]).unwrap().1;
        assert_eq!(get_varint(&payload[off..]).unwrap().0, CF_SETTINGS_MARK);
    }

    #[test]
    fn frame_roundtrip_and_partial() {
        let h = headers_frame(b"ABCD");
        let (ft, len, payload, used) = take_frame(&h).unwrap();
        assert_eq!((ft, len, payload), (H3_HEADERS, 4, b"ABCD".as_slice()));
        assert_eq!(used, h.len());
        assert_eq!(take_frame(&h[..h.len() - 1]), None); // не целиком
        assert_eq!(take_frame(&[]), None);
        // DATA до заголовков различается по типу.
        assert_eq!(take_frame(&h).unwrap().0, H3_HEADERS);
        assert_ne!(H3_DATA, H3_HEADERS);
    }

    #[test]
    fn datagram_roundtrip_filters_stream_and_context() {
        let pkt = [0x45, 0, 0, 1, 2, 3];
        let d = connect_datagram(3, &pkt);
        let (qsid, ctx, back) = parse_datagram(&d, 3).unwrap();
        assert_eq!((qsid, ctx), (3, 0));
        assert_eq!(back, pkt.as_slice());
        // Чужой поток и контекст ≠ 0 отбрасываются.
        assert!(parse_datagram(&d, 4).is_none());
        let ctx5 = connect_datagram_ctx(3, 5, &pkt);
        assert!(parse_datagram(&ctx5, 3).is_none());
        assert!(parse_datagram(&[], 3).is_none());
        assert!(parse_datagram(&[0x3f], 3).is_none());
    }

    #[test]
    fn qsid_of_first_bidi_stream() {
        // Первый двусторонний поток клиента = 0; Quarter Stream ID = 0.
        let d = connect_datagram(0, b"ip");
        assert_eq!(&d[..2], &[0x00, 0x00]);
        assert_eq!(parse_datagram(&d, 0).unwrap().2, b"ip".as_slice());
    }
}
