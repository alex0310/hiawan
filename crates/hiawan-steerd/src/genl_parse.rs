//! Чистый разбор netlink-кадров и чтение ответов ядра.
//! Вынесено из `genl.rs`, чтобы тот оставался в пределе 500 строк.

use super::*;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PacketEvent {
    pub ct_id: u32,
    pub packet_num: u8,
    pub payload: Vec<u8>,
    /// Оригинальный 5-tuple из conntrack (атрибуты 7..12 UAPI). При отсутствии
    /// атрибутов (старый kmod) остаются нули/IPv4 — совпадения с DNS-кэшем нет.
    pub src_ip: [u8; 16],
    pub dst_ip: [u8; 16],
    pub src_port: u16,
    pub dst_port: u16,
    pub l4_proto: u8,
    pub l3_family: u8,
}

/// Разбор атрибутов внутри полезной нагрузки genl-сообщения.
pub fn parse_attrs(payload: &[u8]) -> Result<Vec<(u16, Vec<u8>)>, GenlError> {
    let mut attrs = Vec::new();
    let mut off = 0usize;
    while off + 4 <= payload.len() {
        let len = u16::from_le_bytes([payload[off], payload[off + 1]]) as usize;
        let attr_type = u16::from_le_bytes([payload[off + 2], payload[off + 3]]);
        if len < 4 || off + len > payload.len() {
            return Err(GenlError::BadMessage);
        }
        attrs.push((attr_type, payload[off + 4..off + len].to_vec()));
        off += align4(len);
    }
    Ok(attrs)
}

fn copy_ip(out: &mut [u8; 16], v: &[u8]) {
    match v.len() {
        4 => out[..4].copy_from_slice(v),
        16 => out.copy_from_slice(v),
        _ => {}
    }
}

/// Разбор `HIAWAN_CMD_PACKET_EVENT`. Возвращает None, если команда другая.
pub fn parse_packet_event(frame: &[u8]) -> Result<Option<PacketEvent>, GenlError> {
    if frame.len() < NLMSG_HDR_LEN + GENL_HDR_LEN {
        return Err(GenlError::TooShort);
    }
    let len_bytes = frame.get(0..4).ok_or(GenlError::TooShort)?;
    let total =
        u32::from_le_bytes([len_bytes[0], len_bytes[1], len_bytes[2], len_bytes[3]]) as usize;
    if total > frame.len() || total < NLMSG_HDR_LEN + GENL_HDR_LEN {
        return Err(GenlError::BadMessage);
    }
    let cmd = frame[NLMSG_HDR_LEN];
    if cmd != HIAWAN_CMD_PACKET_EVENT {
        return Ok(None);
    }
    let attrs = parse_attrs(&frame[NLMSG_HDR_LEN + GENL_HDR_LEN..total])?;
    let mut ct_id = 0u32;
    let mut packet_num = 0u8;
    let mut payload = Vec::new();
    let mut src_ip = [0u8; 16];
    let mut dst_ip = [0u8; 16];
    let mut src_port = 0u16;
    let mut dst_port = 0u16;
    let mut l4_proto = 0u8;
    let mut l3_family = 2u8; // AF_INET — совместимо со старым kmod без tuple-атрибутов.
    for (t, v) in attrs {
        match t {
            HIAWAN_ATTR_CT_ID if v.len() == 4 => {
                ct_id = u32::from_le_bytes([v[0], v[1], v[2], v[3]]);
            }
            HIAWAN_ATTR_PACKET_NUM if !v.is_empty() => packet_num = v[0],
            HIAWAN_ATTR_PAYLOAD => {
                payload.extend_from_slice(&v[..v.len().min(HIAWAN_MAX_INSPECT_BYTES)]);
            }
            HIAWAN_ATTR_SRC_IP => copy_ip(&mut src_ip, &v),
            HIAWAN_ATTR_DST_IP => copy_ip(&mut dst_ip, &v),
            HIAWAN_ATTR_SRC_PORT if v.len() >= 2 => {
                src_port = u16::from_le_bytes([v[0], v[1]]);
            }
            HIAWAN_ATTR_DST_PORT if v.len() >= 2 => {
                dst_port = u16::from_le_bytes([v[0], v[1]]);
            }
            HIAWAN_ATTR_L4_PROTO if !v.is_empty() => l4_proto = v[0],
            HIAWAN_ATTR_L3_FAMILY if !v.is_empty() => l3_family = v[0],
            _ => {}
        }
    }
    Ok(Some(PacketEvent {
        ct_id,
        packet_num,
        payload,
        src_ip,
        dst_ip,
        src_port,
        dst_port,
        l4_proto,
        l3_family,
    }))
}

/// Разбор `NLMSG_ERROR`: (seq, errno). errno < 0 — ошибка ядра,
/// 0 — положительная ack (при `NLM_F_ACK`).
pub fn parse_nl_error(frame: &[u8]) -> Option<(u32, i32)> {
    if frame.len() < NLMSG_HDR_LEN + 4 {
        return None;
    }
    let ty = u16::from_le_bytes([frame[4], frame[5]]);
    if ty != NLMSG_ERROR {
        return None;
    }
    let seq = u32::from_le_bytes([frame[8], frame[9], frame[10], frame[11]]);
    let errno = i32::from_le_bytes([
        frame[NLMSG_HDR_LEN],
        frame[NLMSG_HDR_LEN + 1],
        frame[NLMSG_HDR_LEN + 2],
        frame[NLMSG_HDR_LEN + 3],
    ]);
    Some((seq, errno))
}

pub fn parse_ctrl_family_id(frame: &[u8]) -> Option<u16> {
    if frame.len() < NLMSG_HDR_LEN + GENL_HDR_LEN {
        return None;
    }
    let total = u32::from_le_bytes(frame[0..4].try_into().ok()?) as usize;
    if total > frame.len() {
        return None;
    }
    let attrs = parse_attrs(&frame[NLMSG_HDR_LEN + GENL_HDR_LEN..total]).ok()?;
    for (t, v) in attrs {
        if t == CTRL_ATTR_FAMILY_ID && v.len() >= 2 {
            return Some(u16::from_le_bytes([v[0], v[1]]));
        }
    }
    None
}

/// Тонкий неблокирующий клиент. Реальные syscalls вынесены сюда; бизнес-логики нет.
/// Прочитать ответы на запрос с `seq`. События kmod не теряются: они
/// складываются в `pending` и возвращаются `poll_once()`.
pub fn read_replies(fd: i32, seq: u32, pending: &mut Vec<Vec<u8>>) -> Option<i32> {
    for _ in 0..32 {
        let mut buf = [0u8; 16 * 1024];
        let n = unsafe {
            libc::recv(
                fd,
                buf.as_mut_ptr() as *mut libc::c_void,
                buf.len(),
                libc::MSG_DONTWAIT,
            )
        };
        if n <= 0 {
            break;
        }
        let frame = &buf[..n as usize];
        let mut off = 0usize;
        while off + NLMSG_HDR_LEN <= frame.len() {
            let b = &frame[off..off + 4];
            let total = u32::from_le_bytes([b[0], b[1], b[2], b[3]]) as usize;
            if total < NLMSG_HDR_LEN || off + total > frame.len() {
                break;
            }
            let chunk = frame[off..off + total].to_vec();
            if let Some((err_seq, errno)) = parse_nl_error(&chunk) {
                if err_seq == seq && errno != 0 {
                    return Some(errno);
                }
            } else {
                pending.push(chunk);
            }
            off += align4(total);
        }
    }
    None
}
