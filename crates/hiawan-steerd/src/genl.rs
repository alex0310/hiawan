//! Клиент Generic Netlink `HIAWAN_GENL` для `epoll`-цикла (§23 ТЗ).
//! Чистые билдеры/парсеры сообщений отделены от syscalls, чтобы всё
//! покрывалось unit-тестами без загруженного `kmod-hiawan`.

use core::fmt;
use std::vec::Vec;

pub const HIAWAN_GENL_NAME: &str = "HIAWAN_GENL";
pub const HIAWAN_GENL_VERSION: u8 = 1;

pub const HIAWAN_CMD_REGISTER: u8 = 1;
pub const HIAWAN_CMD_PACKET_EVENT: u8 = 2;
pub const HIAWAN_CMD_SET_VERDICT: u8 = 3;

pub const HIAWAN_ATTR_CT_ID: u16 = 1;
pub const HIAWAN_ATTR_PACKET_NUM: u16 = 2;
pub const HIAWAN_ATTR_PAYLOAD: u16 = 3;
pub const HIAWAN_ATTR_ROUTE_ID: u16 = 4;
pub const HIAWAN_ATTR_DPI_TAG: u16 = 5;
pub const HIAWAN_ATTR_FLAGS: u16 = 6;
pub const HIAWAN_ATTR_SRC_IP: u16 = 7;
pub const HIAWAN_ATTR_DST_IP: u16 = 8;
pub const HIAWAN_ATTR_SRC_PORT: u16 = 9;
pub const HIAWAN_ATTR_DST_PORT: u16 = 10;
pub const HIAWAN_ATTR_L4_PROTO: u16 = 11;
pub const HIAWAN_ATTR_L3_FAMILY: u16 = 12;

pub const HIAWAN_MAX_INSPECT_BYTES: usize = 1500;
pub const HIAWAN_MAX_INSPECT_PACKETS: u8 = 5;
pub const HIAWAN_VERDICT_BYPASS: u8 = 0x01;
pub const HIAWAN_VERDICT_DROP: u8 = 0x02;

pub const NETLINK_GENERIC: i32 = 16;
pub const GENL_ID_CTRL: u16 = 0x10;
pub const CTRL_CMD_GETFAMILY: u8 = 3;
pub const CTRL_ATTR_FAMILY_ID: u16 = 1;
pub const CTRL_ATTR_FAMILY_NAME: u16 = 2;
pub const NLM_F_REQUEST: u16 = 1;
pub const NLMSG_ALIGNTO: usize = 4;

pub const UAPI_HEADER: &str = include_str!("../../../include/hiawan_uapi.h");

pub fn align4(n: usize) -> usize {
    (n + NLMSG_ALIGNTO - 1) & !(NLMSG_ALIGNTO - 1)
}

#[repr(C)]
#[derive(Debug, Clone, Copy)]
pub struct NlMsgHdr {
    pub len: u32,
    pub msg_type: u16,
    pub flags: u16,
    pub seq: u32,
    pub pid: u32,
}

#[repr(C)]
#[derive(Debug, Clone, Copy)]
pub struct GenlMsgHdr {
    pub cmd: u8,
    pub version: u8,
    pub reserved: u16,
}

pub const NLMSG_HDR_LEN: usize = core::mem::size_of::<NlMsgHdr>();
pub const GENL_HDR_LEN: usize = core::mem::size_of::<GenlMsgHdr>();

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum GenlError {
    Io(&'static str),
    NotReady,
    BadMessage,
    TooShort,
}

impl fmt::Display for GenlError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            GenlError::Io(s) => write!(f, "netlink: {s}"),
            GenlError::NotReady => write!(f, "family_id не резолвлен"),
            GenlError::BadMessage => write!(f, "битый netlink-кадр"),
            GenlError::TooShort => write!(f, "усечённый netlink-кадр"),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RecvAction {
    Data,
    WouldBlock,
    /// ENOBUFS: ядро потеряло событие — НЕ падаем, продолжаем цикл.
    Enobufs,
}

pub fn handle_recv_errno(errno: i32) -> RecvAction {
    match errno {
        libc::EAGAIN => RecvAction::WouldBlock,
        libc::ENOBUFS => RecvAction::Enobufs,
        _ => RecvAction::WouldBlock,
    }
}

fn push_u32(buf: &mut Vec<u8>, v: u32) {
    buf.extend_from_slice(&v.to_le_bytes());
}

fn push_u16(buf: &mut Vec<u8>, v: u16) {
    buf.extend_from_slice(&v.to_le_bytes());
}

fn attr_bytes(attr_type: u16, value: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(align4(4 + value.len()));
    let len = 4 + value.len();
    push_u16(&mut out, len as u16);
    push_u16(&mut out, attr_type);
    out.extend_from_slice(value);
    while !out.len().is_multiple_of(NLMSG_ALIGNTO) {
        out.push(0);
    }
    out
}

fn finish_message(buf: &mut [u8], seq: u32) {
    let len = buf.len() as u32;
    buf[0..4].copy_from_slice(&len.to_le_bytes());
    let _ = seq;
}

fn new_message(msg_type: u16, flags: u16, seq: u32) -> Vec<u8> {
    let mut buf = Vec::new();
    push_u32(&mut buf, 0);
    push_u16(&mut buf, msg_type);
    push_u16(&mut buf, flags);
    push_u32(&mut buf, seq);
    push_u32(&mut buf, 0);
    buf
}

pub fn build_ctrl_getfamily(seq: u32) -> Vec<u8> {
    let mut buf = new_message(GENL_ID_CTRL, NLM_F_REQUEST, seq);
    buf.push(CTRL_CMD_GETFAMILY);
    buf.push(2); // CTRL_VERSION
    buf.extend_from_slice(&[0u8; 2]);
    let mut name = Vec::from(HIAWAN_GENL_NAME.as_bytes());
    name.push(0);
    buf.extend_from_slice(&attr_bytes(CTRL_ATTR_FAMILY_NAME, &name));
    finish_message(&mut buf, seq);
    buf
}

pub fn build_register(family_id: u16, seq: u32) -> Vec<u8> {
    let mut buf = new_message(family_id, NLM_F_REQUEST, seq);
    buf.push(HIAWAN_CMD_REGISTER);
    buf.push(HIAWAN_GENL_VERSION);
    buf.extend_from_slice(&[0u8; 2]);
    finish_message(&mut buf, seq);
    buf
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct VerdictMsg {
    pub ct_id: u32,
    pub route_id: u8,
    pub dpi_tag: u8,
    pub bypass: bool,
    pub drop: bool,
    /// Оригинальный tuple нужен kmod для однозначного поиска conntrack по id.
    pub src_ip: [u8; 16],
    pub dst_ip: [u8; 16],
    pub src_port: u16,
    pub dst_port: u16,
    pub l4_proto: u8,
    pub l3_family: u8,
}

impl VerdictMsg {
    /// Создать вердикт для нулевого tuple (только для тестов/заглушек).
    pub fn new(ct_id: u32, route_id: u8, dpi_tag: u8, bypass: bool, drop: bool) -> VerdictMsg {
        VerdictMsg {
            ct_id,
            route_id,
            dpi_tag,
            bypass,
            drop,
            src_ip: [0; 16],
            dst_ip: [0; 16],
            src_port: 0,
            dst_port: 0,
            l4_proto: 6,
            l3_family: 2,
        }
    }
}

impl VerdictMsg {
    pub fn flags(&self) -> u8 {
        let mut f = 0u8;
        if self.bypass {
            f |= HIAWAN_VERDICT_BYPASS;
        }
        if self.drop {
            f |= HIAWAN_VERDICT_DROP;
        }
        f
    }
}

pub fn build_set_verdict(family_id: u16, seq: u32, v: &VerdictMsg) -> Vec<u8> {
    let mut buf = new_message(family_id, NLM_F_REQUEST, seq);
    buf.push(HIAWAN_CMD_SET_VERDICT);
    buf.push(HIAWAN_GENL_VERSION);
    buf.extend_from_slice(&[0u8; 2]);
    buf.extend_from_slice(&attr_bytes(HIAWAN_ATTR_CT_ID, &v.ct_id.to_le_bytes()));
    buf.extend_from_slice(&attr_bytes(HIAWAN_ATTR_ROUTE_ID, &[v.route_id]));
    buf.extend_from_slice(&attr_bytes(HIAWAN_ATTR_DPI_TAG, &[v.dpi_tag]));
    buf.extend_from_slice(&attr_bytes(HIAWAN_ATTR_FLAGS, &[v.flags()]));
    let addr_len = if v.l3_family == 2 { 4 } else { 16 };
    buf.extend_from_slice(&attr_bytes(HIAWAN_ATTR_SRC_IP, &v.src_ip[..addr_len]));
    buf.extend_from_slice(&attr_bytes(HIAWAN_ATTR_DST_IP, &v.dst_ip[..addr_len]));
    buf.extend_from_slice(&attr_bytes(HIAWAN_ATTR_SRC_PORT, &v.src_port.to_le_bytes()));
    buf.extend_from_slice(&attr_bytes(HIAWAN_ATTR_DST_PORT, &v.dst_port.to_le_bytes()));
    buf.extend_from_slice(&attr_bytes(HIAWAN_ATTR_L4_PROTO, &[v.l4_proto]));
    buf.extend_from_slice(&attr_bytes(HIAWAN_ATTR_L3_FAMILY, &[v.l3_family]));
    finish_message(&mut buf, seq);
    buf
}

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
pub struct GenlClient {
    fd: i32,
    family_id: Option<u16>,
    seq: u32,
}

impl GenlClient {
    pub fn open() -> Result<GenlClient, GenlError> {
        let fd = unsafe {
            libc::socket(
                libc::AF_NETLINK,
                libc::SOCK_RAW | libc::SOCK_NONBLOCK | libc::SOCK_CLOEXEC,
                NETLINK_GENERIC,
            )
        };
        if fd < 0 {
            return Err(GenlError::Io("socket(NETLINK_GENERIC)"));
        }
        let mut addr: libc::sockaddr_nl = unsafe { std::mem::zeroed() };
        addr.nl_family = libc::AF_NETLINK as libc::sa_family_t;
        let rc = unsafe {
            libc::bind(
                fd,
                &addr as *const libc::sockaddr_nl as *const libc::sockaddr,
                core::mem::size_of::<libc::sockaddr_nl>() as libc::socklen_t,
            )
        };
        if rc != 0 {
            unsafe { libc::close(fd) };
            return Err(GenlError::Io("bind(AF_NETLINK)"));
        }
        Ok(GenlClient {
            fd,
            family_id: None,
            seq: 1,
        })
    }

    pub fn fd(&self) -> i32 {
        self.fd
    }

    pub fn family_id(&self) -> Option<u16> {
        self.family_id
    }

    fn next_seq(&mut self) -> u32 {
        let s = self.seq;
        self.seq = self.seq.wrapping_add(1).max(1);
        s
    }

    pub fn resolve_family(&mut self) -> Option<u16> {
        let seq = self.next_seq();
        let msg = build_ctrl_getfamily(seq);
        let n = unsafe { libc::send(self.fd, msg.as_ptr() as *const libc::c_void, msg.len(), 0) };
        if n < 0 {
            return None;
        }
        let mut buf = [0u8; 4096];
        let n = unsafe {
            libc::recv(
                self.fd,
                buf.as_mut_ptr() as *mut libc::c_void,
                buf.len(),
                libc::MSG_DONTWAIT,
            )
        };
        if n <= 0 {
            return None; // модуль не загружен / EAGAIN — не падаем
        }
        self.family_id = parse_ctrl_family_id(&buf[..n as usize]);
        self.family_id
    }

    pub fn register(&mut self) -> Result<(), GenlError> {
        let family = self.family_id.ok_or(GenlError::NotReady)?;
        let msg = build_register(family, self.next_seq());
        let n = unsafe { libc::send(self.fd, msg.as_ptr() as *const libc::c_void, msg.len(), 0) };
        if n < 0 {
            return Err(GenlError::Io("send REGISTER"));
        }
        Ok(())
    }

    pub fn set_verdict(&mut self, v: &VerdictMsg) -> Result<(), GenlError> {
        let family = self.family_id.ok_or(GenlError::NotReady)?;
        let msg = build_set_verdict(family, self.next_seq(), v);
        let n = unsafe { libc::send(self.fd, msg.as_ptr() as *const libc::c_void, msg.len(), 0) };
        if n < 0 {
            return Err(GenlError::Io("send SET_VERDICT"));
        }
        Ok(())
    }

    /// Чтение батча событий; ENOBUFS обрабатывается без падения демона.
    pub fn poll_once(&self) -> Result<Vec<PacketEvent>, GenlError> {
        let mut out = Vec::new();
        let mut buf = [0u8; 16 * 1024];
        loop {
            let n = unsafe {
                libc::recv(
                    self.fd,
                    buf.as_mut_ptr() as *mut libc::c_void,
                    buf.len(),
                    libc::MSG_DONTWAIT,
                )
            };
            if n < 0 {
                let e = std::io::Error::last_os_error().raw_os_error().unwrap_or(0);
                match handle_recv_errno(e) {
                    RecvAction::Enobufs => continue, // потеряли событие, но живём
                    _ => break,
                }
            }
            if n == 0 {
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
                if let Ok(Some(ev)) = parse_packet_event(&frame[off..off + total]) {
                    out.push(ev);
                }
                off += align4(total);
            }
        }
        Ok(out)
    }

    pub fn register_epoll(&self, epfd: i32) -> Result<(), GenlError> {
        let mut ev: libc::epoll_event = unsafe { std::mem::zeroed() };
        ev.events = libc::EPOLLIN as u32;
        ev.u64 = self.fd as u64;
        let rc = unsafe { libc::epoll_ctl(epfd, libc::EPOLL_CTL_ADD, self.fd, &mut ev) };
        if rc != 0 {
            return Err(GenlError::Io("epoll_ctl(ADD)"));
        }
        Ok(())
    }
}

impl Drop for GenlClient {
    fn drop(&mut self) {
        unsafe { libc::close(self.fd) };
    }
}

#[cfg(test)]
mod tests;
