//! Минимальный rtnetlink-клиент для ip rule/route (§19/§25).
//! Одна ответственность: сериализация RTM_*RULE/ROUTE и обмен ACK по NETLINK_ROUTE.

use crate::plugins::FptnPluginConfig;
use hiawan_core::rules::{IpRuleSpec, RouteFamily, RouteSpec};
use std::ffi::CString;
use std::fmt;
use std::io;
use std::mem;
use std::os::unix::io::RawFd;
use std::string::{String, ToString};
use std::vec::Vec;

pub const NLMSG_ALIGNTO: usize = 4;
pub const RT_TABLE_MAIN: u32 = 254;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RtError {
    Io(String),
    Ack { code: i32, msg: String },
    BadName,
    BadAddr,
    Overflow,
}

impl fmt::Display for RtError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            RtError::Io(e) => write!(f, "rtnetlink io: {e}"),
            RtError::Ack { code, msg } => write!(f, "rtnetlink ack {code}: {msg}"),
            RtError::BadName => write!(f, "некорректное имя интерфейса"),
            RtError::BadAddr => write!(f, "некорректный адрес/префикс"),
            RtError::Overflow => write!(f, "переполнение netlink-сообщения"),
        }
    }
}

impl std::error::Error for RtError {}

#[repr(C)]
#[derive(Clone, Copy, Debug, Default)]
struct NlMsgHdr {
    nlmsg_len: u32,
    nlmsg_type: u16,
    nlmsg_flags: u16,
    nlmsg_seq: u32,
    nlmsg_pid: u32,
}

#[repr(C)]
#[derive(Clone, Copy, Debug, Default)]
struct NlMsgErr {
    error: i32,
    msg: NlMsgHdr,
}

#[repr(C)]
#[derive(Clone, Copy, Debug, Default)]
struct RtMsg {
    rtm_family: u8,
    rtm_dst_len: u8,
    rtm_src_len: u8,
    rtm_tos: u8,
    rtm_table: u8,
    rtm_protocol: u8,
    rtm_scope: u8,
    rtm_type: u8,
    rtm_flags: u32,
}

#[repr(C)]
#[derive(Clone, Copy, Debug, Default)]
struct FibRuleHdr {
    family: u8,
    dst_len: u8,
    src_len: u8,
    tos: u8,
    table: u8,
    res1: u8,
    res2: u8,
    action: u8,
    flags: u32,
}

#[repr(C)]
#[derive(Clone, Copy, Debug, Default)]
struct RtAttr {
    rta_len: u16,
    rta_type: u16,
}

const NLMSG_ERROR: u16 = 2;
const NLM_F_REQUEST: u16 = 0x0001;
const NLM_F_ACK: u16 = 0x0004;
const NLM_F_CREATE: u16 = 0x0400;
const NLM_F_EXCL: u16 = 0x0200;
const NLM_F_REPLACE: u16 = 0x0100;

const RTM_NEWROUTE: u16 = 24;
const RTM_DELROUTE: u16 = 25;
const RTM_NEWRULE: u16 = 32;
const RTM_DELRULE: u16 = 33;

const RTA_DST: u16 = 1;
const RTA_OIF: u16 = 4;
const RTA_TABLE: u16 = 15;

const FRA_PRIORITY: u16 = 6;
const FRA_FWMARK: u16 = 10;
const FRA_FWMASK: u16 = 16;

const RTPROT_BOOT: u8 = 3;
const RT_SCOPE_UNIVERSE: u8 = 0;
const RTN_UNICAST: u8 = 1;
const FR_ACT_TO_TBL: u8 = 1;

fn align4(n: usize) -> usize {
    (n + NLMSG_ALIGNTO - 1) & !(NLMSG_ALIGNTO - 1)
}

fn push_attr(buf: &mut Vec<u8>, rta_type: u16, payload: &[u8]) {
    let rta_len = (mem::size_of::<RtAttr>() + payload.len()) as u16;
    let hdr = RtAttr { rta_len, rta_type };
    let hdr_bytes = unsafe {
        std::slice::from_raw_parts(&hdr as *const RtAttr as *const u8, mem::size_of::<RtAttr>())
    };
    buf.extend_from_slice(hdr_bytes);
    buf.extend_from_slice(payload);
    let pad = align4(rta_len as usize) - (rta_len as usize);
    for _ in 0..pad {
        buf.push(0);
    }
}

fn push_u32_attr(buf: &mut Vec<u8>, rta_type: u16, value: u32) {
    push_attr(buf, rta_type, &value.to_ne_bytes());
}

fn nlmsg_header(len: usize, typ: u16, flags: u16, seq: u32) -> NlMsgHdr {
    NlMsgHdr {
        nlmsg_len: len as u32,
        nlmsg_type: typ,
        nlmsg_flags: flags,
        nlmsg_seq: seq,
        nlmsg_pid: 0,
    }
}

fn finalize_msg(mut buf: Vec<u8>) -> Vec<u8> {
    let len = buf.len() as u32;
    let hdr_bytes = &mut buf[0..mem::size_of::<NlMsgHdr>()];
    hdr_bytes[0..4].copy_from_slice(&len.to_ne_bytes());
    buf
}

mod addr;
pub(crate) use addr::{parse_ipv4, parse_ipv6};

pub fn if_nametoindex(name: &str) -> Result<u32, RtError> {
    let c = CString::new(name).map_err(|_| RtError::BadName)?;
    let idx = unsafe { libc::if_nametoindex(c.as_ptr()) };
    if idx == 0 {
        Err(RtError::Io(io::Error::last_os_error().to_string()))
    } else {
        Ok(idx)
    }
}

pub fn build_rule_msg(rule: &IpRuleSpec, family: RouteFamily, add: bool, seq: u32) -> Vec<u8> {
    let mut buf = Vec::with_capacity(128);
    let typ = if add { RTM_NEWRULE } else { RTM_DELRULE };
    let flags = if add {
        NLM_F_REQUEST | NLM_F_ACK | NLM_F_CREATE | NLM_F_EXCL
    } else {
        NLM_F_REQUEST | NLM_F_ACK
    };
    let hdr = nlmsg_header(0, typ, flags, seq);
    let hdr_bytes = unsafe {
        std::slice::from_raw_parts(
            &hdr as *const NlMsgHdr as *const u8,
            mem::size_of::<NlMsgHdr>(),
        )
    };
    buf.extend_from_slice(hdr_bytes);
    let fam = match family {
        RouteFamily::V4 => libc::AF_INET as u8,
        RouteFamily::V6 => libc::AF_INET6 as u8,
    };
    let msg = FibRuleHdr {
        family: fam,
        table: if rule.table <= 255 {
            rule.table as u8
        } else {
            0
        },
        action: FR_ACT_TO_TBL,
        ..Default::default()
    };
    let msg_bytes = unsafe {
        std::slice::from_raw_parts(
            &msg as *const FibRuleHdr as *const u8,
            mem::size_of::<FibRuleHdr>(),
        )
    };
    buf.extend_from_slice(msg_bytes);
    if rule.table > 255 {
        push_u32_attr(&mut buf, RTA_TABLE, rule.table);
    }
    push_u32_attr(&mut buf, FRA_PRIORITY, rule.priority);
    push_u32_attr(&mut buf, FRA_FWMARK, rule.fwmark());
    push_u32_attr(&mut buf, FRA_FWMASK, rule.fwmark_mask);
    finalize_msg(buf)
}

pub fn build_route_msg(
    route: &RouteSpec,
    ifindex: u32,
    add: bool,
    seq: u32,
) -> Result<Vec<u8>, RtError> {
    let mut buf = Vec::with_capacity(128);
    let typ = if add { RTM_NEWROUTE } else { RTM_DELROUTE };
    let flags = if add {
        NLM_F_REQUEST | NLM_F_ACK | NLM_F_CREATE | NLM_F_REPLACE
    } else {
        NLM_F_REQUEST | NLM_F_ACK
    };
    let hdr = nlmsg_header(0, typ, flags, seq);
    let hdr_bytes = unsafe {
        std::slice::from_raw_parts(
            &hdr as *const NlMsgHdr as *const u8,
            mem::size_of::<NlMsgHdr>(),
        )
    };
    buf.extend_from_slice(hdr_bytes);
    let (family, dst_len, dst_bytes): (u8, u8, Vec<u8>) = match route.family {
        RouteFamily::V4 => {
            if route.dst == "default" || route.dst == "0.0.0.0/0" {
                (libc::AF_INET as u8, 0, Vec::new())
            } else {
                let (p, b) = parse_ipv4(&route.dst)?;
                (libc::AF_INET as u8, p, b.to_vec())
            }
        }
        RouteFamily::V6 => {
            if route.dst == "default" || route.dst == "::/0" {
                (libc::AF_INET6 as u8, 0, Vec::new())
            } else {
                let (p, b) = parse_ipv6(&route.dst)?;
                (libc::AF_INET6 as u8, p, b.to_vec())
            }
        }
    };
    let msg = RtMsg {
        rtm_family: family,
        rtm_dst_len: dst_len,
        rtm_table: if route.table <= 255 {
            route.table as u8
        } else {
            0
        },
        rtm_protocol: RTPROT_BOOT,
        rtm_scope: RT_SCOPE_UNIVERSE,
        rtm_type: RTN_UNICAST,
        ..Default::default()
    };
    let msg_bytes = unsafe {
        std::slice::from_raw_parts(&msg as *const RtMsg as *const u8, mem::size_of::<RtMsg>())
    };
    buf.extend_from_slice(msg_bytes);
    if route.table > 255 {
        push_u32_attr(&mut buf, RTA_TABLE, route.table);
    }
    if !dst_bytes.is_empty() {
        push_attr(&mut buf, RTA_DST, &dst_bytes);
    }
    push_u32_attr(&mut buf, RTA_OIF, ifindex);
    Ok(finalize_msg(buf))
}

#[derive(Debug)]
pub struct Rtnetlink {
    fd: RawFd,
    seq: u32,
}

impl Rtnetlink {
    pub fn open() -> Result<Self, RtError> {
        let fd = unsafe {
            libc::socket(
                libc::AF_NETLINK,
                libc::SOCK_RAW | libc::SOCK_CLOEXEC,
                libc::NETLINK_ROUTE,
            )
        };
        if fd < 0 {
            return Err(RtError::Io(io::Error::last_os_error().to_string()));
        }
        let mut addr: libc::sockaddr_nl = unsafe { mem::zeroed() };
        addr.nl_family = libc::AF_NETLINK as libc::sa_family_t;
        let rc = unsafe {
            libc::bind(
                fd,
                &addr as *const libc::sockaddr_nl as *const libc::sockaddr,
                mem::size_of::<libc::sockaddr_nl>() as libc::socklen_t,
            )
        };
        if rc < 0 {
            let e = io::Error::last_os_error();
            unsafe { libc::close(fd) };
            return Err(RtError::Io(e.to_string()));
        }
        Ok(Rtnetlink { fd, seq: 1 })
    }

    pub fn fd(&self) -> RawFd {
        self.fd
    }

    fn next_seq(&mut self) -> u32 {
        let s = self.seq;
        self.seq = self.seq.wrapping_add(1).max(1);
        s
    }

    pub fn send_and_ack(&mut self, msg: &[u8], ignore_eexist: bool) -> Result<(), RtError> {
        let sent =
            unsafe { libc::send(self.fd, msg.as_ptr() as *const libc::c_void, msg.len(), 0) };
        if sent < 0 {
            return Err(RtError::Io(io::Error::last_os_error().to_string()));
        }
        self.recv_ack(ignore_eexist)
    }

    fn recv_ack(&mut self, ignore_eexist: bool) -> Result<(), RtError> {
        let mut buf = [0u8; 4096];
        let n = unsafe { libc::recv(self.fd, buf.as_mut_ptr() as *mut libc::c_void, buf.len(), 0) };
        if n < 0 {
            return Err(RtError::Io(io::Error::last_os_error().to_string()));
        }
        let n = n as usize;
        if n < mem::size_of::<NlMsgHdr>() + mem::size_of::<NlMsgErr>() {
            return Err(RtError::Ack {
                code: -libc::EPROTO,
                msg: "short ack".to_string(),
            });
        }
        let hdr: NlMsgHdr = unsafe { std::ptr::read_unaligned(buf.as_ptr() as *const NlMsgHdr) };
        if hdr.nlmsg_type != NLMSG_ERROR {
            return Err(RtError::Ack {
                code: -libc::EPROTO,
                msg: "not NLMSG_ERROR".to_string(),
            });
        }
        let err: NlMsgErr = unsafe {
            std::ptr::read_unaligned(buf.as_ptr().add(mem::size_of::<NlMsgHdr>()) as *const NlMsgErr)
        };
        if err.error == 0 {
            return Ok(());
        }
        let code = -err.error; // nlmsgerr.error is negative errno
        if ignore_eexist && code == libc::EEXIST {
            return Ok(());
        }
        Err(RtError::Ack {
            code,
            msg: io::Error::from_raw_os_error(code).to_string(),
        })
    }

    pub fn apply_rule(&mut self, rule: &IpRuleSpec, family: RouteFamily) -> Result<(), RtError> {
        let seq = self.next_seq();
        let msg = build_rule_msg(rule, family, true, seq);
        self.send_and_ack(&msg, true)
    }

    pub fn del_rule(&mut self, rule: &IpRuleSpec, family: RouteFamily) -> Result<(), RtError> {
        let seq = self.next_seq();
        let msg = build_rule_msg(rule, family, false, seq);
        self.send_and_ack(&msg, false)
    }

    pub fn apply_route(&mut self, route: &RouteSpec) -> Result<(), RtError> {
        let ifindex = if_nametoindex(&route.dev)?;
        let seq = self.next_seq();
        let msg = build_route_msg(route, ifindex, true, seq)?;
        self.send_and_ack(&msg, true)
    }

    pub fn del_route(&mut self, route: &RouteSpec) -> Result<(), RtError> {
        let ifindex = if_nametoindex(&route.dev)?;
        let seq = self.next_seq();
        let msg = build_route_msg(route, ifindex, false, seq)?;
        self.send_and_ack(&msg, false)
    }
}

impl Drop for Rtnetlink {
    fn drop(&mut self) {
        unsafe { libc::close(self.fd) };
    }
}

/// Накатать маршруты/правила fptn после успешного fptn.start.
pub fn apply_fptn_routing(
    rt: &mut Rtnetlink,
    cfg: &FptnPluginConfig,
    tun: &str,
    has_ipv6: bool,
) -> Result<(), RtError> {
    let rule = IpRuleSpec::new(cfg.route_id, cfg.table(), cfg.rule_priority());
    let v4 = RouteSpec::default_v4(cfg.table(), tun);
    rt.apply_route(&v4)?;
    rt.apply_rule(&rule, RouteFamily::V4)?;
    if has_ipv6 {
        let v6 = RouteSpec::default_v6(cfg.table(), tun);
        rt.apply_route(&v6)?;
        rt.apply_rule(&rule, RouteFamily::V6)?;
    }
    Ok(())
}

/// Очистить маршруты/правила fptn (при stop/error/crash). Ошибки логируются вызывающим.
pub fn cleanup_fptn_routing(
    rt: &mut Rtnetlink,
    cfg: &FptnPluginConfig,
    tun: Option<&str>,
    had_ipv6: bool,
) {
    let rule = IpRuleSpec::new(cfg.route_id, cfg.table(), cfg.rule_priority());
    let _ = rt.del_rule(&rule, RouteFamily::V4);
    if had_ipv6 {
        let _ = rt.del_rule(&rule, RouteFamily::V6);
    }
    if let Some(tun) = tun {
        let v4 = RouteSpec::default_v4(cfg.table(), tun);
        let _ = rt.del_route(&v4);
        if had_ipv6 {
            let v6 = RouteSpec::default_v6(cfg.table(), tun);
            let _ = rt.del_route(&v6);
        }
    }
}

/// Тестовая пара: клиент с socketpair и фоновый поток, отвечающий нулевым
/// `NLMSG_ERROR` ACK на каждый запрос. Не требует root и реальных маршрутов.
#[cfg(test)]
pub(crate) fn test_pair() -> Rtnetlink {
    use std::io::{Read, Write};
    use std::os::unix::io::IntoRawFd;
    use std::os::unix::net::UnixStream;

    let (local, mut peer) = UnixStream::pair().expect("socketpair");
    let fd = local.into_raw_fd();
    std::thread::spawn(move || {
        let mut buf = [0u8; 4096];
        while peer.read(&mut buf).unwrap_or(0) > 0 {
            let len = mem::size_of::<NlMsgHdr>() + mem::size_of::<NlMsgErr>();
            let hdr = nlmsg_header(len, NLMSG_ERROR, 0, 0);
            let err = NlMsgErr {
                error: 0,
                msg: NlMsgHdr::default(),
            };
            let mut ack = Vec::with_capacity(len);
            ack.extend_from_slice(unsafe {
                std::slice::from_raw_parts(
                    &hdr as *const NlMsgHdr as *const u8,
                    mem::size_of::<NlMsgHdr>(),
                )
            });
            ack.extend_from_slice(unsafe {
                std::slice::from_raw_parts(
                    &err as *const NlMsgErr as *const u8,
                    mem::size_of::<NlMsgErr>(),
                )
            });
            if peer.write_all(&ack).is_err() {
                break;
            }
        }
    });
    Rtnetlink { fd, seq: 1 }
}

#[cfg(test)]
mod tests;
