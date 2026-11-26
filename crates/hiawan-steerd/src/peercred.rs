//! Проверка учётных данных клиента AF_UNIX через `SO_PEERCRED`.
//!
//! Права 0660 на сокет сами по себе не различают процесса одного uid/gid.
//! Здесь до чтения запроса проверяется `pid/uid/gid` принятого соединения:
//! root разрешён всегда, остальные — только из явно настроенных списков.

use std::io;
use std::vec::Vec;

mod limiter;
pub use limiter::{DenyLimiter, DEFAULT_MAX_EVENTS, DEFAULT_MAX_KEYS, DEFAULT_WINDOW_MS};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PeerCred {
    pub pid: i32,
    pub uid: u32,
    pub gid: u32,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PeerPolicy {
    pub uids: Vec<u32>,
    pub gids: Vec<u32>,
}

impl PeerPolicy {
    /// Политика по умолчанию: только root и явно перечисленные uid/gid.
    pub fn root_only() -> PeerPolicy {
        PeerPolicy {
            uids: Vec::new(),
            gids: Vec::new(),
        }
    }

    pub fn new(uids: Vec<u32>, gids: Vec<u32>) -> PeerPolicy {
        PeerPolicy { uids, gids }
    }

    pub fn allows(&self, cred: &PeerCred) -> bool {
        cred.uid == 0 || self.uids.contains(&cred.uid) || self.gids.contains(&cred.gid)
    }
}

#[repr(C)]
struct RawCred {
    pid: i32,
    uid: u32,
    gid: u32,
}

/// `SO_PEERCRED` для уже принятого соединения. Ошибка = отказ в доступе.
pub fn peer_cred(fd: i32) -> io::Result<PeerCred> {
    let mut raw = RawCred {
        pid: 0,
        uid: u32::MAX,
        gid: u32::MAX,
    };
    let mut len = std::mem::size_of::<RawCred>() as libc::socklen_t;
    let rc = unsafe {
        libc::getsockopt(
            fd,
            libc::SOL_SOCKET,
            libc::SO_PEERCRED,
            &mut raw as *mut RawCred as *mut libc::c_void,
            &mut len,
        )
    };
    if rc != 0 {
        return Err(io::Error::last_os_error());
    }
    if len as usize != std::mem::size_of::<RawCred>() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "короткий SO_PEERCRED",
        ));
    }
    Ok(PeerCred {
        pid: raw.pid,
        uid: raw.uid,
        gid: raw.gid,
    })
}

/// Проверка группы до того, как клиент передаст хотя бы один байт.
/// Возвращает учётные данные, чтобы glue-код мог учесть отказ с rate-limit.
pub fn authorize(fd: i32, policy: &PeerPolicy) -> Option<PeerCred> {
    peer_cred(fd).ok().filter(|cred| policy.allows(cred))
}

/// Булева обёртка для вызывающих, которым не нужны данные клиента.
pub fn authorized(fd: i32, policy: &PeerPolicy) -> bool {
    authorize(fd, policy).is_some()
}

#[cfg(test)]
#[path = "peercred/tests.rs"]
mod tests;
