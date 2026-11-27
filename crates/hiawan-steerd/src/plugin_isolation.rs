//! Изоляция плагинов: seccomp-BPF для всех и сброс uid/gid только для dnsd (§8/§13 ТЗ).
//!
//! Включение — явным `plugin_isolation=1`: shipped-конфиг оставляет старое
//! поведение до проверки на устройстве. fptn/awg остаются root, потому что
//! создают TUN и вызывают `ip`/`wg`; для них работает только seccomp.
//! Фильтр — denylist опасных syscall'ов: он не ломает существующие вызовы
//! `execve`/`ip`/`wg` и при этом закрывает ядерно-привилегированную поверхность.

use std::ffi::CString;
use std::fmt;
use std::io;
use std::path::Path;

pub const DNSD_PLUGIN: &str = "dnsd";
pub const DEFAULT_DNSD_UID: u32 = 65534;
pub const DEFAULT_DNSD_GID: u32 = 65534;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct IsolationConfig {
    pub enabled: bool,
    pub dnsd_uid: u32,
    pub dnsd_gid: u32,
}

impl Default for IsolationConfig {
    fn default() -> Self {
        IsolationConfig {
            enabled: false,
            dnsd_uid: DEFAULT_DNSD_UID,
            dnsd_gid: DEFAULT_DNSD_GID,
        }
    }
}

impl IsolationConfig {
    /// Отдельная идентификация допустима только для не-root пользователя.
    pub fn validate(&self) -> Result<(), IsolationError> {
        if self.enabled && (self.dnsd_uid == 0 || self.dnsd_gid == 0) {
            return Err(IsolationError::BadIdentity);
        }
        Ok(())
    }

    /// `(uid, gid)` для сброса перед exec; `None` — процесс остаётся root.
    pub fn drop_for(&self, name: &str) -> Option<(u32, u32)> {
        if self.enabled && name == DNSD_PLUGIN {
            Some((self.dnsd_uid, self.dnsd_gid))
        } else {
            None
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum IsolationError {
    BadIdentity,
    UnsupportedArch,
    Seccomp(&'static str),
}

impl fmt::Display for IsolationError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            IsolationError::BadIdentity => write!(f, "dnsd uid/gid должны быть не root"),
            IsolationError::UnsupportedArch => write!(f, "seccomp: архитектура не поддерживается"),
            IsolationError::Seccomp(what) => write!(f, "seccomp: {what}"),
        }
    }
}

impl std::error::Error for IsolationError {}

/// audit-константа архитектуры из `seccomp_data.arch`.
fn audit_arch() -> Result<u32, IsolationError> {
    #[cfg(target_arch = "aarch64")]
    {
        Ok(0xC000_00B7)
    }
    #[cfg(target_arch = "x86_64")]
    {
        Ok(0xC000_003E)
    }
    #[cfg(target_arch = "mips")]
    {
        Ok(if cfg!(target_endian = "little") {
            0x0000_4000
        } else {
            0x0000_0008
        })
    }
    #[cfg(target_arch = "mips64")]
    {
        Ok(if cfg!(target_endian = "little") {
            0x8000_4000
        } else {
            0x8000_0008
        })
    }
    #[cfg(not(any(
        target_arch = "aarch64",
        target_arch = "x86_64",
        target_arch = "mips",
        target_arch = "mips64"
    )))]
    {
        Err(IsolationError::UnsupportedArch)
    }
}

/// Системные вызовы, запрещённые плагинам при `plugin_isolation=1`.
const DENIED_SYSCALLS: &[i32] = &[
    libc::SYS_ptrace as i32,
    libc::SYS_process_vm_readv as i32,
    libc::SYS_process_vm_writev as i32,
    libc::SYS_bpf as i32,
    libc::SYS_perf_event_open as i32,
    libc::SYS_keyctl as i32,
    libc::SYS_seccomp as i32,
    libc::SYS_userfaultfd as i32,
    libc::SYS_mount as i32,
    libc::SYS_umount2 as i32,
    libc::SYS_chroot as i32,
    libc::SYS_pivot_root as i32,
    libc::SYS_reboot as i32,
    libc::SYS_syslog as i32,
    libc::SYS_settimeofday as i32,
    libc::SYS_clock_settime as i32,
    libc::SYS_adjtimex as i32,
    libc::SYS_swapon as i32,
    libc::SYS_swapoff as i32,
    libc::SYS_acct as i32,
    libc::SYS_quotactl as i32,
    libc::SYS_init_module as i32,
    libc::SYS_delete_module as i32,
    libc::SYS_finit_module as i32,
];

fn stmt(code: u32, k: u32) -> libc::sock_filter {
    libc::sock_filter {
        code: code as u16,
        jt: 0,
        jf: 0,
        k,
    }
}

fn jump(code: u32, k: u32, jt: u8, jf: u8) -> libc::sock_filter {
    libc::sock_filter {
        code: code as u16,
        jt,
        jf,
        k,
    }
}

/// Программа BPF: проверка архитектуры, denylist, `EPERM` или `ALLOW`.
pub fn build_filter() -> Result<Vec<libc::sock_filter>, IsolationError> {
    let arch = audit_arch()?;
    // Разрешённые syscall'ы проходят все сравнения и попадают на ALLOW;
    // совпадение с denylist или чужой arch — на DENY в конце программы.
    let allow_ret = 3 + DENIED_SYSCALLS.len();
    let deny_ret = allow_ret + 1;
    let mut prog = Vec::with_capacity(deny_ret + 1);
    prog.push(stmt(
        libc::BPF_LD | libc::BPF_W | libc::BPF_ABS,
        std::mem::offset_of!(libc::seccomp_data, arch) as u32,
    ));
    prog.push(jump(
        libc::BPF_JMP | libc::BPF_JEQ | libc::BPF_K,
        arch,
        0,
        (deny_ret - 2) as u8,
    ));
    prog.push(stmt(
        libc::BPF_LD | libc::BPF_W | libc::BPF_ABS,
        std::mem::offset_of!(libc::seccomp_data, nr) as u32,
    ));
    for (i, nr) in DENIED_SYSCALLS.iter().enumerate() {
        let idx = 3 + i;
        prog.push(jump(
            libc::BPF_JMP | libc::BPF_JEQ | libc::BPF_K,
            *nr as u32,
            (deny_ret - idx - 1) as u8,
            0,
        ));
    }
    prog.push(stmt(libc::BPF_RET | libc::BPF_K, libc::SECCOMP_RET_ALLOW));
    prog.push(stmt(
        libc::BPF_RET | libc::BPF_K,
        libc::SECCOMP_RET_ERRNO | (libc::EPERM as u32 & 0x0000_ffff),
    ));
    Ok(prog)
}

/// Установить фильтр в текущем процессе; требует `no_new_privs` (уже в `harden_child`).
pub fn install_seccomp() -> Result<(), IsolationError> {
    let mut prog = build_filter()?;
    let mut fprog = libc::sock_fprog {
        len: prog.len() as u16,
        filter: prog.as_mut_ptr(),
    };
    let rc = unsafe {
        libc::prctl(
            libc::PR_SET_SECCOMP,
            libc::SECCOMP_MODE_FILTER,
            &mut fprog as *mut libc::sock_fprog as libc::c_ulong,
            0,
            0,
        )
    };
    if rc != 0 {
        return Err(IsolationError::Seccomp("prctl(PR_SET_SECCOMP)"));
    }
    Ok(())
}

/// Сброс uid/gid до пользователя плагина; gid — первым (иначе обратно не поднять).
pub fn drop_credentials(uid: u32, gid: u32) -> io::Result<()> {
    if unsafe { libc::setresgid(gid, gid, gid) } != 0 {
        return Err(io::Error::last_os_error());
    }
    if unsafe { libc::setresuid(uid, uid, uid) } != 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

/// Изменить владельца локального файла/каталога (только под root демона).
pub fn chown_path(path: &Path, uid: u32, gid: u32) -> io::Result<()> {
    let bytes = path.as_os_str().as_encoded_bytes();
    let c_path = CString::new(bytes).map_err(|_| io::Error::from(io::ErrorKind::InvalidInput))?;
    if unsafe { libc::chown(c_path.as_ptr(), uid, gid) } != 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

#[cfg(test)]
#[path = "plugin_isolation/tests.rs"]
mod tests;
