use std::fs::{File, OpenOptions};
use std::io::{self, Read, Write};
use std::net::{Ipv4Addr, Ipv6Addr};
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd, RawFd};
use std::process::Command;

/// `TUNSETIFF` is `_IOW('T', 202, int)` (`linux/if_tun.h`), so its value comes
/// from the target's `_IOC` encoding and is **not** portable: MIPS (and
/// PowerPC/SPARC) place the direction bits at bit 29 with
/// `_IOC_WRITE == 4`, which yields `0x8004_54ca` instead of the generic
/// `0x4004_54ca`. Sending the generic value to such a kernel makes
/// `__tun_chr_ioctl` miss the `TUNSETIFF` case and reject the request with
/// `EBADFD` — on MIPS that prints as "File descriptor in bad state (os error
/// 81)" and the TUN device is never created. Take the per-arch value from
/// `libc` instead of hardcoding it (`as u32` keeps the cast well-defined for
/// the signed `Ioctl` type musl uses).
const TUNSETIFF: libc::c_ulong = libc::TUNSETIFF as u32 as libc::c_ulong;
const SIOCGIFFLAGS: libc::c_ulong = 0x8913 as libc::c_ulong;
const SIOCSIFFLAGS: libc::c_ulong = 0x8914 as libc::c_ulong;
const SIOCSIFADDR: libc::c_ulong = 0x8916 as libc::c_ulong;
const SIOCSIFNETMASK: libc::c_ulong = 0x891c as libc::c_ulong;
const SIOCSIFMTU: libc::c_ulong = 0x8922 as libc::c_ulong;

const IFF_UP: libc::c_short = 0x1;
const IFF_TUN: libc::c_short = 0x0001;
const IFF_NO_PI: libc::c_short = 0x1000;

const IFNAMSIZ: usize = 16;

#[repr(C)]
union Ifru {
    flags: libc::c_short,
    mtu: libc::c_int,
    addr_in: libc::sockaddr_in,
    raw: [u8; 16],
}

#[repr(C)]
struct Ifreq {
    name: [libc::c_char; IFNAMSIZ],
    ifru: Ifru,
}

fn ifreq_name(name: &str) -> [libc::c_char; IFNAMSIZ] {
    let mut out = [0 as libc::c_char; IFNAMSIZ];
    for (i, b) in name.as_bytes().iter().take(IFNAMSIZ - 1).enumerate() {
        out[i] = *b as libc::c_char;
    }
    out
}

fn sockaddr_in(addr_be: u32) -> libc::sockaddr_in {
    libc::sockaddr_in {
        sin_family: libc::AF_INET as libc::sa_family_t,
        sin_port: 0,
        sin_addr: libc::in_addr { s_addr: addr_be },
        sin_zero: [0; 8],
    }
}

pub struct Tun {
    file: File,
    name: String,
    /// An `AF_INET`/`SOCK_DGRAM` socket used to issue the interface ioctls
    /// (`SIOCSIFADDR`, `SIOCSIFNETMASK`, `SIOCSIFMTU`, `SIOCGIFFLAGS`,
    /// `SIOCSIFFLAGS`). These are *socket* ioctls: sending them to the TUN
    /// character device makes the kernel's `tun` ioctl handler reject them with
    /// `EINVAL` (os error 22).
    ctrl: OwnedFd,
}

impl Tun {
    /// Open (or create) a TUN interface with the given name using
    /// `IFF_TUN | IFF_NO_PI`.
    pub fn open(name: &str) -> io::Result<Tun> {
        let file = OpenOptions::new()
            .read(true)
            .write(true)
            .open("/dev/net/tun")?;
        let fd = file.as_raw_fd();

        let mut ifr = Ifreq {
            name: ifreq_name(name),
            ifru: Ifru {
                flags: IFF_TUN | IFF_NO_PI,
            },
        };
        if unsafe {
            libc::ioctl(
                fd,
                (TUNSETIFF as libc::c_ulong) as _,
                &mut ifr as *mut Ifreq,
            )
        } < 0
        {
            return Err(io::Error::last_os_error());
        }

        let ctrl = unsafe { libc::socket(libc::AF_INET, libc::SOCK_DGRAM, 0) };
        if ctrl < 0 {
            return Err(io::Error::last_os_error());
        }
        let ctrl = unsafe { OwnedFd::from_raw_fd(ctrl) };

        let mut actual = String::new();
        for c in ifr.name.iter() {
            if *c == 0 {
                break;
            }
            actual.push(*c as u8 as char);
        }
        Ok(Tun {
            file,
            name: if actual.is_empty() {
                name.to_string()
            } else {
                actual
            },
            ctrl,
        })
    }

    pub fn name(&self) -> &str {
        &self.name
    }

    pub fn raw_fd(&self) -> RawFd {
        self.file.as_raw_fd()
    }

    fn ifreq(&self) -> Ifreq {
        Ifreq {
            name: ifreq_name(&self.name),
            ifru: Ifru { raw: [0u8; 16] },
        }
    }

    fn ioctl_ifreq(&self, request: libc::c_ulong, ifr: &mut Ifreq) -> io::Result<()> {
        if unsafe {
            libc::ioctl(
                self.ctrl.as_raw_fd(),
                (request as libc::c_ulong) as _,
                ifr as *mut Ifreq,
            )
        } < 0
        {
            Err(io::Error::last_os_error())
        } else {
            Ok(())
        }
    }

    pub fn set_mtu(&self, mtu: i32) -> io::Result<()> {
        let mut ifr = self.ifreq();
        ifr.ifru = Ifru { mtu };
        self.ioctl_ifreq(SIOCSIFMTU, &mut ifr)
    }

    pub fn set_up(&self) -> io::Result<()> {
        let mut ifr = self.ifreq();
        self.ioctl_ifreq(SIOCGIFFLAGS, &mut ifr)?;
        let flags = unsafe { ifr.ifru.flags } | IFF_UP;
        ifr.ifru = Ifru { flags };
        self.ioctl_ifreq(SIOCSIFFLAGS, &mut ifr)
    }

    pub fn set_ipv4(&self, addr: Ipv4Addr, prefix: u8) -> io::Result<()> {
        let mut ifr = self.ifreq();
        ifr.ifru = Ifru {
            addr_in: sockaddr_in(u32::from(addr).to_be()),
        };
        self.ioctl_ifreq(SIOCSIFADDR, &mut ifr)?;

        let mask: u32 = if prefix == 0 {
            0
        } else {
            !0u32 << (32 - prefix.min(32))
        };
        let mut ifr = self.ifreq();
        ifr.ifru = Ifru {
            addr_in: sockaddr_in(mask.to_be()),
        };
        self.ioctl_ifreq(SIOCSIFNETMASK, &mut ifr)
    }

    /// Configure the IPv6 address using the `ip` utility (there is no ioctl
    /// request for IPv6 addresses on Linux).
    pub fn set_ipv6(&self, addr: Ipv6Addr, prefix: u8) -> io::Result<()> {
        let status = Command::new("ip")
            .args([
                "-6",
                "addr",
                "add",
                &format!("{}/{}", addr, prefix),
                "dev",
                &self.name,
            ])
            .status()?;
        if status.success() {
            Ok(())
        } else {
            Err(io::Error::other(format!(
                "ip -6 addr add failed: {}",
                status
            )))
        }
    }
}

impl Read for Tun {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        self.file.read(buf)
    }
}

impl Write for Tun {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        self.file.write(buf)
    }

    fn flush(&mut self) -> io::Result<()> {
        self.file.flush()
    }
}

/// Compile-time guard for `TUNSETIFF`. Cross-builds (e.g. the `mipsel` router
/// target) cannot run unit tests, so pin the expected `_IOC`-derived value here:
/// a wrong constant would be silently accepted by the kernel as an unknown
/// ioctl and rejected with `EBADFD`, which is exactly the field failure this
/// guards against.
#[cfg(any(
    target_arch = "mips",
    target_arch = "mips64",
    target_arch = "powerpc",
    target_arch = "powerpc64",
    target_arch = "sparc",
    target_arch = "sparc64",
))]
const _: () = assert!(TUNSETIFF == 0x8004_54ca);

#[cfg(not(any(
    target_arch = "mips",
    target_arch = "mips64",
    target_arch = "powerpc",
    target_arch = "powerpc64",
    target_arch = "sparc",
    target_arch = "sparc64",
)))]
const _: () = assert!(TUNSETIFF == 0x4004_54ca);

#[cfg(test)]
mod tests {
    use super::TUNSETIFF;

    /// `TUNSETIFF` must be derived from the target `_IOC` encoding, not from the
    /// generic `0x4004_54ca` literal: on MIPS (ramips/mt76x8, our router target)
    /// the kernel expects `0x8004_54ca` and rejects the generic value with
    /// `EBADFD`.
    #[test]
    fn tunsetiff_matches_target_ioctl_encoding() {
        #[cfg(any(
            target_arch = "mips",
            target_arch = "mips64",
            target_arch = "powerpc",
            target_arch = "powerpc64",
            target_arch = "sparc",
            target_arch = "sparc64",
        ))]
        let expected = 0x8004_54cau32 as libc::c_ulong;
        #[cfg(not(any(
            target_arch = "mips",
            target_arch = "mips64",
            target_arch = "powerpc",
            target_arch = "powerpc64",
            target_arch = "sparc",
            target_arch = "sparc64",
        )))]
        let expected = 0x4004_54cau32 as libc::c_ulong;

        assert_eq!(TUNSETIFF, expected);
    }
}
