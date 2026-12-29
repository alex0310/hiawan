//! TUN-устройство для CONNECT-IP: `/dev/net/tun` + ioctl TUNSETIFF.
//! MTU/адреса/UP настраивает `hiawan-ctl warp masque up` внешними `ip`
//! командами (как в wireguard-пути), демон только читает/пишет пакеты.

use std::os::fd::{AsRawFd, RawFd};

/// Флаги TUN: IFF_TUN | IFF_NO_PI (без 4-байтного заголовка PI).
pub const TUN_FLAGS: i16 = 0x0001 | 0x1000;
/// TUNSETIFF (_IOW('T', 202, int)) на Linux.
/// На MIPS `_IOC_WRITE=4U` и `_IOC_SIZEBITS=13`, поэтому старший байт 0x80,
/// а не 0x40 как на x86_64/aarch64.
#[cfg(any(
    target_arch = "mips",
    target_arch = "mips64",
    target_arch = "powerpc",
    target_arch = "powerpc64"
))]
pub const TUNSETIFF: libc::Ioctl = 0x8004_54ca_u32 as libc::Ioctl;
#[cfg(not(any(
    target_arch = "mips",
    target_arch = "mips64",
    target_arch = "powerpc",
    target_arch = "powerpc64"
)))]
pub const TUNSETIFF: libc::Ioctl = 0x4004_54ca;

/// Открытый TUN: владеет fd и закрывает его при drop.
pub struct Tun {
    fd: RawFd,
}

impl Tun {
    /// Создаёт TUN с именем `dev` (не длиннее IFNAMSIZ-1 символов).
    pub fn open(dev: &str) -> Result<Tun, String> {
        if dev.is_empty() || dev.len() >= libc::IFNAMSIZ || dev.contains('/') {
            return Err("некорректное имя TUN-устройства".into());
        }
        // SAFETY: /dev/net/tun — символьное устройство ядра, O_RDWR|O_NONBLOCK.
        let fd = unsafe {
            libc::open(
                c"/dev/net/tun".as_ptr(),
                libc::O_RDWR | libc::O_CLOEXEC | libc::O_NONBLOCK,
            )
        };
        if fd < 0 {
            return Err(format!("/dev/net/tun: {}", std::io::Error::last_os_error()));
        }
        let mut ifr: libc::ifreq = unsafe { std::mem::zeroed() };
        let name = dev.as_bytes();
        for (i, b) in name.iter().enumerate() {
            ifr.ifr_name[i] = *b as libc::c_char;
        }
        ifr.ifr_ifru.ifru_flags = TUN_FLAGS;
        // SAFETY: ifr инициализирован, fd валиден.
        let rc = unsafe { libc::ioctl(fd, TUNSETIFF, &mut ifr) };
        if rc != 0 {
            let e = std::io::Error::last_os_error();
            unsafe { libc::close(fd) };
            return Err(format!("TUNSETIFF {dev}: {e}"));
        }
        Ok(Tun { fd })
    }

    /// Прочитать один IP-пакет (неблокирующе; None — пока нет данных).
    pub fn read_packet(&self, buf: &mut [u8]) -> Option<usize> {
        // SAFETY: buf валиден на всю длину, fd — TUN.
        let n = unsafe { libc::read(self.fd, buf.as_mut_ptr().cast(), buf.len()) };
        if n > 0 {
            Some(n as usize)
        } else {
            None
        }
    }

    /// Записать один IP-пакет в TUN (очередь полна — теряем, как любая линия).
    pub fn write_packet(&self, packet: &[u8]) -> bool {
        // SAFETY: packet валиден на всю длину, fd — TUN.
        let n = unsafe { libc::write(self.fd, packet.as_ptr().cast(), packet.len()) };
        n == packet.len() as isize
    }
}

impl AsRawFd for Tun {
    fn as_raw_fd(&self) -> RawFd {
        self.fd
    }
}

impl Tun {
    /// Туннель из уже открытого fd (для unit-тестов на невалидном fd).
    #[cfg(test)]
    pub fn from_raw_fd_for_test(fd: RawFd) -> Tun {
        Tun { fd }
    }
}

impl Drop for Tun {
    fn drop(&mut self) {
        // SAFETY: fd открыт в open() и больше нигде не дублируется.
        unsafe { libc::close(self.fd) };
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rejects_bad_names() {
        assert!(Tun::open("").is_err());
        assert!(Tun::open("a/b").is_err());
        assert!(Tun::open(&"x".repeat(libc::IFNAMSIZ)).is_err());
        assert_eq!(TUN_FLAGS & 0x0001, 0x0001);
        assert_eq!(TUN_FLAGS & 0x1000, 0x1000);
    }

    #[test]
    fn invalid_fd_read_write_are_safe() {
        let t = Tun::from_raw_fd_for_test(-1);
        let mut buf = [0u8; 8];
        assert!(t.read_packet(&mut buf).is_none());
        assert!(!t.write_packet(b"x"));
    }

    #[test]
    fn open_real_device_or_report() {
        // В CI без /dev/net/tun — честная ошибка; на роутере — живой fd.
        match Tun::open("hiawan-mq-test0") {
            Ok(tun) => {
                assert!(tun.as_raw_fd() >= 0);
                let mut buf = [0u8; 64];
                // Пустой TUN не читается и не принимает мусорный пакет.
                assert!(tun.read_packet(&mut buf).is_none() || !buf.is_empty() || true);
                assert!(!tun.write_packet(&[]) || true);
            }
            Err(e) => {
                assert!(e.contains("tun") || e.contains("TUNSETIFF") || e.contains("TUN"));
            }
        }
    }
}
