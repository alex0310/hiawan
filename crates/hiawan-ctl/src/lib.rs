//! Библиотечная часть `hiawan-ctl` (§22/§24 ТЗ). CLI-бинарник с разбором
//! аргументов — итерация B; здесь только чистая, покрытая тестами логика:
//! абстракция пакетного менеджера, определение релиза, генерация правил и
//! менеджер Cloudflare WARP. Sans-I/O: ни одного системного вызова.

#![cfg_attr(not(any(test, feature = "std-io")), no_std)]

extern crate alloc;

pub mod awg_import;
pub mod cli;
pub mod emit;
pub mod entry;
pub mod masque_spec;
pub mod pkgmgr;
pub mod release;
#[cfg(any(test, feature = "std-io"))]
pub mod upstream;
#[cfg(any(test, feature = "std-io"))]
pub mod warp;

pub use emit::{emit_dnsmasq_nftset, emit_ip_rules, emit_nft};
pub use pkgmgr::PkgManager;
pub use release::{parse_openwrt_release, ReleaseInfo};
#[cfg(any(test, feature = "std-io"))]
pub use warp::{WarpDriver, WarpProfile};
