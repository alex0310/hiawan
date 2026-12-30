//! Библиотечная часть демона `hiawan-steerd`.
//! Здесь живущая в userspace логика, требующая libc/файлов/сокетов:
//! верификация minisign-подписей, корреляция DNS-результатов и клиент
//! Generic Netlink к `kmod-hiawan`. Сам исполняемый демон (`entry.rs`,
//! `epoll`-цикл) — итерация B; этот крейт специально **lib-only**, чтобы
//! вся логика покрывалась unit-тестами без запуска демона.

#![cfg_attr(not(any(test, feature = "std-io")), no_std)]

pub mod awg_config;
#[cfg(any(test, feature = "std-io"))]
pub mod box_runtime;
#[cfg(any(test, feature = "std-io"))]
pub mod catalog;
#[cfg(any(test, feature = "std-io"))]
pub mod coexistence;
#[cfg(any(test, feature = "std-io"))]
pub mod config;
#[cfg(any(test, feature = "std-io"))]
pub mod control;
#[cfg(any(test, feature = "std-io"))]
pub mod control_ext;
#[cfg(any(test, feature = "std-io"))]
pub mod dns_ipc;
#[cfg(any(test, feature = "std-io"))]
pub mod dns_setup;
#[cfg(any(test, feature = "std-io"))]
pub mod dns_switch;
#[cfg(any(test, feature = "std-io"))]
pub mod dns_test_url;
pub mod entry;
pub mod error;
#[cfg(any(test, feature = "std-io"))]
pub mod fptn_admin;
#[cfg(any(test, feature = "std-io"))]
pub mod fptn_rpc;
#[cfg(any(test, feature = "std-io"))]
pub mod fptn_runtime;
#[cfg(any(test, feature = "std-io"))]
pub mod genl;
pub mod hplugin;
#[cfg(any(test, feature = "std-io"))]
pub mod keys;
#[cfg(any(test, feature = "std-io"))]
pub mod manifests;
#[cfg(any(test, feature = "std-io"))]
pub mod metrics_view;
pub mod minisig;
pub mod nft_sync;
#[cfg(any(test, feature = "std-io"))]
pub mod nftsets;
#[cfg(any(test, feature = "std-io"))]
pub mod oneshot;
#[cfg(any(test, feature = "std-io"))]
pub mod peercred;
#[cfg(any(test, feature = "std-io"))]
pub mod plugin_isolation;
#[cfg(any(test, feature = "std-io"))]
pub mod plugins;
#[cfg(any(test, feature = "std-io"))]
pub mod route_policy;
pub mod route_test;
pub mod rss_budget;
#[cfg(any(test, feature = "std-io"))]
pub mod rtnetlink;
#[cfg(any(test, feature = "std-io"))]
pub mod secrets;
#[cfg(any(test, feature = "std-io"))]
pub mod signer;
#[cfg(any(test, feature = "std-io"))]
pub mod signer_cli;
#[cfg(any(test, feature = "std-io"))]
pub mod supervisor;
#[cfg(any(test, feature = "std-io"))]
pub mod supervisor_proc;
#[cfg(any(test, feature = "std-io"))]
pub mod timer;
#[cfg(any(test, feature = "std-io"))]
pub mod tunnel_failover;
#[cfg(any(test, feature = "std-io"))]
pub mod verifier;
#[cfg(any(test, feature = "std-io"))]
pub mod warp_profile_state;
#[cfg(any(test, feature = "std-io"))]
pub mod warp_runtime;
#[cfg(any(test, feature = "std-io"))]
pub mod zapret2_pkg;
#[cfg(any(test, feature = "std-io"))]
pub mod zapret_hostlist;

extern crate alloc;

pub use error::VerifyError;
#[cfg(any(test, feature = "std-io"))]
pub use genl::GenlClient;
pub use hiawan_core::dns_cache;
#[cfg(any(test, feature = "std-io"))]
pub use keys::{extra_keys_allowed, KeyPool, PubKey, TRUSTED_PUBKEYS};
pub use minisig::{parse_signature_file, ArtifactType, SignatureFile, TrustedMeta};
#[cfg(any(test, feature = "std-io"))]
pub use verifier::{verify_artifact, VerifiedMetadata};
