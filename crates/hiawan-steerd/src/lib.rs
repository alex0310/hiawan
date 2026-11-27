//! Библиотечная часть демона `hiawan-steerd`.
//! Здесь живущая в userspace логика, требующая libc/файлов/сокетов:
//! верификация minisign-подписей, корреляция DNS-результатов и клиент
//! Generic Netlink к `kmod-hiawan`. Сам исполняемый демон (`entry.rs`,
//! `epoll`-цикл) — итерация B; этот крейт специально **lib-only**, чтобы
//! вся логика покрывалась unit-тестами без запуска демона.

pub mod awg_config;
pub mod box_runtime;
pub mod catalog;
pub mod coexistence;
pub mod config;
pub mod control;
pub mod control_ext;
pub mod dns_ipc;
pub mod dns_setup;
pub mod entry;
pub mod error;
pub mod fptn_rpc;
pub mod fptn_runtime;
pub mod genl;
pub mod hplugin;
pub mod keys;
pub mod manifests;
pub mod metrics_view;
pub mod minisig;
pub mod nft_sync;
pub mod oneshot;
pub mod peercred;
pub mod plugin_isolation;
pub mod plugins;
pub mod route_policy;
pub mod rss_budget;
pub mod rtnetlink;
pub mod signer;
pub mod signer_cli;
pub mod supervisor;
pub mod supervisor_proc;
pub mod timer;
pub mod verifier;
pub mod warp_runtime;

extern crate alloc;

pub use error::VerifyError;
pub use genl::GenlClient;
pub use hiawan_core::dns_cache;
pub use keys::{extra_keys_allowed, KeyPool, PubKey, TRUSTED_PUBKEYS};
pub use minisig::{parse_signature_file, ArtifactType, SignatureFile, TrustedMeta};
pub use verifier::{verify_artifact, VerifiedMetadata};
