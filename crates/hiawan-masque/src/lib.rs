//! MASQUE-туннель к Cloudflare WARP (RFC 9484, CONNECT-IP поверх HTTP/3).
//!
//! Порт протокола из `steer/src/proto/warp/{wbmq,wbx509}.c` на Rust:
//! QUIC v1 + TLS 1.3 (клиентский сертификат P-256, SPKI-pin сервера),
//! HTTP/3 кадры руками, датаграммы `QuarterStreamID + ContextID + пакет`.
//! Чистые слои (varint, кадры, QPACK-lite, DER, конфиг, проба) — sans-I/O и
//! покрыты unit-тестами; сокеты/TUN/QUIC — системная обвязка демона
//! (`src/main.rs`, `#[cfg(not(test))]`), проверяемая `self-test` на loopback.

pub mod cert;
pub mod cli;
pub mod config;
pub mod frame;
pub mod probe_pkt;
pub mod qpack;
pub mod varint;
