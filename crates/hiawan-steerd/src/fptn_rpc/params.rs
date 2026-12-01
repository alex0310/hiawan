//! Параметры `fptn.start`, вынесенные по лимиту строк.

use std::string::String;
use std::vec::Vec;

/// Параметры RPC `fptn.start`. Split-tunnel применяется только демоном.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FptnStartParams {
    /// `keepalive_idle` в секундах; `None` оставляет значения по умолчанию.
    pub keepalive_idle: Option<u32>,
    pub access_token: String,
    pub vpn_dns: Vec<String>,
    pub fwmark: u32,
    pub sni: String,
    pub preferred_server: String,
    pub connection_strategy: String,
    pub bypass_method: String,
    pub tunnel_lifetime: String,
}
