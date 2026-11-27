//! Подготовка DNS UDS с политикой `SO_PEERCRED` (§25/§26).
//!
//! При включённой изоляции uid dnsd добавляется только в DNS-политику (не в
//! ctl), а сокет передаётся его группе.

use crate::dns_ipc::DnsListener;
use crate::peercred::PeerPolicy;
use crate::plugin_isolation::IsolationConfig;
use std::fs;
use std::path::Path;

pub fn dns_listener(
    socket: &str,
    allowed_uids: &[u32],
    allowed_gids: &[u32],
    isolation: &IsolationConfig,
) -> Result<DnsListener, String> {
    let _ = fs::remove_file(socket);
    let mut policy = PeerPolicy::new(allowed_uids.to_vec(), allowed_gids.to_vec());
    if let Some((uid, _)) = isolation.drop_for("dnsd") {
        policy.uids.push(uid);
    }
    let listener = match DnsListener::bind_with_policy(socket, policy) {
        Ok(l) => l,
        Err(e) => return Err(format!("DNS UDS: {e}")),
    };
    if let Some((uid, gid)) = isolation.drop_for("dnsd") {
        if let Err(e) = crate::plugin_isolation::chown_path(Path::new(socket), uid, gid) {
            return Err(format!("DNS UDS chown: {e}"));
        }
    }
    Ok(listener)
}

#[cfg(test)]
#[path = "dns_setup/tests.rs"]
mod tests;
