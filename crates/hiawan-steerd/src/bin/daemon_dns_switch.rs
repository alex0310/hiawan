//! Переключение upstream dnsmasq в зависимости от состояния dnsd.
//! Только фиксированные UCI-команды; перезапуск dnsmasq — только при смене состояния.

use super::daemon_sup::{log_info, log_warn};
use hiawan_core::logbuf::LogRing;
use hiawan_steerd::dns_switch;
use hiawan_steerd::plugins::{plugin_ready_path, PluginState};
use hiawan_steerd::supervisor::PluginSupervisor;
use std::process::Command;
use std::sync::atomic::{AtomicI8, Ordering};

/// -1 = ещё не применяли, 0 = провайдер, 1 = dnsd.
static LAST: AtomicI8 = AtomicI8::new(-1);

pub(super) fn sync(sup: &PluginSupervisor, ring: &mut LogRing, now_ms: u64) {
    let ready = sup.plugins.get("dnsd").is_some_and(|p| {
        matches!(p.entry.state, PluginState::Running { .. }) && plugin_ready_path("dnsd").exists()
    });
    let want = if ready { 1i8 } else { 0 };
    if LAST.load(Ordering::SeqCst) == want {
        return;
    }
    for cmd in dns_switch::uci_commands(ready) {
        // `uci -q delete` возвращает 255, если опции не было — это нормально.
        let optional = cmd.get(2).map(String::as_str) == Some("delete");
        match Command::new(&cmd[0]).args(&cmd[1..]).status() {
            Ok(s) if s.success() => {}
            Ok(_) if optional => {}
            Ok(s) => {
                log_warn(ring, now_ms, &format!("dns failover: {:?} exit {}", cmd, s));
                return;
            }
            Err(e) => {
                log_warn(ring, now_ms, &format!("dns failover: {}: {e}", cmd[0]));
                return;
            }
        }
    }
    match Command::new("/etc/init.d/dnsmasq").arg("restart").status() {
        Ok(s) if s.success() => {
            LAST.store(want, Ordering::SeqCst);
            log_info(
                ring,
                now_ms,
                &format!(
                    "dns failover: upstream={}",
                    if ready {
                        "127.0.0.1#5353"
                    } else {
                        "resolvfile"
                    }
                ),
            );
        }
        Ok(s) => log_warn(
            ring,
            now_ms,
            &format!("dns failover: dnsmasq restart exit {s}"),
        ),
        Err(e) => log_warn(ring, now_ms, &format!("dns failover: dnsmasq restart: {e}")),
    }
}
