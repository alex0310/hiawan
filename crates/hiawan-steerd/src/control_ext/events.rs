//! Разбор событий ring-журнала для RPC `events`.

use crate::control_ext::EVENT_PREFIX;
use hiawan_core::logbuf::{LogLevel, LogRing};

pub fn ring_events(ring: &LogRing, limit: usize) -> Vec<String> {
    ring.get_logs(LogLevel::Debug, limit)
        .into_iter()
        .filter(|e| e.message.starts_with(EVENT_PREFIX))
        .map(|e| e.message)
        .collect()
}
/// Идентификатор события из текста журнала (для метрик/логов).
pub fn event_kind(message: &str) -> Option<&'static str> {
    for kind in [
        "plugin.unavail",
        "apply.failed",
        "output.down",
        "spec.reloaded",
    ] {
        if message.starts_with(&format!("{EVENT_PREFIX}{kind}")) {
            return Some(kind);
        }
    }
    None
}
