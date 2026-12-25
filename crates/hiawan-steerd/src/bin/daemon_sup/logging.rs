use hiawan_core::logbuf::{LogLevel, LogRing};

pub fn log_info(ring: &mut LogRing, now_ms: u64, msg: &str) {
    let _ = ring.push(LogLevel::Info, now_ms, msg.as_bytes());
}

pub fn log_warn(ring: &mut LogRing, now_ms: u64, msg: &str) {
    let _ = ring.push(LogLevel::Warn, now_ms, msg.as_bytes());
}
