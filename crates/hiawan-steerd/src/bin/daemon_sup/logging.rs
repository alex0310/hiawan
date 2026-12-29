use hiawan_core::logbuf::{LogLevel, LogRing};

pub fn log_info(ring: &mut LogRing, now_ms: u64, msg: &str) {
    let _ = ring.push(LogLevel::Info, now_ms, msg.as_bytes());
}

pub fn log_warn(ring: &mut LogRing, now_ms: u64, msg: &str) {
    let _ = ring.push(LogLevel::Warn, now_ms, msg.as_bytes());
}

/// Системные события Zapret2 пишем в его собственный лог (вкладка Log Zapret2).
pub fn log_zapret(msg: &str) {
    use std::fs::OpenOptions;
    use std::io::Write;
    if let Ok(mut f) = OpenOptions::new()
        .create(true)
        .append(true)
        .open("/tmp/hiawan-zapret2-install.log")
    {
        let _ = writeln!(f, "{msg}");
    }
}
