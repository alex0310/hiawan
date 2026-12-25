use std::fs;

/// Прочитать VmRSS (kB) из `/proc/<pid>/statm` (второе поле, в страницах).
/// Возвращает `None` при ошибке чтения/парсинга.
pub fn read_vmrss_kb(pid: i32) -> Option<u64> {
    let text = fs::read_to_string(format!("/proc/{pid}/statm")).ok()?;
    let resident_pages: u64 = text.split_whitespace().nth(1)?.parse().ok()?;
    let page_kb = (unsafe { libc::sysconf(libc::_SC_PAGESIZE) } as u64) / 1024;
    Some(resident_pages.saturating_mul(page_kb.max(1)))
}

/// Доступная память хоста в байтах (`MemAvailable` из `/proc/meminfo`).
/// 0, если файл недоступен — caller трактует это как «лимит неизвестен».
pub fn available_memory_bytes() -> u64 {
    let Ok(text) = fs::read_to_string("/proc/meminfo") else {
        return 0;
    };
    for line in text.lines() {
        if let Some(rest) = line.strip_prefix("MemAvailable:") {
            let kb = rest
                .split_whitespace()
                .next()
                .and_then(|s| s.parse::<u64>().ok())
                .unwrap_or(0);
            return kb.saturating_mul(1024);
        }
    }
    0
}

/// Проверить превышение лимита RSS.
pub fn rss_over_limit(pid: i32, limit_kb: u64) -> bool {
    read_vmrss_kb(pid).map(|kb| kb > limit_kb).unwrap_or(false)
}
