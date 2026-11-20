//! Кольцевой буфер логов `steerd` (ответ на вопрос §16.9: свой ring-buffer в
//! tmpfs/памяти + `hiawan-ctl logs` / `get_logs`). Фиксированный размер,
//! **ноль аллокаций при записи**: на 16 МБ Flash писать логи на диск нельзя,
//! а системный `logd` забивается мусором `hostapd`/`dnsmasq`.
//! Каждая запись — слот фиксированного размера, поэтому wrap-around не рвёт кадр.

use alloc::format;
use alloc::string::String;
use alloc::vec;
use alloc::vec::Vec;
use core::fmt;

pub const DEFAULT_LOG_CAPACITY: usize = 64 * 1024;
pub const LOG_SLOT_SIZE: usize = 256;
pub const LOG_HEADER_LEN: usize = 13; // magic[2] level[1] ts[8] len[2]
pub const LOG_MAX_MESSAGE: usize = LOG_SLOT_SIZE - LOG_HEADER_LEN;
pub const LOG_MAGIC: [u8; 2] = *b"HL";

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum LogLevel {
    Error = 0,
    Warn = 1,
    Info = 2,
    Debug = 3,
}

impl LogLevel {
    pub fn from_u8(v: u8) -> Option<LogLevel> {
        match v {
            0 => Some(LogLevel::Error),
            1 => Some(LogLevel::Warn),
            2 => Some(LogLevel::Info),
            3 => Some(LogLevel::Debug),
            _ => None,
        }
    }
    pub fn as_str(&self) -> &'static str {
        match self {
            LogLevel::Error => "ERROR",
            LogLevel::Warn => "WARN",
            LogLevel::Info => "INFO",
            LogLevel::Debug => "DEBUG",
        }
    }
}

impl fmt::Display for LogLevel {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}", self.as_str())
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LogEntry {
    pub level: LogLevel,
    pub now_ms: u64,
    pub message: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LogError {
    /// Ёмкость меньше одного слота или число слотов не степень двойки.
    CapacityTooSmall,
    EmptyMessage,
}

impl fmt::Display for LogError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            LogError::CapacityTooSmall => write!(f, "слишком маленький буфер логов"),
            LogError::EmptyMessage => write!(f, "пустое сообщение"),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LogRing {
    buf: Vec<u8>,
    slots: usize,
    write: usize,
    used: usize,
    seq: u64,
    dropped: u64,
}

impl LogRing {
    /// Одна аллокация при старте; дальше запись не аллоцирует.
    /// Число слотов должно быть степенью двойки: индексы считаются маской
    /// `& (slots - 1)`, чтобы избежать медленного `%` на MIPS32 (§25).
    pub fn new(capacity_bytes: usize) -> Result<LogRing, LogError> {
        let slots = capacity_bytes / LOG_SLOT_SIZE;
        if slots == 0 || !slots.is_power_of_two() {
            return Err(LogError::CapacityTooSmall);
        }
        Ok(LogRing {
            buf: vec![0u8; slots * LOG_SLOT_SIZE],
            slots,
            write: 0,
            used: 0,
            seq: 0,
            dropped: 0,
        })
    }

    pub fn capacity_bytes(&self) -> usize {
        self.slots * LOG_SLOT_SIZE
    }

    pub fn len(&self) -> usize {
        self.used
    }

    pub fn is_empty(&self) -> bool {
        self.used == 0
    }

    pub fn dropped(&self) -> u64 {
        self.dropped
    }

    pub fn clear(&mut self) {
        self.write = 0;
        self.used = 0;
        self.seq = 0;
        self.dropped = 0;
        self.buf.fill(0);
    }

    /// Запись сообщения. Не аллоцирует, не паникует, длинные сообщения обрезаются.
    pub fn push(&mut self, level: LogLevel, now_ms: u64, msg: &[u8]) -> Result<u64, LogError> {
        if msg.is_empty() {
            return Err(LogError::EmptyMessage);
        }
        let n = msg.len().min(LOG_MAX_MESSAGE);
        let start = self.write * LOG_SLOT_SIZE;
        let slot = &mut self.buf[start..start + LOG_SLOT_SIZE];
        slot.fill(0);
        slot[0..2].copy_from_slice(&LOG_MAGIC);
        slot[2] = level as u8;
        slot[3..11].copy_from_slice(&now_ms.to_le_bytes());
        slot[11..13].copy_from_slice(&(n as u16).to_le_bytes());
        slot[LOG_HEADER_LEN..LOG_HEADER_LEN + n].copy_from_slice(&msg[..n]);
        let mask = self.slots - 1;
        self.write = (self.write + 1) & mask;
        if self.used < self.slots {
            self.used += 1;
        } else {
            self.dropped += 1; // вытеснили самую старую запись
        }
        self.seq += 1;
        Ok(self.seq)
    }

    /// `get_logs`: выдать записи в хронологическом порядке с фильтром уровня
    /// и лимитом. Аллокация только здесь (на чтении), не в горячем пути.
    pub fn get_logs(&self, min_level: LogLevel, limit: usize) -> Vec<LogEntry> {
        let mut out = Vec::new();
        if self.used == 0 || limit == 0 {
            return out;
        }
        let mask = self.slots - 1;
        let oldest = (self.write + self.slots - self.used) & mask;
        for i in 0..self.used {
            let idx = (oldest + i) & mask;
            let start = idx * LOG_SLOT_SIZE;
            let slot = &self.buf[start..start + LOG_SLOT_SIZE];
            if slot[0..2] != LOG_MAGIC {
                continue; // битый/пустой слот пропускаем, не паникуем
            }
            let Some(level) = LogLevel::from_u8(slot[2]) else {
                continue;
            };
            if level > min_level {
                continue;
            }
            let ts = u64::from_le_bytes([
                slot[3], slot[4], slot[5], slot[6], slot[7], slot[8], slot[9], slot[10],
            ]);
            let n = u16::from_le_bytes([slot[11], slot[12]]) as usize;
            if n > LOG_MAX_MESSAGE {
                continue;
            }
            out.push(LogEntry {
                level,
                now_ms: ts,
                message: String::from_utf8_lossy(&slot[LOG_HEADER_LEN..LOG_HEADER_LEN + n])
                    .into_owned(),
            });
            if out.len() >= limit {
                break;
            }
        }
        out
    }

    /// Текстовый UART/console лог для `stderr` или файла (§16.16).
    pub fn render_text(&self, min_level: LogLevel) -> String {
        let mut out = String::new();
        for e in self.get_logs(min_level, usize::MAX) {
            out.push_str(&format!(
                "[{}] {} {}\n",
                e.now_ms,
                e.level.as_str(),
                e.message
            ));
        }
        out
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use alloc::string::ToString;

    #[test]
    fn levels_roundtrip_and_display() {
        for (v, l) in [
            (0u8, LogLevel::Error),
            (1, LogLevel::Warn),
            (2, LogLevel::Info),
            (3, LogLevel::Debug),
        ] {
            assert_eq!(LogLevel::from_u8(v), Some(l));
            assert_eq!(l.to_string(), l.as_str());
        }
        assert_eq!(LogLevel::from_u8(9), None);
        assert!(LogLevel::Error < LogLevel::Debug);
    }

    #[test]
    fn errors_display() {
        assert!(!LogError::CapacityTooSmall.to_string().is_empty());
        assert!(!LogError::EmptyMessage.to_string().is_empty());
        assert_eq!(LogRing::new(64), Err(LogError::CapacityTooSmall));
        // 3 слота — не степень двойки: bitmask & (slots-1) был бы некорректен.
        assert_eq!(
            LogRing::new(3 * LOG_SLOT_SIZE),
            Err(LogError::CapacityTooSmall)
        );
    }

    #[test]
    fn new_buffer_has_fixed_capacity_and_is_empty() {
        let r = LogRing::new(DEFAULT_LOG_CAPACITY).unwrap();
        assert_eq!(r.capacity_bytes(), DEFAULT_LOG_CAPACITY);
        assert_eq!(r.len(), 0);
        assert!(r.is_empty());
        assert_eq!(r.dropped(), 0);
        assert_eq!(DEFAULT_LOG_CAPACITY / LOG_SLOT_SIZE, 256);
    }

    #[test]
    fn push_and_get_logs_preserves_order() {
        let mut r = LogRing::new(4 * LOG_SLOT_SIZE).unwrap();
        assert_eq!(r.push(LogLevel::Info, 10, b"first").unwrap(), 1);
        r.push(LogLevel::Warn, 20, b"second").unwrap();
        r.push(LogLevel::Debug, 30, b"third").unwrap();
        assert_eq!(r.len(), 3);
        let logs = r.get_logs(LogLevel::Debug, 10);
        assert_eq!(logs.len(), 3);
        assert_eq!(logs[0].message, "first");
        assert_eq!(logs[1].level, LogLevel::Warn);
        assert_eq!(logs[2].now_ms, 30);
    }

    #[test]
    fn wraparound_evicts_oldest_and_counts_dropped() {
        let mut r = LogRing::new(2 * LOG_SLOT_SIZE).unwrap();
        r.push(LogLevel::Info, 1, b"a").unwrap();
        r.push(LogLevel::Info, 2, b"b").unwrap();
        assert_eq!(r.dropped(), 0);
        r.push(LogLevel::Info, 3, b"c").unwrap();
        assert_eq!(r.dropped(), 1);
        let logs = r.get_logs(LogLevel::Debug, 10);
        assert_eq!(logs.len(), 2);
        assert_eq!(logs[0].message, "b");
        assert_eq!(logs[1].message, "c");
    }

    #[test]
    fn level_filter_and_limit() {
        let mut r = LogRing::new(8 * LOG_SLOT_SIZE).unwrap();
        r.push(LogLevel::Error, 1, b"err").unwrap();
        r.push(LogLevel::Info, 2, b"info").unwrap();
        r.push(LogLevel::Debug, 3, b"dbg").unwrap();
        assert_eq!(r.get_logs(LogLevel::Error, 10).len(), 1);
        assert_eq!(r.get_logs(LogLevel::Info, 10).len(), 2);
        assert_eq!(r.get_logs(LogLevel::Debug, 2).len(), 2);
        assert!(r.get_logs(LogLevel::Debug, 0).is_empty());
    }

    #[test]
    fn long_message_is_truncated_without_panic() {
        let mut r = LogRing::new(2 * LOG_SLOT_SIZE).unwrap();
        let long = vec![b'x'; 1000];
        r.push(LogLevel::Info, 1, &long).unwrap();
        let e = &r.get_logs(LogLevel::Debug, 1)[0];
        assert_eq!(e.message.len(), LOG_MAX_MESSAGE);
    }

    #[test]
    fn empty_message_rejected() {
        let mut r = LogRing::new(2 * LOG_SLOT_SIZE).unwrap();
        assert_eq!(r.push(LogLevel::Info, 1, b""), Err(LogError::EmptyMessage));
        assert!(r.is_empty());
    }

    #[test]
    fn corrupted_slot_is_skipped() {
        let mut r = LogRing::new(2 * LOG_SLOT_SIZE).unwrap();
        r.push(LogLevel::Info, 1, b"ok").unwrap();
        r.buf[0] = 0;
        assert!(r.get_logs(LogLevel::Debug, 10).is_empty());
        assert_eq!(r.len(), 1);
    }

    #[test]
    fn clear_resets_state() {
        let mut r = LogRing::new(2 * LOG_SLOT_SIZE).unwrap();
        r.push(LogLevel::Info, 1, b"x").unwrap();
        r.clear();
        assert!(r.is_empty());
        assert_eq!(r.dropped(), 0);
        assert!(r.get_logs(LogLevel::Debug, 10).is_empty());
        assert!(r.render_text(LogLevel::Debug).is_empty());
    }

    #[test]
    fn render_text_is_uart_friendly() {
        let mut r = LogRing::new(2 * LOG_SLOT_SIZE).unwrap();
        r.push(LogLevel::Warn, 42, b"custom key").unwrap();
        assert_eq!(r.render_text(LogLevel::Debug), "[42] WARN custom key\n");
    }
}
