//! Ограничение частоты logging отказов `SO_PEERCRED` (§6/§13 ТЗ).
//!
//! Чистая логика без сокетов: ключ — `uid/gid` клиента, поэтому один локальный
//! пользователь не может забить кольцевой журнал, пересоздавая процессы с
//! новыми `pid`. Состояние ограничено как числом событий на ключ, так и числом
//! самих ключей.

use crate::peercred::PeerCred;
use std::collections::VecDeque;
use std::time::Instant;

pub const DEFAULT_WINDOW_MS: u64 = 60_000;
pub const DEFAULT_MAX_EVENTS: usize = 5;
pub const DEFAULT_MAX_KEYS: usize = 256;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct DenyKey {
    uid: u32,
    gid: u32,
}

impl DenyKey {
    fn new(cred: &PeerCred) -> Self {
        DenyKey {
            uid: cred.uid,
            gid: cred.gid,
        }
    }
}

/// Разрешает записать в лог только первые `max_events` отказов от пары
/// `uid/gid` в скользящем окне `window_ms`.
pub struct DenyLimiter {
    window_ms: u64,
    max_events: usize,
    max_keys: usize,
    seen: Vec<(DenyKey, VecDeque<u64>)>,
    epoch: Instant,
    /// Все отказы (не только записанные в лог) — для метрики `hiawan_ctl_denied_total`.
    denied_total: u64,
}

impl Default for DenyLimiter {
    fn default() -> Self {
        Self::new(DEFAULT_WINDOW_MS, DEFAULT_MAX_EVENTS, DEFAULT_MAX_KEYS)
    }
}

impl DenyLimiter {
    pub fn new(window_ms: u64, max_events: usize, max_keys: usize) -> Self {
        DenyLimiter {
            window_ms,
            max_events,
            max_keys,
            seen: Vec::new(),
            epoch: Instant::now(),
            denied_total: 0,
        }
    }

    pub fn denied_total(&self) -> u64 {
        self.denied_total
    }

    /// Вариант с собственным монотонным счётчиком времени для glue-кода.
    pub fn should_log(&mut self, cred: &PeerCred) -> bool {
        let now_ms = self.epoch.elapsed().as_millis().min(u64::MAX as u128) as u64;
        self.should_log_at(cred, now_ms)
    }

    /// Детерминированный вариант для тестов и внешних циклов с `now_ms`.
    pub fn should_log_at(&mut self, cred: &PeerCred, now_ms: u64) -> bool {
        self.denied_total = self.denied_total.saturating_add(1);
        let key = DenyKey::new(cred);
        let idx = match self.seen.iter().position(|(k, _)| *k == key) {
            Some(idx) => idx,
            None => {
                if self.seen.len() >= self.max_keys {
                    if self.max_keys == 0 {
                        return false;
                    }
                    self.seen.remove(0);
                }
                self.seen.push((key, VecDeque::new()));
                self.seen.len() - 1
            }
        };
        let cutoff = now_ms.saturating_sub(self.window_ms);
        let times = &mut self.seen[idx].1;
        while times.front().is_some_and(|&ts| ts < cutoff) {
            times.pop_front();
        }
        if times.len() >= self.max_events {
            return false;
        }
        times.push_back(now_ms);
        true
    }
}

#[cfg(test)]
#[path = "limiter/tests.rs"]
mod tests;
