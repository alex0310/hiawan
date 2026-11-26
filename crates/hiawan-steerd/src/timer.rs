//! Чистая логика таймера демона: преобразование интервала в `libc::timespec`.
//!
//! Ширина `time_t`/`tv_nsec` зависит от целевой архитектуры (32-bit mipsel
//! против 64-bit aarch64/x86_64), поэтому поля заполняются через `as _`, а не
//! через жёстко типизированные `i64`: иначе кросс-сборка под 32-bit musl
//! падает с mismatched types. Здесь нет syscalls — только расчёт значений.

#[cfg(test)]
#[path = "timer/tests.rs"]
mod tests;

/// Значение `it_value` для `timerfd_settime`: минимум 1 мс, без переполнения.
pub fn timer_value(interval_ms: u64) -> libc::timespec {
    let ms = interval_ms.max(1);
    libc::timespec {
        tv_sec: (ms / 1000) as _,
        tv_nsec: ((ms % 1000) * 1_000_000) as _,
    }
}
