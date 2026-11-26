//! Тесты чистого расчёта `timespec` без вызовов `timerfd`.

use super::timer_value;

/// Расширяем до `i128`: ширина полей `timespec` различается на 32/64-bit,
/// а приведение к `i64` на 64-bit вызвало бы `clippy::unnecessary_cast`.
fn parts(ms: u64) -> (i128, i128) {
    let spec = timer_value(ms);
    (spec.tv_sec as i128, spec.tv_nsec as i128)
}

#[test]
fn interval_is_converted_to_seconds_and_nanoseconds() {
    assert_eq!(parts(1_500), (1, 500_000_000));
    assert_eq!(parts(PURGE_INTERVAL_MS), (60, 0));
}

#[test]
fn zero_interval_is_clamped_to_one_millisecond() {
    assert_eq!(parts(0), (0, 1_000_000));
}

#[test]
fn subsecond_interval_keeps_seconds_zero() {
    assert_eq!(parts(999), (0, 999_000_000));
}

#[test]
fn large_interval_does_not_panic() {
    let spec = timer_value(u64::MAX);
    let _ = (spec.tv_sec as i128, spec.tv_nsec as i128);
}

const PURGE_INTERVAL_MS: u64 = 60_000;
