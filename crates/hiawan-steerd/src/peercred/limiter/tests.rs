//! Тесты ограничения частоты отказов (§6/§13 ТЗ).

use super::*;

fn cred(uid: u32, gid: u32) -> PeerCred {
    PeerCred { pid: 100, uid, gid }
}

#[test]
fn first_events_are_logged_then_rate_limited() {
    let mut limiter = DenyLimiter::default();
    for i in 0..DEFAULT_MAX_EVENTS {
        assert!(limiter.should_log_at(&cred(1000, 1000), 1000 + i as u64));
    }
    assert!(!limiter.should_log_at(&cred(1000, 1000), 2000));
    assert_eq!(limiter.seen.len(), 1);
    assert_eq!(limiter.denied_total(), (DEFAULT_MAX_EVENTS + 1) as u64);
}

#[test]
fn events_expire_after_window() {
    let mut limiter = DenyLimiter::new(1000, 2, 4);
    assert!(limiter.should_log_at(&cred(7, 7), 100));
    assert!(limiter.should_log_at(&cred(7, 7), 200));
    assert!(!limiter.should_log_at(&cred(7, 7), 300));
    // Граница окна: события старше `now-window` больше не считаются.
    assert!(limiter.should_log_at(&cred(7, 7), 1201));
}

#[test]
fn different_uid_gid_pairs_have_separate_budgets() {
    let mut limiter = DenyLimiter::new(1000, 1, 4);
    assert!(limiter.should_log_at(&cred(1, 1), 10));
    assert!(!limiter.should_log_at(&cred(1, 1), 11));
    assert!(limiter.should_log_at(&cred(1, 2), 12));
    assert!(limiter.should_log_at(&cred(2, 1), 13));
    assert_eq!(limiter.seen.len(), 3);
}

#[test]
fn key_count_is_bounded() {
    let mut limiter = DenyLimiter::new(1000, 1, 2);
    assert!(limiter.should_log_at(&cred(1, 1), 1));
    assert!(limiter.should_log_at(&cred(2, 2), 2));
    assert!(limiter.should_log_at(&cred(3, 3), 3));
    assert_eq!(limiter.seen.len(), 2);
    // Самый старый ключ вытеснен, поэтому его бюджет снова полный.
    assert!(limiter.should_log_at(&cred(1, 1), 4));

    let mut disabled = DenyLimiter::new(1000, 1, 0);
    assert!(!disabled.should_log_at(&cred(1, 1), 5));
}

#[test]
fn wall_clock_wrapper_is_usable() {
    let mut limiter = DenyLimiter::default();
    assert!(limiter.should_log(&cred(42, 42)));
}

#[test]
fn constants_are_stable() {
    assert_eq!(DEFAULT_WINDOW_MS, 60_000);
    assert_eq!(DEFAULT_MAX_EVENTS, 5);
    assert_eq!(DEFAULT_MAX_KEYS, 256);
}
