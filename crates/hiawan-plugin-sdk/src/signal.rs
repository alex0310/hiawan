//! Обработчики SIGTERM/SIGINT/SIGPIPE для плагинов.

use std::sync::atomic::{AtomicBool, Ordering};

static SHUTDOWN: AtomicBool = AtomicBool::new(false);

extern "C" fn on_term(_: i32) {
    SHUTDOWN.store(true, Ordering::Relaxed);
}

pub fn shutdown_requested() -> bool {
    SHUTDOWN.load(Ordering::Relaxed)
}

pub fn reset_shutdown_flag() {
    SHUTDOWN.store(false, Ordering::Relaxed);
}

pub fn request_shutdown() {
    SHUTDOWN.store(true, Ordering::Relaxed);
}

const SIGTERM: i32 = 15;
const SIGINT: i32 = 2;
const SIGPIPE: i32 = 13;
const SIG_IGN: usize = 1;

#[repr(C)]
#[derive(Clone, Copy)]
struct SigSet {
    bits: [u64; 16], // 128 bytes, matches Linux sigset_t
}

impl SigSet {
    const fn empty() -> Self {
        SigSet { bits: [0; 16] }
    }
}

#[cfg(target_arch = "aarch64")]
#[repr(C)]
#[derive(Clone, Copy)]
struct SigAction {
    sa_handler: usize,
    sa_mask: SigSet,
    sa_flags: i32,
    _pad: i32,
    sa_restorer: usize,
}

#[cfg(target_arch = "x86_64")]
#[repr(C)]
#[derive(Clone, Copy)]
struct SigAction {
    sa_handler: usize,
    sa_flags: u64,
    sa_restorer: usize,
    sa_mask: SigSet,
}

#[cfg(not(any(target_arch = "aarch64", target_arch = "x86_64")))]
#[repr(C)]
#[derive(Clone, Copy)]
struct SigAction {
    sa_handler: usize,
    sa_flags: u64,
    sa_restorer: usize,
    sa_mask: SigSet,
}

impl SigAction {
    fn handler(h: usize) -> Self {
        SigAction {
            sa_handler: h,
            sa_flags: 0,
            sa_restorer: 0,
            sa_mask: SigSet::empty(),
            #[cfg(target_arch = "aarch64")]
            _pad: 0,
        }
    }
}

extern "C" {
    fn sigaction(signum: i32, act: *const SigAction, oldact: *mut SigAction) -> i32;
}

/// Установить SIGTERM/SIGINT -> shutdown flag, SIGPIPE -> IGN через sigaction/signal.
pub fn install_default_handlers() {
    reset_shutdown_flag();
    let sa = SigAction::handler(on_term as *const () as usize);
    unsafe {
        let _ = sigaction(SIGTERM, &sa, std::ptr::null_mut());
        let _ = sigaction(SIGINT, &sa, std::ptr::null_mut());
    }
    // SIGPIPE: SIG_IGN - simple signal() is fine and portable
    extern "C" {
        fn signal(signum: i32, handler: usize) -> usize;
    }
    unsafe {
        let _ = signal(SIGPIPE, SIG_IGN);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn shutdown_flag_roundtrip() {
        reset_shutdown_flag();
        assert!(!shutdown_requested());
        SHUTDOWN.store(true, Ordering::Relaxed);
        assert!(shutdown_requested());
        reset_shutdown_flag();
        assert!(!shutdown_requested());
    }

    #[test]
    fn install_handlers_does_not_panic() {
        install_default_handlers();
        assert!(!shutdown_requested());
    }

    #[test]
    fn sigaction_struct_has_handler_first() {
        let sa = SigAction::handler(0x1234);
        assert_eq!(sa.sa_handler, 0x1234);
        #[allow(clippy::unnecessary_cast)]
        {
            assert_eq!(sa.sa_flags as i64, 0i64);
        }
    }

    #[test]
    fn on_term_sets_shutdown_flag() {
        reset_shutdown_flag();
        assert!(!shutdown_requested());
        on_term(SIGTERM);
        assert!(shutdown_requested());
        reset_shutdown_flag();
    }

    #[test]
    fn request_shutdown_sets_flag() {
        reset_shutdown_flag();
        assert!(!shutdown_requested());
        request_shutdown();
        assert!(shutdown_requested());
        reset_shutdown_flag();
    }
}
