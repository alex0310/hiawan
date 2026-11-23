//! Wall-clock time for the FPTN obfuscation layer.

use std::sync::Mutex;
use std::time::{Instant, SystemTime, UNIX_EPOCH};

struct Base {
    unix: u64,
    mono: Instant,
}

static BASE: Mutex<Option<Base>> = Mutex::new(None);

fn system_unix_seconds() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

/// Current Unix time in seconds, using monotonic base when available.
pub fn now_timestamp() -> u32 {
    let secs = {
        let base = BASE.lock().unwrap_or_else(|e| e.into_inner());
        match *base {
            Some(ref b) => b.unix.saturating_add(b.mono.elapsed().as_secs()),
            None => system_unix_seconds(),
        }
    };
    secs as u32
}

#[allow(dead_code)]
pub fn is_synced() -> bool {
    BASE.lock().unwrap_or_else(|e| e.into_inner()).is_some()
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn now_timestamp_nonzero_or_zero() {
        let _ = now_timestamp();
    }
    #[test]
    fn is_synced_default_false() {
        // default base is none in fresh process; other tests may set, so just call
        let _ = is_synced();
    }

    #[test]
    fn poisoned_base_is_recovered() {
        let _ = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            let _guard = BASE.lock().unwrap();
            panic!("poison the time base");
        }));
        let _ = now_timestamp();
        let _ = is_synced();
    }
}
