//! plugin-dnsd: резидентный DNS forwarder для hiawan.

pub mod config;
pub mod dns_wire;
pub mod forwarder;
pub mod upstream_tls;

use hiawan_plugin_sdk::env::PluginEnv;
use hiawan_plugin_sdk::signal;

/// Точка входа плагина. Возвращает код выхода.
pub fn run() -> i32 {
    match run_inner() {
        Ok(()) => 0,
        Err(e) => {
            eprintln!("plugin-dnsd: {e}");
            1
        }
    }
}

fn run_inner() -> Result<(), Box<dyn std::error::Error>> {
    signal::install_default_handlers();
    let env = PluginEnv::from_env()?;
    let cfg_path = PluginEnv::config_path();
    let cfg = config::load_config(&cfg_path)?;
    let fwd = forwarder::Forwarder::new(cfg, env.dns_sock);
    let sock = fwd.bind()?;
    hiawan_plugin_sdk::ready::mark_ready(&env.plugin_sock)?;
    eprintln!(
        "plugin-dnsd: listening on {}",
        sock.local_addr().unwrap_or(fwd.cfg.listen)
    );
    forwarder::run_loop(&fwd, &sock)?;
    eprintln!("plugin-dnsd: shutdown");
    Ok(())
}

/// Для тестов: проверка что run возвращает код ошибки при отсутствии env.
#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Mutex;

    static LOCK: Mutex<()> = Mutex::new(());

    #[test]
    fn run_fails_without_env() {
        let _g = LOCK.lock().unwrap();
        // clear env vars
        for k in [
            "HIAWAN_CTL_SOCK",
            "HIAWAN_DNS_SOCK",
            "HIAWAN_PLUGIN_SOCK",
            "HIAWAN_PLUGIN_NAME",
        ] {
            std::env::remove_var(k);
        }
        let code = run();
        assert_eq!(code, 1);
    }

    #[test]
    fn run_inner_fails_without_env() {
        let _g = LOCK.lock().unwrap();
        for k in [
            "HIAWAN_CTL_SOCK",
            "HIAWAN_DNS_SOCK",
            "HIAWAN_PLUGIN_SOCK",
            "HIAWAN_PLUGIN_NAME",
        ] {
            std::env::remove_var(k);
        }
        assert!(run_inner().is_err());
    }
}
