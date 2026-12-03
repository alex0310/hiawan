//! plugin-dnsd: резидентный DNS forwarder для hiawan.

pub mod config;
pub mod dns_wire;
pub mod forwarder;
pub mod upstream;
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
    run_with(&env, &PluginEnv::config_path(), &signal::shutdown_requested)?;
    Ok(())
}

/// Вся полезная работа с инъецированным окружением и флагом остановки.
pub fn run_with(
    env: &PluginEnv,
    cfg_path: &std::path::Path,
    shutdown: &dyn Fn() -> bool,
) -> Result<(), Box<dyn std::error::Error>> {
    let cfg = config::load_config(cfg_path)?;
    let fwd = forwarder::Forwarder::new(cfg, env.dns_sock.clone());
    let sock = fwd.bind()?;
    hiawan_plugin_sdk::ready::mark_ready(&env.plugin_sock)?;
    eprintln!(
        "plugin-dnsd: listening on {}",
        sock.local_addr().unwrap_or(fwd.cfg.listen)
    );
    forwarder::run_loop(&fwd, &sock, shutdown)?;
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
    fn run_with_uses_injected_env_and_shutdown() {
        use hiawan_plugin_sdk::ready;
        use std::cell::Cell;
        use std::time::{SystemTime, UNIX_EPOCH};

        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let dir = std::env::temp_dir().join(format!("hiawan-dnsd-run-{nanos}"));
        std::fs::create_dir_all(&dir).unwrap();
        let cfg_path = dir.join("config.json");
        std::fs::write(
            &cfg_path,
            r#"{"listen":"127.0.0.1:0","servers":["127.0.0.1:53"]}"#,
        )
        .unwrap();
        let env = PluginEnv {
            ctl_sock: dir.join("ctl.sock").to_string_lossy().to_string(),
            dns_sock: dir.join("dns.sock").to_string_lossy().to_string(),
            plugin_sock: dir.join("plugin.sock").to_string_lossy().to_string(),
            plugin_name: "dnsd".to_string(),
        };
        let stop = Cell::new(true);
        run_with(&env, &cfg_path, &|| stop.get()).unwrap();
        assert!(ready::is_ready(&env.plugin_sock));
        ready::clear_ready(&env.plugin_sock);
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn run_with_reports_config_and_ready_errors() {
        use std::time::{SystemTime, UNIX_EPOCH};

        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let dir = std::env::temp_dir().join(format!("hiawan-dnsd-err-{nanos}"));
        std::fs::create_dir_all(&dir).unwrap();
        let cfg_path = dir.join("config.json");
        std::fs::write(
            &cfg_path,
            r#"{"listen":"127.0.0.1:0","servers":["127.0.0.1:53"]}"#,
        )
        .unwrap();
        let env = PluginEnv {
            ctl_sock: "ctl".into(),
            dns_sock: "dns".into(),
            plugin_sock: "plugin\0bad".into(),
            plugin_name: "dnsd".into(),
        };
        assert!(run_with(&env, &dir.join("missing.json"), &|| true).is_err());
        assert!(run_with(&env, &cfg_path, &|| true).is_err());
        let _ = std::fs::remove_dir_all(dir);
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
