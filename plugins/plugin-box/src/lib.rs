//! `plugin-box`: единый резидентный плагин прокси-движков (§10.1 ТЗ).
//! `direct`/`interface`/`block`/`group` остаются в ядре; здесь только
//! конфигурация outbound и поднятие TUN/прозрачного порта по JSON-RPC.

pub mod config;
pub mod engine;
pub mod external;
pub mod rpc;
pub mod sni;
pub mod split;

use hiawan_plugin_sdk::env::PluginEnv;
use hiawan_plugin_sdk::ready;
use hiawan_plugin_sdk::signal;
use hiawan_plugin_sdk::uds_server::UdsNdjsonServer;
use std::time::Duration;

pub fn run() -> i32 {
    match run_inner() {
        Ok(()) => 0,
        Err(e) => {
            eprintln!("plugin-box: {e}");
            1
        }
    }
}

fn run_inner() -> Result<(), Box<dyn std::error::Error>> {
    signal::install_default_handlers();
    let env = PluginEnv::from_env()?;
    let server = UdsNdjsonServer::bind(&env.plugin_sock)?;
    ready::mark_ready(&env.plugin_sock)?;
    let mut runtime = rpc::BoxRuntime::new(Box::new(engine::LightEngine::default()));
    eprintln!("plugin-box: listening on {}", env.plugin_sock);
    while !signal::shutdown_requested() {
        let Some(mut conn) = server.try_accept()? else {
            std::thread::sleep(Duration::from_millis(20));
            continue;
        };
        for line in conn.read_lines()? {
            let response = runtime.handle(&line);
            conn.send_line(&response)?;
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn run_fails_without_env() {
        for key in [
            "HIAWAN_CTL_SOCK",
            "HIAWAN_DNS_SOCK",
            "HIAWAN_PLUGIN_SOCK",
            "HIAWAN_PLUGIN_NAME",
        ] {
            std::env::remove_var(key);
        }
        assert_eq!(run(), 1);
    }
}
