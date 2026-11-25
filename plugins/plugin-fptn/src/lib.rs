//! plugin-fptn: JSON-RPC 2.0 NDJSON мост к FPTN-клиенту.

pub mod api;
pub mod backend;
pub mod config;
pub mod ctrl;
pub mod ip;
pub mod keepalive;
pub mod net;
pub mod protocol;
pub mod rpc;
pub mod time;
pub mod transport;
pub mod tun;
pub mod types;
pub mod util;

use hiawan_plugin_sdk::env::PluginEnv;
use hiawan_plugin_sdk::signal;

pub fn run() -> i32 {
    match run_inner() {
        Ok(()) => 0,
        Err(e) => {
            eprintln!("plugin-fptn: {e}");
            1
        }
    }
}

fn run_inner() -> Result<(), Box<dyn std::error::Error>> {
    signal::install_default_handlers();
    let env = PluginEnv::from_env()?;
    let mut server = rpc::RpcServer::bind(&env.plugin_sock)?;
    hiawan_plugin_sdk::ready::mark_ready(&env.plugin_sock)?;
    eprintln!("plugin-fptn: listening on {}", env.plugin_sock);
    server.run()
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Mutex;
    static LOCK: Mutex<()> = Mutex::new(());

    #[test]
    fn run_fails_without_env() {
        let _g = LOCK.lock().unwrap();
        for k in [
            "HIAWAN_CTL_SOCK",
            "HIAWAN_DNS_SOCK",
            "HIAWAN_PLUGIN_SOCK",
            "HIAWAN_PLUGIN_NAME",
        ] {
            std::env::remove_var(k);
        }
        assert_eq!(run(), 1);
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
