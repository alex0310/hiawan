//! plugin-fptn: JSON-RPC 2.0 NDJSON мост к FPTN-клиенту.

pub mod api;
pub mod backend;
pub mod check;
pub mod check_network;
pub mod config;
pub mod ctrl;
pub mod domains;
pub mod ip;
pub mod keepalive;
pub mod net;
pub mod probe;
pub mod protocol;
pub mod rpc;
pub mod strategy;
pub mod time;
pub mod transport;
pub mod tun;
pub mod types;
pub mod util;

use hiawan_plugin_sdk::env::PluginEnv;
use hiawan_plugin_sdk::signal;

/// Ранние CLI-флаги эталонного клиента: работают без env и без UDS.
/// `None` — обычный запуск плагина.
pub fn cli(args: &[String]) -> Option<i32> {
    match args.first().map(String::as_str) {
        Some("--print-split-tunnel-domains") => {
            let path = args
                .get(1)
                .cloned()
                .or_else(|| std::env::var("FPTN_SPLIT_DOMAINS_FILE").ok())
                .unwrap_or_else(|| domains::DEFAULT_DOMAINS_FILE.to_string());
            match domains::load_domains(&path) {
                Ok(list) => {
                    print!("{}", domains::render_domains(&list));
                    Some(0)
                }
                Err(e) => {
                    eprintln!("plugin-fptn: --print-split-tunnel-domains: {e}");
                    Some(1)
                }
            }
        }
        Some("--check-network") => {
            // Полная сетевая проверка без TUN и root — аналог эталонного --check.
            let value = |key: &str| -> String {
                args.iter()
                    .position(|a| a == key)
                    .and_then(|i| args.get(i + 1))
                    .cloned()
                    .unwrap_or_default()
            };
            let p = check_network::NetCheckParams {
                token: std::env::var("FPTN_ACCESS_TOKEN").unwrap_or_default(),
                sni: value("--sni"),
                bypass_method: {
                    let v = value("--bypass-method");
                    if v.is_empty() {
                        "obfuscation".to_string()
                    } else {
                        v
                    }
                },
                preferred_server: value("--preferred-server"),
                timeout_ms: value("--timeout-ms")
                    .parse()
                    .unwrap_or(check_network::DEFAULT_TIMEOUT_MS),
                fwmark: 0,
            };
            let r = check_network::run_real(&p);
            println!("{}", check_network::render_json(&r));
            Some(if r.ok { 0 } else { 1 })
        }
        Some("--check") => {
            let token = std::env::var("FPTN_ACCESS_TOKEN").unwrap_or_default();
            match check::check_token(&token) {
                Ok(r) => {
                    println!(
                        "{{\"ok\":true,\"servers\":{},\"endpoints\":{},\"version\":{}}}",
                        r.servers, r.endpoints, r.version
                    );
                    Some(0)
                }
                Err(e) => {
                    eprintln!("plugin-fptn: --check: {e}");
                    Some(1)
                }
            }
        }
        _ => None,
    }
}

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
    use base64::Engine;
    use std::sync::Mutex;
    static LOCK: Mutex<()> = Mutex::new(());

    #[test]
    fn cli_early_exit_flags() {
        let _g = LOCK.lock().unwrap();
        let empty: Vec<String> = Vec::new();
        assert_eq!(cli(&empty), None);
        let dir = std::env::temp_dir().join(format!("hiawan-cli-domains-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let file = dir.join("domains.txt");
        std::fs::write(&file, "example.com\n").unwrap();
        let list: Vec<String> = vec![
            "--print-split-tunnel-domains".into(),
            file.to_string_lossy().into_owned(),
        ];
        assert_eq!(cli(&list), Some(0));
        let missing: Vec<String> = vec!["--print-split-tunnel-domains".into()];
        assert_eq!(cli(&missing), Some(1));
        let _ = std::fs::remove_dir_all(dir);
        std::env::remove_var("FPTN_SPLIT_DOMAINS_FILE");
        std::env::remove_var("FPTN_ACCESS_TOKEN");
        let check: Vec<String> = vec!["--check".into()];
        assert_eq!(cli(&check), Some(1));
        std::env::set_var(
            "FPTN_ACCESS_TOKEN",
            format!(
                "fptn:{}",
                base64::engine::general_purpose::STANDARD
                    .encode(r#"{"version":1,"servers":[{"host":"127.0.0.1","port":443}]}"#)
            ),
        );
        assert_eq!(cli(&check), Some(0));
        std::env::remove_var("FPTN_ACCESS_TOKEN");
    }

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

#[cfg(test)]
mod network_cli_tests {
    use super::*;

    #[test]
    fn check_network_flag_reports_token_error() {
        std::env::remove_var("FPTN_ACCESS_TOKEN");
        let a = vec![
            "--check-network".to_string(),
            "--timeout-ms".into(),
            "10".into(),
        ];
        assert_eq!(cli(&a), Some(1));
    }
}
