//! plugin-awg: короткоживущий конфигуратор WireGuard/AmneziaWG строго над kmod.
//!
//! userspace-fallback отсутствует по построению: dependency-дерево содержит
//! только std и hiawan-plugin-sdk; внешние команды — `ip`/`awg`/`wg` из OpenWrt.

pub mod config;
pub(crate) mod config31;
pub mod rpc;
pub mod runner;

use hiawan_plugin_sdk::env::PluginEnv;
use hiawan_plugin_sdk::signal;
use rpc::AwgServer;
use runner::SystemRunner;
use std::path::PathBuf;

pub fn run() -> i32 {
    match run_inner() {
        Ok(()) => 0,
        Err(e) => {
            eprintln!("plugin-awg: {e}");
            1
        }
    }
}

fn run_inner() -> Result<(), Box<dyn std::error::Error>> {
    signal::install_default_handlers();
    let env = PluginEnv::from_env()?;
    run_with(&env, &PathBuf::from("."), &signal::shutdown_requested)
}

/// Вся работа конфигуратора с инъецированным окружением и флагом остановки.
pub fn run_with(
    env: &PluginEnv,
    dir: &std::path::Path,
    shutdown: &dyn Fn() -> bool,
) -> Result<(), Box<dyn std::error::Error>> {
    let mut server = AwgServer::new(SystemRunner, dir.to_path_buf());
    if let Some(request) = read_bootstrap_request(&PluginEnv::config_path()) {
        if let Some(reply) = server.handle_line(&request) {
            if reply.contains("\"error\"") {
                eprintln!("plugin-awg: bootstrap failed: {reply}");
                return Err(reply.into());
            }
        }
    }
    Ok(server.serve_with(std::path::Path::new(&env.plugin_sock), shutdown)?)
}

/// Одноразовый запрос из `config.json`: `up` по полному конфигу или `down`
/// по обёртке `{"down":"iface"}`, которую пишет steerd при удалении output.
fn read_bootstrap_request(path: &std::path::Path) -> Option<String> {
    let text = std::fs::read_to_string(path).ok()?;
    let value = hiawan_plugin_sdk::json::parse(&text).ok()?;
    if let Some(iface) = value.get("down").and_then(|x| x.as_str()) {
        return Some(format!(
            "{{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"awg.down\",\"params\":{{\"iface\":\"{}\"}}}}",
            crate::rpc::escape(iface)
        ));
    }
    let params = read_bootstrap_config(path)?;
    Some(format!(
        "{{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"awg.up\",\"params\":{params}}}"
    ))
}

/// Спека может передать конфиг через `config.json` рабочего каталога.
/// Файл может быть как самим конфигом, так и обёрткой `{"config": ...}`.
fn read_bootstrap_config(path: &std::path::Path) -> Option<String> {
    let text = std::fs::read_to_string(path).ok()?;
    let value = hiawan_plugin_sdk::json::parse(&text).ok()?;
    if let Some(cfg) = value.get("config") {
        return Some(encode(cfg));
    }
    if value.get("iface").is_some() {
        return Some(encode(&value));
    }
    None
}

fn encode(v: &hiawan_plugin_sdk::json::JVal) -> String {
    // Пересериализация через минимальный JSON-кодек SDK: без serde-зависимостей.
    match v {
        hiawan_plugin_sdk::json::JVal::Obj(items) => {
            let fields: Vec<String> = items
                .iter()
                .map(|(k, v)| format!("\"{}\":{}", crate::rpc::escape(k), encode(v)))
                .collect();
            format!("{{{}}}", fields.join(","))
        }
        hiawan_plugin_sdk::json::JVal::Arr(items) => {
            format!(
                "[{}]",
                items.iter().map(encode).collect::<Vec<_>>().join(",")
            )
        }
        hiawan_plugin_sdk::json::JVal::Str(s) => {
            format!("\"{}\"", crate::rpc::escape(s))
        }
        hiawan_plugin_sdk::json::JVal::Num(n) => n.to_string(),
        hiawan_plugin_sdk::json::JVal::Bool(b) => b.to_string(),
        hiawan_plugin_sdk::json::JVal::Null => "null".to_string(),
    }
}

#[cfg(test)]
mod lib_tests;
