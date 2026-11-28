//! Обёртки `hiawan-ctl` над генератором `hiawan-core::rules`.
//! CLI печатает готовый текст, не вызывая `nft`/`ip` напрямую.

use alloc::format;
use alloc::string::String;
use alloc::string::ToString;
use alloc::vec::Vec;
use hiawan_core::rules;

pub fn emit_nft() -> String {
    rules::render_nftables(&rules::DEFAULT_NFT)
}

pub fn emit_nft_with_sets(route_id: u8) -> String {
    rules::render_nftables_with_sets(&rules::DEFAULT_NFT, route_id)
}

pub fn emit_ip_rules(routes: &[(u8, u32, u32)]) -> Vec<String> {
    let converted: Vec<rules::PbrRule> = routes
        .iter()
        .map(|(route_id, table, priority)| rules::IpRuleSpec::new(*route_id, *table, *priority))
        .collect();
    rules::render_ip_rules(&converted)
}

pub fn emit_dnsmasq_nftset(domains: &[&str], family: u8, table: &str, set: &str) -> String {
    rules::render_dnsmasq_nftset(domains, family, table, set)
}

/// `hiawan-ctl logs` → JSON-RPC `get_logs` к ring-buffer в `steerd`.
/// Уровень: 0 = ERROR, 1 = WARN, 2 = INFO, 3 = DEBUG.
pub fn render_get_logs_request(min_level: u8, limit: usize) -> String {
    format!(
        "{{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"get_logs\",\"params\":{{\"min_level\":{},\"limit\":{}}}}}",
        min_level,
        limit
    )
}

/// `hiawan-ctl apply` → JSON-RPC `apply` к `steerd` (перечитать спеку плагинов).
pub fn render_apply_request() -> String {
    String::from("{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"apply\"}")
}

/// Универсальный кадр для расширенных методов §6 ТЗ. peaceful параметры
/// экранируются `serde_json`, а не ручным форматированием.
pub fn render_request(method: &str, params: Option<serde_json::Value>) -> String {
    match params {
        Some(p) => {
            serde_json::json!({"jsonrpc":"2.0","id":1,"method":method,"params":p}).to_string()
        }
        None => serde_json::json!({"jsonrpc":"2.0","id":1,"method":method}).to_string(),
    }
}

pub fn render_explain_request(query: &str) -> String {
    render_request("explain", Some(serde_json::json!({"query": query})))
}

pub fn render_plugin_remove_request(name: &str) -> String {
    render_request("plugin.remove", Some(serde_json::json!({"name": name})))
}

pub fn render_events_request(limit: usize) -> String {
    render_request("events", Some(serde_json::json!({"limit": limit})))
}

/// `hiawan-ctl tunnel <up|down|status>` → control-plane демона.
pub fn render_tunnel_request(action: crate::cli::TunnelAction) -> String {
    let method = match action {
        crate::cli::TunnelAction::Up => "warp.up",
        crate::cli::TunnelAction::Down => "warp.down",
        crate::cli::TunnelAction::Status => "status",
    };
    format!("{{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"{method}\"}}")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn extended_requests_are_valid_json_rpc() {
        let v: serde_json::Value = serde_json::from_str(&render_request("diag", None)).unwrap();
        assert_eq!(v["method"], "diag");
        assert_eq!(v["jsonrpc"], "2.0");
        let v: serde_json::Value = serde_json::from_str(&render_explain_request("a\"b")).unwrap();
        assert_eq!(v["params"]["query"], "a\"b");
        let v: serde_json::Value =
            serde_json::from_str(&render_plugin_remove_request("dnsd")).unwrap();
        assert_eq!(v["method"], "plugin.remove");
        let v: serde_json::Value = serde_json::from_str(&render_events_request(7)).unwrap();
        assert_eq!(v["params"]["limit"], 7);
    }

    #[test]
    fn emit_nft_contains_mangle_priority() {
        let s = emit_nft();
        assert!(s.contains("table inet hiawan"));
        assert!(s.contains("priority mangle"));
        assert!(s.contains("queue num 0 bypass"));
    }

    #[test]
    fn emit_nft_with_sets_has_fast_path() {
        let s = emit_nft_with_sets(1);
        assert!(s.contains("set hiawan_v4"));
        assert!(s.contains("# Step 0 - DNS fast-path"));
    }

    #[test]
    fn emit_ip_rules_has_mandatory_mask() {
        let out = emit_ip_rules(&[(1, 101, 1000), (2, 102, 1010)]);
        assert_eq!(out.len(), 4);
        assert!(out.iter().all(|s| s.contains("/0x00ff0000")));
        assert!(out[0].contains("lookup 101"));
        assert!(out[3].starts_with("ip -6 rule"));
        assert!(emit_ip_rules(&[]).is_empty());
    }

    #[test]
    fn emit_dnsmasq_nftset_is_canonical() {
        assert_eq!(
            emit_dnsmasq_nftset(&["example.com"], 4, "hiawan", "hiawan_v4"),
            "nftset=/example.com/4#inet#hiawan#hiawan_v4"
        );
    }

    #[test]
    fn get_logs_request_is_json_rpc() {
        let r = render_get_logs_request(1, 100);
        let v: serde_json::Value = serde_json::from_str(&r).unwrap();
        assert_eq!(v["method"], "get_logs");
        assert_eq!(v["params"]["min_level"], 1);
        assert_eq!(v["params"]["limit"], 100);
        assert_eq!(v["jsonrpc"], "2.0");
    }

    #[test]
    fn apply_request_is_json_rpc() {
        let r = render_apply_request();
        let v: serde_json::Value = serde_json::from_str(&r).unwrap();
        assert_eq!(v["method"], "apply");
        assert_eq!(v["jsonrpc"], "2.0");
        assert_eq!(v["id"], 1);
    }

    #[test]
    fn tunnel_requests_are_json_rpc() {
        use crate::cli::TunnelAction;
        for (action, method) in [
            (TunnelAction::Up, "warp.up"),
            (TunnelAction::Down, "warp.down"),
            (TunnelAction::Status, "status"),
        ] {
            let r = render_tunnel_request(action);
            let v: serde_json::Value = serde_json::from_str(&r).unwrap();
            assert_eq!(v["method"], method);
            assert_eq!(v["jsonrpc"], "2.0");
            assert_eq!(v["id"], 1);
        }
    }
}
