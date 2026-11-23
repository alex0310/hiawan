//! Рендеринг DNS upstream серверов из spec.json в UCI-конфиг hiawan.
//! Чистая логика: spec Value -> UCI-строки. Запись через `uci` — в glue.

use serde_json::Value;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UciDnsServer {
    pub protocol: Option<String>,
    pub address: String,
    pub port: Option<u16>,
    pub sni: Option<String>,
    pub path: Option<String>,
    pub detour: Option<String>,
    pub origin_url: Option<String>,
}

pub fn dns_servers_from_spec(root: &Value) -> Vec<UciDnsServer> {
    let Some(servers) = root
        .get("dns")
        .and_then(|d| d.get("servers"))
        .and_then(|s| s.as_array())
    else {
        return Vec::new();
    };
    servers.iter().filter_map(server_from_value).collect()
}

fn server_from_value(v: &Value) -> Option<UciDnsServer> {
    let obj = v.as_object()?;
    let address = obj.get("address")?.as_str()?.to_string();
    Some(UciDnsServer {
        protocol: obj
            .get("protocol")
            .and_then(|v| v.as_str())
            .map(String::from),
        address,
        port: obj
            .get("port")
            .and_then(|v| v.as_u64())
            .and_then(|p| u16::try_from(p).ok()),
        sni: obj.get("sni").and_then(|v| v.as_str()).map(String::from),
        path: obj.get("path").and_then(|v| v.as_str()).map(String::from),
        detour: obj.get("detour").and_then(|v| v.as_str()).map(String::from),
        origin_url: obj
            .get("origin_url")
            .and_then(|v| v.as_str())
            .map(String::from),
    })
}

/// Рендерит shell-скрипт для идемпотентной замены dns_server секций.
/// Использует uci CLI; безопасен при отсутствии секций.
pub fn render_uci_sync_script(servers: &[UciDnsServer]) -> String {
    use std::fmt::Write;
    let mut s = String::new();
    s.push_str("set -e\n");
    s.push_str("while uci -q delete hiawan.@dns_server[0] >/dev/null 2>&1; do :; done\n");
    for srv in servers {
        s.push_str("uci add hiawan dns_server >/dev/null\n");
        push_opt(&mut s, "protocol", srv.protocol.as_deref());
        push_opt(&mut s, "address", Some(&srv.address));
        if let Some(port) = srv.port {
            let _ = writeln!(s, "uci set hiawan.@dns_server[-1].port='{port}'");
        }
        push_opt(&mut s, "sni", srv.sni.as_deref());
        push_opt(&mut s, "path", srv.path.as_deref());
        push_opt(&mut s, "detour", srv.detour.as_deref());
        push_opt(&mut s, "origin_url", srv.origin_url.as_deref());
    }
    s.push_str("uci commit hiawan\n");
    s
}

fn push_opt(s: &mut String, key: &str, val: Option<&str>) {
    use std::fmt::Write;
    if let Some(v) = val {
        let escaped = v.replace('\'', "'\\''");
        let _ = writeln!(s, "uci set hiawan.@dns_server[-1].{key}='{escaped}'");
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn dns_servers_from_spec_extracts_fields() {
        let root = json!({
            "dns": {"servers": [
                {"protocol":"doh","address":"1.1.1.1","port":443,"sni":"cf","path":"/dns-query","detour":"wg0","origin_url":"https://cf/dns-query"},
                {"protocol":"dot","address":"9.9.9.9","port":853}
            ]}
        });
        let servers = dns_servers_from_spec(&root);
        assert_eq!(servers.len(), 2);
        assert_eq!(servers[0].address, "1.1.1.1");
        assert_eq!(servers[0].port, Some(443));
        assert_eq!(servers[0].detour.as_deref(), Some("wg0"));
        assert_eq!(
            servers[0].origin_url.as_deref(),
            Some("https://cf/dns-query")
        );
        assert_eq!(servers[1].protocol.as_deref(), Some("dot"));
        assert_eq!(servers[1].sni, None);
    }

    #[test]
    fn dns_servers_from_spec_empty_when_missing() {
        assert!(dns_servers_from_spec(&json!({"version":2})).is_empty());
        assert!(dns_servers_from_spec(&json!({"dns":{}})).is_empty());
    }

    #[test]
    fn render_uci_sync_script_has_delete_add_commit() {
        let servers = vec![UciDnsServer {
            protocol: Some("doh".into()),
            address: "1.1.1.1".into(),
            port: Some(443),
            sni: Some("example.com".into()),
            path: Some("/dns-query".into()),
            detour: None,
            origin_url: Some("https://example.com/dns-query".into()),
        }];
        let script = render_uci_sync_script(&servers);
        assert!(script.contains("uci -q delete hiawan.@dns_server[0]"));
        assert!(script.contains("uci add hiawan dns_server"));
        assert!(script.contains("uci set hiawan.@dns_server[-1].protocol='doh'"));
        assert!(script.contains("uci set hiawan.@dns_server[-1].address='1.1.1.1'"));
        assert!(script.contains("uci set hiawan.@dns_server[-1].port='443'"));
        assert!(script
            .contains("uci set hiawan.@dns_server[-1].origin_url='https://example.com/dns-query'"));
        assert!(script.contains("uci commit hiawan"));
        assert!(!script.contains("detour"));
    }

    #[test]
    fn render_uci_sync_script_escapes_quotes() {
        let servers = vec![UciDnsServer {
            protocol: None,
            address: "1.2.3.4".into(),
            port: None,
            sni: Some("a'b".into()),
            path: None,
            detour: None,
            origin_url: None,
        }];
        let script = render_uci_sync_script(&servers);
        assert!(script.contains("sni='a'\\''b'"));
    }

    #[test]
    fn render_uci_sync_script_empty_deletes_only() {
        let script = render_uci_sync_script(&[]);
        assert!(script.contains("delete hiawan.@dns_server[0]"));
        assert!(script.contains("uci commit hiawan"));
        assert!(!script.contains("uci add hiawan dns_server"));
    }
}
