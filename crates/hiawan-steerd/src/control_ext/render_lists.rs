//! Рендеры JSON-RPC ответов для спеки и списков доменов.

use super::*;

pub fn render_spec_get_response(path: &str, text: &str) -> String {
    json!({
        "jsonrpc":"2.0","id":1,
        "result":{"ok":true,"path":path,"text":text,"redacted":true,"placeholder":REDACTED}
    })
    .to_string()
}

pub fn render_snapshot_list_response(names: &[String]) -> String {
    json!({
        "jsonrpc":"2.0","id":1,
        "result":{"ok":true,"snapshots":names}
    })
    .to_string()
}

pub fn render_list_get_response(path: &str, content: &str, count: usize) -> String {
    json!({
        "jsonrpc":"2.0","id":1,
        "result":{"ok":true,"name":path.rsplit('/').next().unwrap_or("").trim_end_matches(".txt"),
                  "path":path,"content":content,"domain_count":count}
    })
    .to_string()
}

pub fn render_list_fetch_response(resolved_url: &str, content: &str, count: usize) -> String {
    json!({
        "jsonrpc":"2.0","id":1,
        "result":{"ok":true,"resolved_url":resolved_url,"content":content,"domain_count":count}
    })
    .to_string()
}

pub fn render_spec_validate_response(ok: bool, message: &str) -> String {
    json!({
        "jsonrpc":"2.0","id":1,
        "result":{"ok":ok,"message":message}
    })
    .to_string()
}

pub fn render_targets_response(value: &serde_json::Value) -> String {
    serde_json::json!({
        "jsonrpc":"2.0","id":1,
        "result":{ "ok":true, "available_targets": value }
    })
    .to_string()
}
