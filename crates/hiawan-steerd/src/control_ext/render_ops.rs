//! Рендеринг новых JSON-ответов control-plane (без I/O и мутации).

use hiawan_core::explain::Explanation;
use hiawan_core::mark::ZAPRET2_DESYNC_BIT;
use serde_json::{json, Value};

/// Ответ `spec.explain`: все поля, нужные UI «Куда пойдёт пакет».
/// Старые поля `rule`/`output` сохранены для совместимости.
pub fn render_explain_response(query: &str, e: &Explanation) -> String {
    json!({
        "jsonrpc": "2.0",
        "id": 1,
        "result": {
            "ok": true,
            "query": query,
            "matched_rule": e.rule,
            "matched_list": e.list,
            "target_out": e.output,
            "output": e.output,
            "rule": e.rule,
            "reason": e.reason,
            "route_id": e.route_id,
            "ctmark": format!("0x{:08x}", e.ctmark),
            "desync_mark": format!("0x{:08x}", e.desync_mark),
            "table": e.table,
            "zapret2_desync": e.desync_mark & ZAPRET2_DESYNC_BIT != 0
        }
    })
    .to_string()
}

/// Предпросмотр `.conf`: секреты уже заменены маркером в `daemon_ops`.
pub fn render_awg_parse_response(value: &Value) -> String {
    json!({
        "jsonrpc": "2.0", "id": 1,
        "result": { "ok": true, "config": value }
    })
    .to_string()
}

pub fn render_awg_import_response(name: &str, value: &Value) -> String {
    json!({
        "jsonrpc": "2.0", "id": 1,
        "result": { "ok": true, "name": name, "output": value }
    })
    .to_string()
}
