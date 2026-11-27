//! Единый JSON-RPC 2.0 контракт `plugin-box` (§10.1 ТЗ).
//! `box.start` → TUN или прозрачный порт, `box.stop`, `box.status`, `box.check`.

use crate::config::{parse_config, BoxConfig, EngineKind};
use crate::engine::{BoxEngine, BoxStartParams};
use crate::external::ExternalEngine;
use serde_json::{json, Value};

pub struct BoxRuntime {
    engine: Box<dyn BoxEngine>,
}

impl BoxRuntime {
    pub fn new(engine: Box<dyn BoxEngine>) -> Self {
        BoxRuntime { engine }
    }

    fn select_engine(&mut self, cfg: &BoxConfig) {
        if self.engine.kind() == cfg.engine {
            return;
        }
        self.engine = match cfg.engine {
            EngineKind::Light => Box::new(crate::engine::LightEngine::default()),
            EngineKind::External => Box::new(ExternalEngine::default()),
        };
    }

    pub fn handle(&mut self, line: &str) -> String {
        let v: Value = match serde_json::from_str(line) {
            Ok(v) => v,
            Err(_) => return error(None, -32700, "parse error"),
        };
        let id = v.get("id").and_then(Value::as_u64);
        let method = match v.get("method").and_then(Value::as_str) {
            Some(m) => m,
            None => return error(id, -32600, "invalid request"),
        };
        let params = v.get("params").cloned().unwrap_or(Value::Null);
        match method {
            "box.start" => {
                let profile = params.get("profile").and_then(Value::as_str).unwrap_or("");
                let cfg = match parse_config(profile) {
                    Ok(c) => c,
                    Err(e) => return error(id, -32602, &e),
                };
                self.select_engine(&cfg);
                let p = BoxStartParams {
                    profile: profile.to_string(),
                    outbound_kind: params
                        .get("outbound_kind")
                        .and_then(Value::as_str)
                        .unwrap_or("")
                        .to_string(),
                    fwmark: params.get("fwmark").and_then(Value::as_u64).unwrap_or(0) as u32,
                    config_path: params
                        .get("config_path")
                        .and_then(Value::as_str)
                        .unwrap_or("/run/hiawan/plugins/box/config.json")
                        .to_string(),
                };
                match self.engine.start(&p) {
                    Ok(r) => ok(
                        id,
                        json!({
                            "tun": r.tun,
                            "proxy": r.proxy,
                            "ipv4": r.ipv4,
                            "ipv6": r.ipv6,
                            "fwmark": r.fwmark,
                        }),
                    ),
                    Err(e) => error(id, -32000, &e),
                }
            }
            "box.stop" => match self.engine.stop() {
                Ok(stopped) => ok(id, json!({ "stopped": stopped })),
                Err(e) => error(id, -32000, &e),
            },
            "box.status" => {
                let s = self.engine.status();
                ok(
                    id,
                    json!({ "state": s.state, "proxy": s.proxy, "fwmark": s.fwmark }),
                )
            }
            "box.check" => {
                match parse_config(params.get("profile").and_then(Value::as_str).unwrap_or("")) {
                    Ok(_) => ok(id, json!({ "ok": true })),
                    Err(e) => error(id, -32000, &e),
                }
            }
            _ => error(id, -32601, "method not found"),
        }
    }
}

fn ok(id: Option<u64>, result: Value) -> String {
    json!({ "jsonrpc": "2.0", "id": id, "result": result }).to_string()
}

fn error(id: Option<u64>, code: i64, message: &str) -> String {
    json!({
        "jsonrpc": "2.0",
        "id": id,
        "error": { "code": code, "message": message }
    })
    .to_string()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::engine::{BoxStartResult, BoxStatus};

    struct MockEngine {
        started: bool,
    }
    impl BoxEngine for MockEngine {
        fn kind(&self) -> EngineKind {
            EngineKind::Light
        }
        fn start(&mut self, p: &BoxStartParams) -> Result<BoxStartResult, String> {
            if p.profile.is_empty() {
                return Err("empty profile".into());
            }
            self.started = true;
            Ok(BoxStartResult {
                tun: "tun-box0".into(),
                proxy: None,
                ipv4: Some("10.8.0.2/24".into()),
                ipv6: None,
                fwmark: p.fwmark,
            })
        }
        fn stop(&mut self) -> Result<bool, String> {
            self.started = false;
            Ok(true)
        }
        fn status(&self) -> BoxStatus {
            BoxStatus {
                state: if self.started { "running" } else { "down" }.into(),
                proxy: None,
                fwmark: 0,
            }
        }
    }

    #[test]
    fn engine_is_selected_from_profile() {
        let mut rt = BoxRuntime::new(Box::new(MockEngine { started: false }));
        let cfg = parse_config(
            r#"{"engine":"external","outbound_kind":"vless","server":"x","port":443,"credential":"y","external_bin":"/bin/true"}"#,
        )
        .unwrap();
        rt.select_engine(&cfg);
        assert_eq!(rt.engine.kind(), EngineKind::External);
        let light = parse_config(
            r#"{"engine":"light","outbound_kind":"socks5","server":"x","port":443,"credential":"y"}"#,
        )
        .unwrap();
        rt.select_engine(&light);
        assert_eq!(rt.engine.kind(), EngineKind::Light);
        let out =
            rt.handle(r#"{"jsonrpc":"2.0","id":9,"method":"box.start","params":{"profile":"{}"}}"#);
        assert!(out.contains("\"error\""));
    }

    #[test]
    fn rpc_contract_roundtrip() {
        let mut rt = BoxRuntime::new(Box::new(MockEngine { started: false }));
        let out = rt.handle(
            r#"{"jsonrpc":"2.0","id":1,"method":"box.start","params":{"profile":"{\"engine\":\"light\",\"outbound_kind\":\"socks5\",\"server\":\"127.0.0.1\",\"port\":1080,\"credential\":\"x\"}","outbound_kind":"socks5","fwmark":65536,"config_path":"/tmp/hiawan-box-rpc.json"}}"#,
        );
        let v: Value = serde_json::from_str(&out).unwrap();
        assert_eq!(v["result"]["tun"], "tun-box0");
        assert_eq!(v["result"]["fwmark"], 65536);
        let out = rt.handle(r#"{"jsonrpc":"2.0","id":2,"method":"box.status"}"#);
        assert!(out.contains("\"state\":\"running\""));
        let out = rt.handle(r#"{"jsonrpc":"2.0","id":3,"method":"box.stop"}"#);
        assert!(out.contains("\"stopped\":true"));
        let out =
            rt.handle(r#"{"jsonrpc":"2.0","id":4,"method":"box.check","params":{"profile":"{}"}}"#);
        assert!(out.contains("\"error\""));
        assert!(rt.handle("not json").contains("-32700"));
        assert!(rt
            .handle(r#"{"jsonrpc":"2.0","method":"unknown"}"#)
            .contains("-32601"));
    }
}
