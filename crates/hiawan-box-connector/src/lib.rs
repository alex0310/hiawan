//! Тонкий офлайн-коннектор sing-box → hiawan spec (§11 ТЗ).
//! Не входит в ядро, не делает сетевых запросов и не загружает плагины.
//! Минимальный срез: version/check/format/merge/rule-set.

use serde_json::{json, Map, Value};
use std::fmt;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ConvertError {
    BadJson(String),
    MissingOutbounds,
    UnsupportedType(String),
    MissingServer(String),
    BadSpec(String),
}

impl fmt::Display for ConvertError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            ConvertError::BadJson(e) => write!(f, "sing-box json: {e}"),
            ConvertError::MissingOutbounds => write!(f, "нет outbounds"),
            ConvertError::UnsupportedType(t) => write!(f, "неподдерживаемый outbound: {t}"),
            ConvertError::MissingServer(t) => write!(f, "outbound {t}: нет server/server_port"),
            ConvertError::BadSpec(e) => write!(f, "спека: {e}"),
        }
    }
}

impl std::error::Error for ConvertError {}

pub fn parse(text: &str) -> Result<Value, ConvertError> {
    serde_json::from_str(text).map_err(|e| ConvertError::BadJson(e.to_string()))
}

/// Имя выхода спеки: только допустимые символы, ≤31 байт.
pub fn sanitize_name(raw: &str) -> String {
    let mut out = String::new();
    for c in raw.chars() {
        if c.is_ascii_alphanumeric() || c == '_' || c == '.' || c == '-' {
            out.push(c);
        }
        if out.len() >= 31 {
            break;
        }
    }
    if out.is_empty() {
        out.push('x');
    }
    out
}

/// sing-box type → (hiawan outbound_kind, лёгкий срез).
fn outbound_kind(kind: &str) -> Option<(&'static str, bool)> {
    match kind {
        "socks" | "socks5" => Some(("socks5", true)),
        "http" => Some(("http", true)),
        "trojan" => Some(("trojan", false)),
        "shadowsocks" => Some(("shadowsocks", false)),
        "vless" => Some(("vless", false)),
        _ => None,
    }
}

fn str_field(v: &Value, key: &str) -> String {
    match v.get(key) {
        Some(Value::String(s)) => s.clone(),
        _ => String::new(),
    }
}

fn port_field(v: &Value) -> Option<u16> {
    match v.get("server_port") {
        Some(Value::Number(n)) => n.as_u64().and_then(|p| u16::try_from(p).ok()),
        _ => None,
    }
}

/// Перевести sing-box конфиг в валидную JSON-спеку hiawan.
pub fn translate(input: &Value) -> Result<Value, ConvertError> {
    let outbounds = match input.get("outbounds") {
        Some(Value::Array(a)) => a,
        _ => return Err(ConvertError::MissingOutbounds),
    };
    let mut outputs = Map::new();
    outputs.insert("direct".to_string(), json!({ "kind": "direct" }));
    let mut allow = Vec::new();
    let mut first_plugin = String::from("direct");
    for (index, outbound) in outbounds.iter().enumerate() {
        let kind = str_field(outbound, "type");
        if kind == "direct" {
            continue;
        }
        let (mapped, light) =
            outbound_kind(&kind).ok_or_else(|| ConvertError::UnsupportedType(kind.clone()))?;
        let server = str_field(outbound, "server");
        let port = match port_field(outbound) {
            Some(p) => p,
            None => return Err(ConvertError::MissingServer(kind)),
        };
        if server.is_empty() {
            return Err(ConvertError::MissingServer(kind));
        }
        let name = sanitize_name(&str_field(outbound, "tag"));
        let name = if name == "x" {
            format!("out-{index}")
        } else {
            name
        };
        let credential = {
            let password = str_field(outbound, "password");
            let value = if password.is_empty() {
                str_field(outbound, "uuid")
            } else {
                password
            };
            if value.is_empty() {
                "-".to_string()
            } else {
                value
            }
        };
        outputs.insert(
            name.clone(),
            json!({
                "kind": "plugin",
                "plugin": "box",
                "box": {
                    "engine": if light { "light" } else { "external" },
                    "outbound_kind": mapped,
                    "server": server,
                    "port": port,
                    "credential": credential,
                    "external_bin": "/usr/bin/xray",
                    "external_format": "sing-box"
                }
            }),
        );
        if first_plugin == "direct" {
            first_plugin = name;
        }
        if !allow.contains(&"box") {
            allow.push("box");
        }
    }
    let spec = json!({
        "version": 2,
        "lan": { "devices": ["br-lan"] },
        "outputs": outputs,
        "rules": [ { "name": "all", "out": first_plugin } ],
        "plugins": { "allow": allow }
    });
    validate(&spec)?;
    Ok(spec)
}

/// Проверка результатом строгого парсера спеки ядра.
pub fn validate(spec: &Value) -> Result<(), ConvertError> {
    let text = serde_json::to_string(spec).unwrap_or_default();
    hiawan_core::spec::parse_spec(&text).map_err(|e| ConvertError::BadSpec(e.to_string()))?;
    Ok(())
}

pub fn check(text: &str) -> Result<Value, ConvertError> {
    translate(&parse(text)?)
}

pub fn format(spec: &Value) -> String {
    serde_json::to_string_pretty(spec).unwrap_or_default()
}

/// Глубокое слияние: массивы конкатенируются, объекты рекурсивно.merge.
pub fn merge_value(dst: &mut Value, src: Value) {
    match (dst, src) {
        (Value::Object(d), Value::Object(s)) => {
            for (key, value) in s {
                match d.get_mut(&key) {
                    Some(existing) => merge_value(existing, value),
                    None => {
                        d.insert(key, value);
                    }
                }
            }
        }
        (Value::Array(a), Value::Array(b)) => a.extend(b),
        (dst, src) => *dst = src,
    }
}

pub fn merge(inputs: &[Value]) -> Result<Value, ConvertError> {
    let mut out = json!({});
    for input in inputs {
        merge_value(&mut out, input.clone());
    }
    Ok(out)
}

/// Извлечь domain/ip_cidr правила sing-box во внешние списки.
pub fn rule_sets(input: &Value) -> Value {
    let mut domains = Vec::new();
    let mut prefixes = Vec::new();
    if let Some(Value::Array(rules)) = input.get("route").and_then(|r| r.get("rules")) {
        for rule in rules {
            for key in ["domain", "domain_suffix", "domain_keyword"] {
                if let Some(Value::Array(list)) = rule.get(key) {
                    for item in list {
                        if let Value::String(s) = item {
                            if !domains.contains(s) {
                                domains.push(s.clone());
                            }
                        }
                    }
                }
            }
            if let Some(Value::Array(list)) = rule.get("ip_cidr") {
                for item in list {
                    if let Value::String(s) = item {
                        if !prefixes.contains(s) {
                            prefixes.push(s.clone());
                        }
                    }
                }
            }
        }
    }
    json!({ "domains": domains, "prefixes": prefixes })
}

#[test]
fn errors_render_and_validation_rejects_bad_spec() {
    let errors = [
        ConvertError::BadJson("x".into()),
        ConvertError::MissingOutbounds,
        ConvertError::UnsupportedType("x".into()),
        ConvertError::MissingServer("x".into()),
        ConvertError::BadSpec("x".into()),
    ];
    for e in errors {
        assert!(!e.to_string().is_empty());
    }
    assert!(validate(&json!({"version": 2})).is_err());
}

#[cfg(test)]
mod tests {
    use super::*;

    const SAMPLE: &str = r#"{
      "outbounds": [
        {"type":"socks","tag":"socks-out","server":"127.0.0.1","server_port":1080},
        {"type":"vless","tag":"vless-out","server":"example.org","server_port":443,"uuid":"secret"}
      ],
      "route": {"rules":[{"domain_suffix":["example.com"],"ip_cidr":["10.0.0.0/8"]}]}
    }"#;

    #[test]
    fn translates_and_validates() {
        let spec = check(SAMPLE).unwrap();
        assert_eq!(spec["version"], 2);
        assert_eq!(
            spec["outputs"]["socks-out"]["box"]["outbound_kind"],
            "socks5"
        );
        assert_eq!(spec["outputs"]["vless-out"]["box"]["engine"], "external");
        assert!(format(&spec).contains("socks-out"));
        assert!(check(r#"{"outbounds":[{"type":"wireguard"}]}"#).is_err());
        assert!(check(r#"{"outbounds":[{"type":"socks","server":"x"}]}"#).is_err());
        assert!(check("not json").is_err());
    }

    #[test]
    fn names_and_merging() {
        assert_eq!(sanitize_name("bad name!"), "badname");
        assert_eq!(sanitize_name(""), "x");
        let a = parse(r#"{"outbounds":[{"type":"socks"}],"a":{"x":1}}"#).unwrap();
        let b = parse(r#"{"outbounds":[{"type":"http"}],"a":{"y":2}}"#).unwrap();
        let merged = merge(&[a, b]).unwrap();
        assert_eq!(merged["outbounds"].as_array().unwrap().len(), 2);
        assert_eq!(merged["a"]["x"], 1);
        assert_eq!(merged["a"]["y"], 2);
    }

    #[test]
    fn rule_sets_are_extracted() {
        let input = parse(SAMPLE).unwrap();
        let sets = rule_sets(&input);
        assert_eq!(sets["prefixes"][0], "10.0.0.0/8");
        assert!(sets["domains"].is_array());
    }
}
