//! Конфигурация `plugin-box` и рендер конфига внешнего движка (§10 ТЗ).
//! Секрет (`credential`) никогда не попадает в `Debug`/журнал — только в файл 0600.

use serde_json::{json, Value};
use std::fmt;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EngineKind {
    /// Компактный встроенный клиент (socks5/http в этом срезе).
    Light,
    /// Тонкий враппер над установленным xray/sing-box.
    External,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ExternalFormat {
    Xray,
    SingBox,
}

#[derive(Clone, PartialEq, Eq)]
pub struct BoxConfig {
    pub engine: EngineKind,
    pub outbound_kind: String,
    pub tun: String,
    pub fwmark: u32,
    pub server: String,
    pub port: u16,
    pub credential: String,
    pub listen: String,
    pub external_bin: String,
    pub external_format: ExternalFormat,
    /// Внешний список доменов: совпавшие имена идут напрямую, без upstream.
    pub domains_file: String,
}

impl fmt::Debug for BoxConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("BoxConfig")
            .field("engine", &self.engine)
            .field("outbound_kind", &self.outbound_kind)
            .field("tun", &self.tun)
            .field("fwmark", &self.fwmark)
            .field("server", &self.server)
            .field("port", &self.port)
            .field("credential", &"<redacted>")
            .field("listen", &self.listen)
            .field("external_bin", &self.external_bin)
            .field("external_format", &self.external_format)
            .field("domains_file", &self.domains_file)
            .finish()
    }
}

pub const OUTBOUND_KINDS: [&str; 5] = ["vless", "trojan", "shadowsocks", "socks5", "http"];

fn str_val(v: &Value, key: &str, default: &str) -> String {
    v.get(key)
        .and_then(Value::as_str)
        .unwrap_or(default)
        .to_string()
}

pub fn parse_config(text: &str) -> Result<BoxConfig, String> {
    let v: Value = match serde_json::from_str(text) {
        Ok(v) => v,
        Err(e) => return Err(format!("config json: {e}")),
    };
    let engine = match str_val(&v, "engine", "light").as_str() {
        "light" => EngineKind::Light,
        "external" => EngineKind::External,
        other => return Err(format!("unknown engine {other}")),
    };
    let external_format = match str_val(&v, "external_format", "xray").as_str() {
        "xray" => ExternalFormat::Xray,
        "sing-box" | "singbox" => ExternalFormat::SingBox,
        other => return Err(format!("unknown external_format {other}")),
    };
    let outbound_kind = str_val(&v, "outbound_kind", "socks5");
    if !OUTBOUND_KINDS.contains(&outbound_kind.as_str()) {
        return Err(format!("unknown outbound_kind {outbound_kind}"));
    }
    let port = v
        .get("port")
        .and_then(Value::as_u64)
        .unwrap_or(0)
        .min(u16::MAX as u64) as u16;
    let cfg = BoxConfig {
        engine,
        outbound_kind,
        tun: str_val(&v, "tun", "tun-box0"),
        fwmark: v.get("fwmark").and_then(Value::as_u64).unwrap_or(0) as u32,
        server: str_val(&v, "server", ""),
        port,
        credential: str_val(&v, "credential", ""),
        listen: str_val(&v, "listen", "127.0.0.1:1080"),
        external_bin: str_val(&v, "external_bin", "/usr/bin/xray"),
        external_format,
        domains_file: str_val(&v, "domains_file", ""),
    };
    cfg.validate()?;
    Ok(cfg)
}

impl BoxConfig {
    pub fn validate(&self) -> Result<(), String> {
        if self.server.is_empty() || self.port == 0 {
            return Err("server/port обязательны".to_string());
        }
        if self.engine == EngineKind::Light
            && !matches!(self.outbound_kind.as_str(), "socks5" | "http")
        {
            return Err("лёгкий срез поддерживает socks5/http; остальное — external".to_string());
        }
        if self.engine == EngineKind::External && self.external_bin.is_empty() {
            return Err("external_bin обязателен для внешнего движка".to_string());
        }
        Ok(())
    }

    /// Канонический конфиг для внешнего xray/sing-box: `mark` привязывает
    /// исходящие сокеты движка к таблице маршрутизации `fwmark`.
    pub fn render_external(&self) -> String {
        match self.external_format {
            ExternalFormat::Xray => self.render_xray().to_string(),
            ExternalFormat::SingBox => self.render_sing_box().to_string(),
        }
    }

    fn render_xray(&self) -> Value {
        let settings = match self.outbound_kind.as_str() {
            "vless" => json!({
                "vnext": [{
                    "address": self.server,
                    "port": self.port,
                    "users": [{ "id": self.credential, "encryption": "none" }]
                }]
            }),
            "trojan" | "shadowsocks" => json!({
                "servers": [{
                    "address": self.server,
                    "port": self.port,
                    "password": self.credential,
                    "method": if self.outbound_kind == "shadowsocks" { "aes-256-gcm" } else { "" }
                }]
            }),
            _ => json!({
                "servers": [{ "address": self.server, "port": self.port }]
            }),
        };
        json!({
            "log": { "loglevel": "warning" },
            "outbounds": [{
                "protocol": self.outbound_kind,
                "settings": settings,
                "streamSettings": { "network": "ws", "security": "tls" },
                "sockopt": { "mark": self.fwmark }
            }]
        })
    }

    fn render_sing_box(&self) -> Value {
        let mut outbound = json!({
            "type": self.outbound_kind,
            "server": self.server,
            "server_port": self.port,
            "mark": self.fwmark
        });
        if self.outbound_kind == "vless" {
            outbound["uuid"] = json!(self.credential);
        } else if matches!(self.outbound_kind.as_str(), "trojan" | "shadowsocks") {
            outbound["password"] = json!(self.credential);
        }
        json!({ "outbounds": [outbound] })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn cfg(engine: &str, kind: &str) -> String {
        format!(
            r#"{{"engine":"{engine}","outbound_kind":"{kind}","server":"example.org","port":443,
                "fwmark":65536,"credential":"SECRET-TOKEN","listen":"127.0.0.1:1080"}}"#
        )
    }

    #[test]
    fn parses_and_validates() {
        let c = parse_config(&cfg("light", "socks5")).unwrap();
        assert_eq!(c.engine, EngineKind::Light);
        assert_eq!(c.tun, "tun-box0");
        assert!(parse_config(&cfg("light", "vless")).is_err());
        assert!(parse_config(&cfg("external", "unknown")).is_err());
        assert!(parse_config("{}").is_err());
    }

    #[test]
    fn light_engine_boundary_is_explicit() {
        // §10 ACCEPTED DEVIATION: лёгкий движок — только SOCKS5/HTTP CONNECT;
        // тяжёлые outbound обязаны идти через external xray/sing-box.
        for kind in ["socks5", "http"] {
            assert!(parse_config(&cfg("light", kind)).is_ok());
        }
        for kind in ["vless", "trojan", "shadowsocks"] {
            assert!(parse_config(&cfg("light", kind)).is_err());
            assert!(parse_config(&cfg("external", kind)).is_ok());
        }
    }

    #[test]
    fn parses_domains_file_for_split() {
        let text = cfg("light", "socks5").replace(
            "\"credential\"",
            "\"domains_file\":\"/etc/hiawan/split.txt\",\"credential\"",
        );
        let c = parse_config(&text).unwrap();
        assert_eq!(c.domains_file, "/etc/hiawan/split.txt");
        assert!(format!("{c:?}").contains("split.txt"));
        assert!(parse_config(&cfg("light", "socks5"))
            .unwrap()
            .domains_file
            .is_empty());
    }

    #[test]
    fn debug_never_prints_credential() {
        let c = parse_config(&cfg("light", "http")).unwrap();
        let text = format!("{c:?}");
        assert!(text.contains("<redacted>"));
        assert!(!text.contains("SECRET-TOKEN"));
    }

    #[test]
    fn external_configs_carry_fwmark() {
        let mut xray = cfg("external", "vless");
        xray = xray.replace(
            "\"credential\"",
            "\"external_format\":\"xray\",\"credential\"",
        );
        let c = parse_config(&xray).unwrap();
        let v: Value = serde_json::from_str(&c.render_external()).unwrap();
        assert_eq!(v["outbounds"][0]["sockopt"]["mark"], 65536);
        assert_eq!(v["outbounds"][0]["protocol"], "vless");

        let mut sb = cfg("external", "vless");
        sb = sb.replace(
            "\"credential\"",
            "\"external_format\":\"sing-box\",\"credential\"",
        );
        let c = parse_config(&sb).unwrap();
        let v: Value = serde_json::from_str(&c.render_external()).unwrap();
        assert_eq!(v["outbounds"][0]["mark"], 65536);
        assert_eq!(v["outbounds"][0]["uuid"], "SECRET-TOKEN");

        let c = parse_config(&cfg("external", "shadowsocks")).unwrap();
        let v: Value = serde_json::from_str(&c.render_external()).unwrap();
        assert_eq!(v["outbounds"][0]["protocol"], "shadowsocks");
    }
}
