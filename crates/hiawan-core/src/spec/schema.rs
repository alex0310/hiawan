//! Машиночитаемая схема спеки (JSON Schema 2020-12).
//!
//! Источник истины — `model.rs` + семантические проверки `spec.rs`.
//! Схема описана вручную, чтобы не тянуть в `no_std`-ядро зависимость на `schemars`.

/// Схема для `GET/CLI spec-schema`: строгая, с запретом неизвестных ключей.
pub fn schema() -> &'static str {
    SCHEMA
}

const SCHEMA: &str = r##"{
  "$schema": "https://json-schema.org/draft/2020-12/schema",
  "$id": "https://hiawan.local/schema/spec-v2.json",
  "title": "hiawan spec v2",
  "type": "object",
  "additionalProperties": false,
  "required": ["version", "lan", "outputs"],
  "properties": {
    "version": { "const": 2 },
    "lan": {
      "type": "object",
      "additionalProperties": false,
      "required": ["devices"],
      "properties": { "devices": { "type": "array", "items": { "type": "string" }, "minItems": 1 } }
    },
    "clients": { "type": "object", "additionalProperties": {
      "type": "object", "additionalProperties": false,
      "properties": {
        "mac": { "type": "array", "items": { "type": "string" } },
        "addr": { "type": "array", "items": { "type": "string" } }
      }
    } },
    "lists": { "type": "object", "additionalProperties": {
      "type": "object", "additionalProperties": false,
      "properties": {
        "prefixes_file": { "type": "string" }, "domains_file": { "type": "string" },
        "proto": { "type": "string" }, "ports": { "type": "string" }
      }
    } },
    "outputs": { "type": "object", "additionalProperties": { "$ref": "#/$defs/output" } },
    "rules": { "type": "array", "items": {
      "type": "object", "additionalProperties": false,
      "required": ["name", "out"],
      "properties": {
        "name": { "type": "string" }, "for": { "type": "string" },
        "to": { "$ref": "#/$defs/oneOrMany" }, "out": { "type": "string" },
        "family": { "enum": ["4", "6", "both"] }
      }
    } },
    "dns": { "type": "object", "additionalProperties": false,
      "required": ["fakeip", "servers"],
      "properties": {
        "fakeip": { "type": "string" }, "cache": { "type": "boolean" },
        "servers": { "type": "array", "items": {
          "type": "object", "additionalProperties": false, "required": ["address"],
          "properties": {
            "address": { "type": "string" }, "protocol": { "type": "string" },
            "port": { "type": "integer", "minimum": 0, "maximum": 65535 },
            "sni": { "type": "string" }, "path": { "type": "string" },
            "detour": { "type": "string" }, "origin_url": { "type": "string" }
          }
        } }
      }
    },
    "metrics": { "type": "object", "additionalProperties": false,
      "required": ["listen", "path"],
      "properties": { "listen": { "type": "string" }, "path": { "type": "string" } }
    },
    "plugins": { "type": "object", "additionalProperties": false, "required": ["allow"],
      "properties": { "allow": { "type": "array", "items": { "type": "string" } } }
    },
    "external": { "type": "object", "additionalProperties": false,
      "properties": { "desync_marks": { "type": "array", "items": { "type": "string" } } }
    },
    "masque": { "type": "object", "additionalProperties": false,
      "properties": {
        "enabled": { "type": "boolean" },
        "config": { "type": "string", "minLength": 1,
          "description": "путь к приватному профилю 0600; секреты в spec не хранятся" }
      }
    }
  },
  "$defs": {
    "oneOrMany": { "anyOf": [ { "type": "string" }, { "type": "array", "items": { "type": "string" } } ] },
    "boxOutput": { "type": "object", "additionalProperties": false,
      "required": ["server", "port", "credential"],
      "properties": {
        "engine": { "enum": ["light", "external"] },
        "outbound_kind": { "enum": ["vless", "trojan", "shadowsocks", "socks5", "http"] },
        "server": { "type": "string" }, "port": { "type": "integer", "minimum": 1, "maximum": 65535 },
        "credential": { "type": "string", "writeOnly": true },
        "listen": { "type": "string" }, "external_bin": { "type": "string" },
        "external_format": { "enum": ["xray", "sing-box", "singbox"] },
        "domains_file": { "type": "string" }
      }
    },
    "output": { "type": "object", "additionalProperties": false, "required": ["kind"],
      "properties": {
        "kind": { "enum": ["direct", "interface", "plugin", "group"] },
        "device": { "type": "string" }, "on_fail": { "enum": ["drop", "direct", "fallback"] },
        "plugin": { "type": "string" }, "over": { "type": "string" },
        "box": { "$ref": "#/$defs/boxOutput" },
        "nodes": { "type": "array", "items": { "type": "integer" } },
        "pick": { "enum": ["order", "latency", "manual", "balance"] },
        "members": { "type": "array", "items": { "type": "string" } },
        "tolerance": { "type": "integer" }, "default": { "type": "string" },
        "access_token": { "type": "string", "writeOnly": true },
        "preferred_server": { "type": "string" }, "sni": { "type": "string" },
        "bypass_method": { "type": "string" }, "connection_strategy": { "type": "string" },
        "tun_interface_name": { "type": "string" }, "mtu_size": { "type": "integer" },
        "tunnel_lifetime": { "type": "string" }, "keepalive_idle": { "type": "integer" },
        "enable_split_tunnel": { "type": "boolean" }, "split_tunnel_mode": { "type": "string" },
        "split_tunnel_domains_file": { "type": "string" },
        "exclude_tunnel_networks": { "type": "array", "items": { "type": "string" } },
        "vpn_dns": { "type": "string" }, "private_key": { "type": "string", "writeOnly": true },
        "peer_public_key": { "type": "string" }, "endpoint": { "type": "string" },
        "reserved": { "type": "string" },
        "iface": { "type": "string" }, "driver": { "enum": ["amneziawg", "wireguard"] },
        "address": { "type": "array", "items": { "type": "string" } },
        "allowed_ips": { "type": "array", "items": { "type": "string" } },
        "dns": { "type": "array", "items": { "type": "string" } },
        "mtu": { "type": "integer", "minimum": 1280, "maximum": 1500 },
        "listen_port": { "type": "integer", "minimum": 1, "maximum": 65535 },
        "fwmark": { "type": "integer", "minimum": 0 }, "table": { "type": "integer", "minimum": 0 },
        "persistent_keepalive": { "anyOf": [
          { "type": "integer", "minimum": 0, "maximum": 65535 },
          { "type": "string", "pattern": "^([0-9]+(-[0-9]+)?|off)$", "maxLength": 11 }
        ] },
        "jc": { "type": "integer", "minimum": 0, "maximum": 65535 },
        "jmin": { "type": "integer", "minimum": 0, "maximum": 65535 },
        "jmax": { "type": "integer", "minimum": 0, "maximum": 65535 },
        "s1": { "type": "integer", "minimum": 0, "maximum": 65535 },
        "s2": { "type": "integer", "minimum": 0, "maximum": 65535 },
        "h1": { "anyOf": [
          { "type": "integer", "minimum": 0, "maximum": 4294967295 },
          { "type": "string", "pattern": "^[0-9]+(-[0-9]+)?$", "maxLength": 22 }
        ] },
        "h2": { "anyOf": [
          { "type": "integer", "minimum": 0, "maximum": 4294967295 },
          { "type": "string", "pattern": "^[0-9]+(-[0-9]+)?$", "maxLength": 22 }
        ] },
        "h3": { "anyOf": [
          { "type": "integer", "minimum": 0, "maximum": 4294967295 },
          { "type": "string", "pattern": "^[0-9]+(-[0-9]+)?$", "maxLength": 22 }
        ] },
        "h4": { "anyOf": [
          { "type": "integer", "minimum": 0, "maximum": 4294967295 },
          { "type": "string", "pattern": "^[0-9]+(-[0-9]+)?$", "maxLength": 22 }
        ] },
        "s3": { "type": "integer", "minimum": 0, "maximum": 65535 },
        "s4": { "type": "integer", "minimum": 0, "maximum": 65535 },
        "i1": { "type": "string", "maxLength": 4096, "pattern": "^<b 0x[0-9a-fA-F]+>$" },
        "i2": { "type": "string", "maxLength": 4096, "pattern": "^<b 0x[0-9a-fA-F]+>$" },
        "i3": { "type": "string", "maxLength": 4096, "pattern": "^<b 0x[0-9a-fA-F]+>$" },
        "i4": { "type": "string", "maxLength": 4096, "pattern": "^<b 0x[0-9a-fA-F]+>$" },
        "i5": { "type": "string", "maxLength": 4096, "pattern": "^<b 0x[0-9a-fA-F]+>$" },
        "header_protection_key": { "type": "string", "writeOnly": true, "pattern": "^[A-Za-z0-9+/]{43}=$" },
        "content_padding_addition": { "anyOf": [
          { "type": "integer", "minimum": 0, "maximum": 65535 },
          { "type": "string", "pattern": "^[0-9]+(-[0-9]+)?$", "maxLength": 11 }
        ] },
        "rekey_after_time": { "anyOf": [
          { "type": "integer", "minimum": 0, "maximum": 65535 },
          { "type": "string", "pattern": "^[0-9]+(-[0-9]+)?$", "maxLength": 11 }
        ] },
        "rekey_timeout": { "anyOf": [
          { "type": "integer", "minimum": 0, "maximum": 65535 },
          { "type": "string", "pattern": "^[0-9]+(-[0-9]+)?$", "maxLength": 11 }
        ] },
        "reject_after_time": { "anyOf": [
          { "type": "integer", "minimum": 0, "maximum": 65535 },
          { "type": "string", "pattern": "^[0-9]+(-[0-9]+)?$", "maxLength": 11 }
        ] },
        "keepalive_timeout": { "anyOf": [
          { "type": "integer", "minimum": 0, "maximum": 65535 },
          { "type": "string", "pattern": "^[0-9]+(-[0-9]+)?$", "maxLength": 11 }
        ] },
        "max_handshake_attempts": { "anyOf": [
          { "type": "integer", "minimum": 0, "maximum": 65535 },
          { "type": "string", "pattern": "^[0-9]+(-[0-9]+)?$", "maxLength": 11 }
        ] },
        "random_trailers": { "type": "string", "pattern": "^(on|off|[0-9]+)$" },
        "disable_cookies": { "type": "string", "pattern": "^(on|off|[0-9]+)$" }
      }
    }
  }
}"##;

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::Value;

    #[test]
    fn schema_is_valid_json_and_strict() {
        let v: Value = serde_json::from_str(schema()).unwrap();
        assert_eq!(v["$schema"], "https://json-schema.org/draft/2020-12/schema");
        assert_eq!(v["properties"]["version"]["const"], 2);
        assert_eq!(v["additionalProperties"], false);
        assert_eq!(v["$defs"]["output"]["additionalProperties"], false);
        assert_eq!(
            v["properties"]["masque"]["properties"]["config"]["minLength"],
            1
        );
        assert_eq!(
            v["$defs"]["output"]["properties"]["access_token"]["writeOnly"],
            true
        );
        assert_eq!(
            v["$defs"]["output"]["properties"]["driver"]["enum"][1],
            "wireguard"
        );
        assert_eq!(v["$defs"]["output"]["properties"]["mtu"]["minimum"], 1280);
        assert_eq!(
            v["$defs"]["output"]["properties"]["h4"]["anyOf"][0]["maximum"],
            4_294_967_295u64
        );
        assert_eq!(
            v["$defs"]["output"]["properties"]["h4"]["anyOf"][1]["pattern"],
            "^[0-9]+(-[0-9]+)?$"
        );
        assert_eq!(v["$defs"]["output"]["properties"]["i1"]["maxLength"], 4096);
        assert_eq!(v["$defs"]["output"]["properties"]["s4"]["maximum"], 65535);
        assert_eq!(
            v["$defs"]["output"]["properties"]["header_protection_key"]["writeOnly"],
            true
        );
        assert_eq!(
            v["$defs"]["output"]["properties"]["random_trailers"]["pattern"],
            "^(on|off|[0-9]+)$"
        );
    }

    #[test]
    fn schema_is_stable_pointer() {
        assert_eq!(schema(), SCHEMA);
        assert!(schema().contains("external"));
        assert!(schema().contains("masque"));
    }
}
