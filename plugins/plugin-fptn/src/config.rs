use crate::util::{self, Json};

#[derive(Debug, Clone, Default)]
pub struct ServerInfo {
    pub name: String,
    pub host: String,
    pub port: u16,
    pub md5_fingerprint: String,
    /// Per-server credentials from the token; empty means "use the global
    /// ones" (mirrors upstream `ConfigFile::FindServerByLogin`).
    pub username: String,
    pub password: String,
}

#[derive(Debug, Clone, Default)]
pub struct ClientConfig {
    pub version: i64,
    pub service_name: String,
    pub username: String,
    pub password: String,
    pub servers: Vec<ServerInfo>,
}

impl ClientConfig {
    /// Parse an access token: optional `fptn://`/`fptn:` prefix followed by the
    /// base64 (optionally brotli-compressed, `fptnb:`) encoding of the config
    /// JSON.
    pub fn parse_token(token: &str) -> Result<Self, String> {
        if token.is_empty() {
            return Err("token is empty".to_string());
        }
        let compressed = token.starts_with("fptnb:") || token.starts_with("fptnb//");
        let sanitized: String = token
            .chars()
            .filter(|c| !c.is_whitespace() && *c != '=')
            .collect();
        let sanitized = sanitized
            .replace("fptnb://", "")
            .replace("fptnb//", "")
            .replace("fptnb:", "")
            .replace("fptn://", "")
            .replace("fptn:", "");

        let raw = util::base64_decode(&sanitized)?;
        let data = if compressed {
            decompress_brotli(&raw)?
        } else {
            raw
        };
        let text = String::from_utf8(data).map_err(|_| "token is not valid UTF-8".to_string())?;
        let json = util::json_parse(&text)?;

        let version = json.get("version").and_then(Json::as_i64).unwrap_or(0);
        let service_name = json
            .get("service_name")
            .and_then(Json::as_str)
            .unwrap_or("")
            .to_string();
        let username = json
            .get("username")
            .and_then(Json::as_str)
            .unwrap_or("")
            .to_string();
        let password = json
            .get("password")
            .and_then(Json::as_str)
            .unwrap_or("")
            .to_string();

        let mut servers = Vec::new();
        let arr = json
            .get("servers")
            .and_then(Json::as_array)
            .ok_or_else(|| "token has no servers".to_string())?;
        for s in arr {
            let name = s
                .get("name")
                .and_then(Json::as_str)
                .unwrap_or("")
                .to_string();
            let host = s
                .get("host")
                .and_then(Json::as_str)
                .unwrap_or("")
                .to_string();
            let port = s.get("port").and_then(Json::as_i64).unwrap_or(443) as u16;
            let md5_fingerprint = s
                .get("md5_fingerprint")
                .and_then(Json::as_str)
                .unwrap_or("")
                .to_string();
            let username = s
                .get("username")
                .and_then(Json::as_str)
                .unwrap_or("")
                .to_string();
            let password = s
                .get("password")
                .and_then(Json::as_str)
                .unwrap_or("")
                .to_string();
            if host.is_empty() {
                continue;
            }
            servers.push(ServerInfo {
                name,
                host,
                port,
                md5_fingerprint,
                username,
                password,
            });
        }
        if servers.is_empty() {
            return Err("server list is empty".to_string());
        }

        Ok(ClientConfig {
            version,
            service_name,
            username,
            password,
            servers,
        })
    }

    pub fn server_by_name(&self, name: &str) -> Option<&ServerInfo> {
        let want = util::to_lowercase(util::trim(name));
        if want.is_empty() {
            return None;
        }
        self.servers
            .iter()
            .find(|s| util::to_lowercase(util::trim(&s.name)) == want)
    }

    /// Return the servers matching `preferred` (an empty list means "all"),
    /// normalising the names and filling in the global credentials for servers
    /// that do not carry their own. Mirrors upstream
    /// `ConfigFile::FindServerByLogin`.
    pub fn selected_servers(&self, preferred: &[String]) -> Vec<ServerInfo> {
        let wanted: Vec<String> = preferred
            .iter()
            .map(|n| util::to_lowercase(util::trim(n)))
            .filter(|n| !n.is_empty())
            .collect();
        let mut out = Vec::new();
        for s in &self.servers {
            if !wanted.is_empty() && !wanted.contains(&util::to_lowercase(util::trim(&s.name))) {
                continue;
            }
            let mut s = s.clone();
            if s.username.is_empty() {
                s.username = self.username.clone();
            }
            if s.password.is_empty() {
                s.password = self.password.clone();
            }
            out.push(s);
        }
        out
    }
}

fn decompress_brotli(data: &[u8]) -> Result<Vec<u8>, String> {
    let mut output = vec![0u8; data.len() * 4];
    let res = brotli_decompressor::brotli_decode(data, &mut output);
    if (res.result as i32) != (brotli_decompressor::BrotliResult::ResultSuccess as i32) {
        return Err("brotli decompress failed".to_string());
    }
    output.truncate(res.decoded_size);
    Ok(output)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn make_token(json: &str) -> String {
        format!("fptn://{}", util::base64_encode(json.as_bytes()))
    }

    #[test]
    fn parses_plain_token() {
        let json = r#"{"version":1,"service_name":"svc","username":"user","password":"pass","servers":[{"name":"A","host":"10.0.0.1","port":443,"md5_fingerprint":"ab"}]}"#;
        let cfg = ClientConfig::parse_token(&make_token(json)).unwrap();
        assert_eq!(cfg.version, 1);
        assert_eq!(cfg.service_name, "svc");
        assert_eq!(cfg.username, "user");
        assert_eq!(cfg.password, "pass");
        assert_eq!(cfg.servers.len(), 1);
        assert_eq!(cfg.servers[0].host, "10.0.0.1");
        assert_eq!(cfg.servers[0].port, 443);
    }

    #[test]
    fn server_lookup_is_case_insensitive() {
        let json = r#"{"version":1,"service_name":"s","username":"u","password":"p","servers":[{"name":"Server One","host":"h","port":443,"md5_fingerprint":""}]}"#;
        let cfg = ClientConfig::parse_token(&make_token(json)).unwrap();
        assert!(cfg.server_by_name("  server one ").is_some());
        assert!(cfg.server_by_name("missing").is_none());
    }

    #[test]
    fn rejects_empty_token() {
        assert!(ClientConfig::parse_token("").is_err());
    }

    #[test]
    fn selected_servers_filter_and_fill_credentials() {
        let json = r#"{"version":1,"service_name":"s","username":"glob","password":"pw","servers":[
            {"name":"Alpha","host":"a","port":443,"username":"alice","password":"secret"},
            {"name":"Beta","host":"b","port":443}
        ]}"#;
        let cfg = ClientConfig::parse_token(&make_token(json)).unwrap();

        // Empty selection means "all".
        let all = cfg.selected_servers(&[]);
        assert_eq!(all.len(), 2);
        // Per-server credentials are preserved ...
        assert_eq!(all[0].username, "alice");
        assert_eq!(all[0].password, "secret");
        // ... while missing ones fall back to the global values.
        assert_eq!(all[1].username, "glob");
        assert_eq!(all[1].password, "pw");

        // Name filtering is case-insensitive and trims whitespace.
        let only = cfg.selected_servers(&["  beta ".to_string()]);
        assert_eq!(only.len(), 1);
        assert_eq!(only[0].host, "b");

        assert!(cfg.selected_servers(&["nope".to_string()]).is_empty());
    }

    #[test]
    fn rejects_non_utf8_and_missing_servers() {
        let bad_utf8 = format!("fptn://{}", util::base64_encode(&[0xff, 0xfe, 0xfd]));
        assert!(ClientConfig::parse_token(&bad_utf8)
            .unwrap_err()
            .contains("UTF-8"));
        let no_field = make_token(r#"{"version":1,"username":"u"}"#);
        assert!(ClientConfig::parse_token(&no_field)
            .unwrap_err()
            .contains("no servers"));
        let empty = make_token(r#"{"version":1,"servers":[]}"#);
        assert!(ClientConfig::parse_token(&empty)
            .unwrap_err()
            .contains("server list is empty"));
    }

    #[test]
    fn parses_brotli_compressed_token() {
        // Brotli-compressed JSON of the config used below (level 11).
        let b64 = "G3MAiATKbalfHsPh0jdLFkMXxDSmk9vxoNZqDyyQ/HK3MXQ8t8tTo2h2RWoUhs8NiXgYNSL/toJX72a0i4irpwUihusDY9dCZM4+DQ==";
        for prefix in ["fptnb:", "fptnb//"] {
            let cfg = ClientConfig::parse_token(&format!("{prefix}{b64}")).unwrap();
            assert_eq!(cfg.username, "u");
            assert_eq!(cfg.servers[0].host, "10.0.0.1");
        }
        assert!(decompress_brotli(b"not a brotli stream").is_err());
    }
}
