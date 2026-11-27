//! `fptn.check` / CLI `--check`: валидация токена без сети и без root.

use crate::config::ClientConfig;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CheckResult {
    pub ok: bool,
    pub servers: usize,
    pub endpoints: usize,
    pub version: i64,
}

/// Ни токен, ни пароли не попадают в результат/журнал — только счётчики.
pub fn check_token(token: &str) -> Result<CheckResult, String> {
    let cfg = ClientConfig::parse_token(token)?;
    let endpoints = cfg
        .servers
        .iter()
        .filter(|s| !s.host.is_empty() && s.port != 0)
        .count();
    if endpoints == 0 {
        return Err("token has no usable endpoints".to_string());
    }
    Ok(CheckResult {
        ok: true,
        servers: cfg.servers.len(),
        endpoints,
        version: cfg.version,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use base64::engine::general_purpose::STANDARD;
    use base64::Engine;

    fn token(json: &str) -> String {
        format!("fptn:{}", STANDARD.encode(json))
    }

    #[test]
    fn accepts_valid_token_without_leaking_secrets() {
        let t = token(
            r#"{"version":1,"service_name":"x","username":"u","password":"p",
                "servers":[{"name":"s1","host":"127.0.0.1","port":443,"md5_fingerprint":"aa"}]}"#,
        );
        let r = check_token(&t).unwrap();
        assert!(r.ok);
        assert_eq!(r.servers, 1);
        assert_eq!(r.endpoints, 1);
        let text = format!("{r:?}");
        assert!(!text.contains("password"));
        assert!(!text.contains("127.0.0.1"));
    }

    #[test]
    fn rejects_bad_and_empty_tokens() {
        assert!(check_token("").is_err());
        assert!(check_token("fptn:!!!").is_err());
        let t = token(r#"{"version":1,"servers":[]}"#);
        assert!(check_token(&t).is_err());
    }
}
