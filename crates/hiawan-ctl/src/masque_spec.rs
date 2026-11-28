//! Раздел `masque` в `/etc/hiawan/spec.json` (Sans-I/O): только флаг включения
//! и путь к секретному профилю. Никаких ключей/токенов в спеке не храним.
//! Некорректный раздел означает «не трогать MASQUE» — plugin-apply не срываем.

use crate::cli::DEFAULT_MASQUE_PROFILE;
use alloc::string::{String, ToString};

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MasqueSpec {
    pub enabled: bool,
    pub config: String,
}

/// `{"masque":{"enabled":true,"config":"/etc/hiawan/warp-masque.json"}}`.
/// Возвращает `None`, если раздела нет или он некорректен.
pub fn parse_masque_spec(text: &str) -> Option<MasqueSpec> {
    let root: serde_json::Value = serde_json::from_str(text).ok()?;
    let section = root.get("masque")?;
    if !section.is_object() {
        return None;
    }
    let enabled = section.get("enabled")?.as_bool()?;
    let config = section
        .get("config")
        .and_then(|v| v.as_str())
        .unwrap_or(DEFAULT_MASQUE_PROFILE);
    if config.is_empty() || config.contains('\0') {
        return None;
    }
    Some(MasqueSpec {
        enabled,
        config: config.to_string(),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_masque_section_and_defaults() {
        assert_eq!(
            parse_masque_spec(
                r#"{"version":2,"masque":{"enabled":true,"config":"/etc/hiawan/mq.json"}}"#
            ),
            Some(MasqueSpec {
                enabled: true,
                config: "/etc/hiawan/mq.json".into()
            })
        );
        assert_eq!(
            parse_masque_spec(r#"{"masque":{"enabled":false}}"#),
            Some(MasqueSpec {
                enabled: false,
                config: DEFAULT_MASQUE_PROFILE.into()
            })
        );
    }

    #[test]
    fn bad_section_is_ignored() {
        assert_eq!(parse_masque_spec("not json"), None);
        assert_eq!(parse_masque_spec(r#"{"version":2}"#), None);
        assert_eq!(parse_masque_spec(r#"{"masque":true}"#), None);
        assert_eq!(parse_masque_spec(r#"{"masque":{"enabled":"yes"}}"#), None);
        assert_eq!(
            parse_masque_spec(r#"{"masque":{"enabled":true,"config":""}}"#),
            None
        );
    }

    #[test]
    fn spec_never_holds_secrets() {
        let v = serde_json::json!({"masque":{"enabled":true,"config":"/run/hiawan/mq.json"}});
        let text = v.to_string();
        assert_eq!(
            parse_masque_spec(&text).map(|s| s.config),
            Some("/run/hiawan/mq.json".into())
        );
        assert!(!text.contains("client_key_b64"));
        assert!(!text.contains("access_token"));
    }
}
