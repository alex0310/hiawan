//! Состояние WARP/MASQUE, которым управляет демон. В RPC не передаются
//!ключи/токены: только путь к приватному профилю из `/etc/hiawan/spec.json`.

use crate::control::WarpStatusView;
use alloc::string::{String, ToString};
use alloc::vec::Vec;
use hiawan_core::spec;

pub const DEFAULT_WARP_PROFILE: &str = "/etc/hiawan/warp.json";
/// Профиль enroll MASQUE по умолчанию (рядом лежит `masque.json` демона).
pub const DEFAULT_MASQUE_PROFILE: &str = "/etc/hiawan/warp-masque.json";

/// Профиль WireGuard/WARP (не MASQUE): содержит приватный/публичный
/// WireGuard-ключ или список endpoints. Нужен, чтобы один и тот же
/// `spec.masque.config` автоматически выбирал `warp up --profile` для
/// WireGuard и `warp masque up` для MASQUE.
pub fn profile_is_wireguard(text: &str) -> bool {
    let Ok(v) = serde_json::from_str::<serde_json::Value>(text) else {
        return false;
    };
    let Some(obj) = v.as_object() else {
        return false;
    };
    let masque = obj.contains_key("client_key_b64") || obj.contains_key("server_spki_b64");
    let wireguard = obj.contains_key("private_key")
        || obj.contains_key("peer_public_key")
        || obj.contains_key("endpoints");
    !masque && wireguard
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WarpRuntime {
    pub enabled: bool,
    pub transport: String,
    pub config: String,
    pub state: String,
    pub error: String,
    pub updated_ms: u64,
}

impl Default for WarpRuntime {
    fn default() -> Self {
        WarpRuntime {
            enabled: false,
            transport: "wireguard".to_string(),
            config: DEFAULT_WARP_PROFILE.to_string(),
            state: "down".to_string(),
            error: String::new(),
            updated_ms: 0,
        }
    }
}

impl WarpRuntime {
    /// Прочитать управляющую секцию из текста спеки. Некорректная спека
    /// означает «не трогать туннель» — состояние остаётся выключенным.
    pub fn from_spec_text(text: &str) -> Self {
        let mut out = WarpRuntime::default();
        let Ok(parsed) = spec::parse_spec(text) else {
            return out;
        };
        if let Some(masque) = parsed.masque {
            out.enabled = masque.enabled;
            if masque.enabled {
                out.transport = "masque".to_string();
                out.config = masque
                    .config
                    .filter(|c| !c.is_empty())
                    .unwrap_or_else(|| DEFAULT_MASQUE_PROFILE.to_string());
            }
        }
        out
    }

    pub fn mark_up(&mut self, now_ms: u64) {
        self.state = "up".to_string();
        self.error.clear();
        self.updated_ms = now_ms;
    }

    pub fn mark_down(&mut self, now_ms: u64) {
        self.state = "down".to_string();
        self.error.clear();
        self.updated_ms = now_ms;
    }

    pub fn mark_error(&mut self, message: &str, now_ms: u64) {
        self.state = "error".to_string();
        self.error = message.chars().take(256).collect();
        self.updated_ms = now_ms;
    }

    pub fn view(&self) -> WarpStatusView {
        WarpStatusView {
            enabled: self.enabled,
            transport: self.transport.clone(),
            config: self.config.clone(),
            state: self.state.clone(),
            error: self.error.clone(),
            updated_ms: self.updated_ms,
        }
    }

    /// Аргументы `hiawan-ctl` для подъёма/опускания туннеля. Никаких секретов.
    pub fn command_args(&self, up: bool) -> Vec<String> {
        let action = if up { "up" } else { "down" };
        if self.transport == "masque" {
            let mut args: Vec<String> = ["warp", "masque", action, "--config", &self.config]
                .iter()
                .map(|s| (*s).to_string())
                .collect();
            // `--apply` нужен и для down: без него hiawan-ctl только печатает
            // команды очистки, оставляя ip rule/таблицу 101 и процесс masque.
            // После удаления профиля такой «висячий» PBR отправляет трафик
            // в мёртвый туннель — интернет пропадает.
            args.push("--apply".to_string());
            args
        } else {
            ["warp", action, "--profile", &self.config, "--apply"]
                .iter()
                .map(|s| (*s).to_string())
                .collect()
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const SPEC: &str = r#"{
      "version":2,"lan":{"devices":["br-lan"]},
      "outputs":{"direct":{"kind":"direct"}},
      "rules":[{"name":"all","out":"direct"}],
      "masque":{"enabled":true,"config":"/run/hiawan/mq.json"}
    }"#;

    #[test]
    fn default_runtime_is_disabled() {
        let r = WarpRuntime::default();
        assert!(!r.enabled);
        assert_eq!(r.transport, "wireguard");
        assert_eq!(r.config, DEFAULT_WARP_PROFILE);
        assert_eq!(r.state, "down");
        assert_eq!(
            r.command_args(true),
            vec!["warp", "up", "--profile", DEFAULT_WARP_PROFILE, "--apply"]
        );
    }

    #[test]
    fn reads_masque_from_spec() {
        let r = WarpRuntime::from_spec_text(SPEC);
        assert!(r.enabled);
        assert_eq!(r.transport, "masque");
        assert_eq!(r.config, "/run/hiawan/mq.json");
        assert_eq!(
            r.command_args(true),
            vec![
                "warp",
                "masque",
                "up",
                "--config",
                "/run/hiawan/mq.json",
                "--apply"
            ]
        );
        // down тоже выполняется: иначе остаются ip rule 101 и masque-процесс.
        assert_eq!(
            r.command_args(false),
            vec![
                "warp",
                "masque",
                "down",
                "--config",
                "/run/hiawan/mq.json",
                "--apply"
            ]
        );
    }

    #[test]
    fn default_masque_profile_is_used_when_config_is_absent() {
        let spec = r#"{
          "version":2,"lan":{"devices":["br-lan"]},
          "outputs":{"direct":{"kind":"direct"}},
          "rules":[{"name":"all","out":"direct"}],
          "masque":{"enabled":true}
        }"#;
        let r = WarpRuntime::from_spec_text(spec);
        assert!(r.enabled);
        assert_eq!(r.config, DEFAULT_MASQUE_PROFILE);
        assert_eq!(r.transport, "masque");
    }

    #[test]
    fn wireguard_profiles_are_distinguished_from_masque() {
        assert!(profile_is_wireguard(
            r#"{"private_key":"x","peer_public_key":"y"}"#
        ));
        assert!(profile_is_wireguard(r#"{"endpoints":[]}"#));
        assert!(!profile_is_wireguard(
            r#"{"client_key_b64":"a","private_key":"x"}"#
        ));
        assert!(!profile_is_wireguard(r#"{"server_spki_b64":"a"}"#));
        assert!(!profile_is_wireguard("{}"));
        assert!(!profile_is_wireguard("[]"));
        assert!(!profile_is_wireguard("bad json"));
    }

    #[test]
    fn bad_spec_does_not_touch_tunnel() {
        let r = WarpRuntime::from_spec_text("not json");
        assert!(!r.enabled);
        assert_eq!(r.state, "down");
    }

    #[test]
    fn state_transitions_and_view_are_safe() {
        let mut r = WarpRuntime::from_spec_text(SPEC);
        r.mark_up(12);
        assert_eq!(r.state, "up");
        assert_eq!(r.view().updated_ms, 12);
        assert!(r.view().error.is_empty());
        r.mark_error("secret-token-value must be truncated", 13);
        assert_eq!(r.state, "error");
        assert!(r.view().error.contains("secret"));
        r.mark_down(14);
        assert_eq!(r.state, "down");
        assert!(r.view().error.is_empty());
    }
}
