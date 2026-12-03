//! Создание шаблона приватного профиля WARP/MASQUE из LuCI.
//! Секреты не принимаются и не логируются — только путь из spec.json.

use super::*;
use hiawan_steerd::control_ext::ExtendedRequest;
use std::fs::{self, OpenOptions};
use std::io::Write;
use std::path::Path;

const DEFAULT_PROFILE: &str = "/etc/hiawan/warp-masque.json";

/// Путь профиля берётся из spec.masque.config; пустое значение → дефолт.
pub(crate) fn profile_path(spec_text: &str) -> String {
    let v: serde_json::Value = serde_json::from_str(spec_text).unwrap_or_default();
    v.get("masque")
        .and_then(|m| m.get("config"))
        .and_then(|c| c.as_str())
        .filter(|s| !s.is_empty() && s.starts_with('/') && !s.contains(".."))
        .unwrap_or(DEFAULT_PROFILE)
        .to_string()
}

fn template() -> String {
    format!(
        "{}\n",
        serde_json::json!({
            "device_id": "",
            "access_token": "",
            "client_key_b64": "",
            "server_spki_b64": "",
            "ipv4": "",
            "ipv6": "",
            "endpoint_host": ""
        })
    )
}

pub(crate) fn handle(req: ExtendedRequest, ctx: &mut ExtContext<'_>, now: u64) -> String {
    match req {
        ExtendedRequest::WarpProfileCreate => {
            let spec_text = fs::read_to_string(&ctx.scfg.spec_path).unwrap_or_default();
            let path = profile_path(&spec_text);
            if Path::new(&path).exists() {
                return control_ext::render_operation_response(false, "профиль уже существует");
            }
            #[cfg(unix)]
            {
                use std::os::unix::fs::OpenOptionsExt;
                match OpenOptions::new()
                    .write(true)
                    .create_new(true)
                    .mode(0o600)
                    .open(&path)
                    .and_then(|mut f| f.write_all(template().as_bytes()))
                {
                    Ok(()) => {
                        event(ctx.ring, now, &format!("warp: создан профиль {path}"));
                        control_ext::render_operation_response(
                            true,
                            &format!(
                                "создан {path}; заполните access_token/device_id и нажмите Up"
                            ),
                        )
                    }
                    Err(e) => {
                        control_ext::render_operation_response(false, &format!("profile: {e}"))
                    }
                }
            }
            #[cfg(not(unix))]
            {
                let _ = now;
                control_ext::render_operation_response(false, "unsupported platform")
            }
        }
        _ => control_ext::render_operation_response(false, "unsupported warp operation"),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn profile_path_uses_spec_or_default() {
        assert_eq!(
            profile_path(r#"{"masque":{"config":"/tmp/w.json"}}"#),
            "/tmp/w.json"
        );
        assert_eq!(profile_path(r#"{"masque":{"config":""}}"#), DEFAULT_PROFILE);
        assert_eq!(profile_path("not json"), DEFAULT_PROFILE);
        assert_eq!(
            profile_path(r#"{"masque":{"config":"../evil"}}"#),
            DEFAULT_PROFILE
        );
    }

    #[test]
    fn template_is_json_with_empty_secrets() {
        let t: serde_json::Value = serde_json::from_str(&template()).unwrap();
        assert_eq!(t["access_token"], "");
        assert_eq!(t["client_key_b64"], "");
    }
}
