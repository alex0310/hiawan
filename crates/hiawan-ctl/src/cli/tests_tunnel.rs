//! Unit-тесты control-plane-команды `tunnel` (§26).

use super::*;

fn argv(parts: &[&str]) -> Vec<String> {
    parts.iter().map(|s| s.to_string()).collect()
}

#[test]
fn tunnel_parses_actions_and_rejects_bad_input() {
    assert_eq!(
        parse(&argv(&["tunnel", "status"])).unwrap(),
        Command::Tunnel {
            action: TunnelAction::Status
        }
    );
    assert_eq!(
        parse(&argv(&["tunnel", "up"])).unwrap(),
        Command::Tunnel {
            action: TunnelAction::Up
        }
    );
    assert_eq!(
        parse(&argv(&["tunnel", "down"])).unwrap(),
        Command::Tunnel {
            action: TunnelAction::Down
        }
    );
    assert!(parse(&argv(&["tunnel"])).is_err());
    assert!(parse(&argv(&["tunnel", "nope"])).is_err());
    assert!(parse(&argv(&["tunnel", "up", "extra"])).is_err());
}

#[test]
fn fptn_check_parses_optional_params() {
    assert_eq!(
        parse(&argv(&["fptn-check"])).unwrap(),
        Command::FptnCheck {
            sni: None,
            bypass_method: None,
            preferred_server: None,
            timeout_ms: None,
        }
    );
    assert_eq!(
        parse(&argv(&[
            "fptn-check",
            "--sni",
            "google.com",
            "--bypass-method",
            "obfuscation",
            "--preferred-server",
            "Turkey-1",
            "--timeout-ms",
            "5000",
        ]))
        .unwrap(),
        Command::FptnCheck {
            sni: Some("google.com".into()),
            bypass_method: Some("obfuscation".into()),
            preferred_server: Some("Turkey-1".into()),
            timeout_ms: Some(5000),
        }
    );
    assert!(parse(&argv(&["fptn-check", "--timeout-ms", "x"])).is_err());
    assert!(parse(&argv(&["fptn-check", "--extra"])).is_err());
}

#[test]
fn tunnel_action_roundtrip() {
    for (action, text) in [
        (TunnelAction::Up, "up"),
        (TunnelAction::Down, "down"),
        (TunnelAction::Status, "status"),
    ] {
        assert_eq!(action.as_str(), text);
        assert_eq!(TunnelAction::parse(text), Some(action));
    }
    assert_eq!(TunnelAction::parse("nope"), None);
}
