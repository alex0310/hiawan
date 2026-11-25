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
