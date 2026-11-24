//! Unit-тесты разбора `warp masque ...` (вынесены из общего файла по лимиту 500 строк).

use super::*;

fn argv(parts: &[&str]) -> Vec<String> {
    parts.iter().map(|s| s.to_string()).collect()
}

#[test]
fn warp_masque_parses_actions_and_flags() {
    use super::{MasqueAction, DEFAULT_MASQUE_PROFILE};

    for (word, action) in [
        ("register", MasqueAction::Register),
        ("up", MasqueAction::Up),
        ("down", MasqueAction::Down),
        ("probe", MasqueAction::Probe),
        ("status", MasqueAction::Status),
    ] {
        let cmd = parse(&argv(&["warp", "masque", word])).unwrap();
        match cmd {
            Command::WarpMasque {
                action: a,
                profile,
                config,
                apply,
                endpoint_ip,
                port,
                timeout_sec,
            } => {
                assert_eq!(a, action);
                assert_eq!(profile, DEFAULT_WARP_PROFILE);
                assert_eq!(config, DEFAULT_MASQUE_PROFILE);
                assert!(!apply);
                assert!(endpoint_ip.is_none());
                assert_eq!(port, None);
                assert_eq!(timeout_sec, 10);
            }
            _ => panic!("ожидалась warp masque-команда"),
        }
    }
    let cmd = parse(&argv(&[
        "warp",
        "masque",
        "probe",
        "--profile",
        "/tmp/w.json",
        "--config",
        "/tmp/mq.json",
        "--port",
        "4500",
        "--timeout",
        "3",
        "--endpoint-ip",
        "162.159.198.1",
        "--apply",
    ]))
    .unwrap();
    match cmd {
        Command::WarpMasque {
            action,
            profile,
            config,
            apply,
            endpoint_ip,
            port,
            timeout_sec,
        } => {
            assert_eq!(action, MasqueAction::Probe);
            assert_eq!(profile, "/tmp/w.json");
            assert_eq!(config, "/tmp/mq.json");
            assert!(apply);
            assert_eq!(endpoint_ip.as_deref(), Some("162.159.198.1"));
            assert_eq!(port, Some(4500));
            assert_eq!(timeout_sec, 3);
        }
        _ => panic!("ожидалась warp masque probe"),
    }
    assert_eq!(
        parse(&argv(&["warp", "masque"])),
        Err(CliError::MissingArg("warp masque <action>"))
    );
    assert!(matches!(
        parse(&argv(&["warp", "masque", "nope"])),
        Err(CliError::UnknownCommand(_))
    ));
    assert!(matches!(
        parse(&argv(&["warp", "masque", "up", "--port", "x"])),
        Err(CliError::BadNumber(_))
    ));
}
