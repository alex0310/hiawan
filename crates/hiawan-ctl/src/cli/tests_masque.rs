//! Unit-тесты разбора `warp masque ...` и безопасного рендера curl
//! (вынесены из общего файла по лимиту 500 строк).

use super::*;

fn argv(parts: &[&str]) -> Vec<String> {
    parts.iter().map(|s| s.to_string()).collect()
}

#[test]
fn curl_secure_render_keeps_secrets_out_of_argv() {
    let headers = vec![
        ("Host".to_string(), "api.cloudflareclient.com".to_string()),
        (
            "Authorization".to_string(),
            "Bearer SUPER_SECRET_TOKEN".to_string(),
        ),
    ];
    let cmd = render_curl_command_secure(
        "PATCH",
        "https://cloudflareclient.com/v0a4471/reg/dev-1",
        &headers,
        "{\"license\":\"SECRET-LICENSE\"}",
        Some("162.159.143.174"),
        &[("Authorization".to_string(), "/run/hiawan/hdr-1".to_string())],
        Some("/run/hiawan/body-1".to_string()).as_deref(),
    );
    assert!(!cmd.contains("SUPER_SECRET_TOKEN"));
    assert!(!cmd.contains("SECRET-LICENSE"));
    assert!(cmd.contains("-H '@/run/hiawan/hdr-1'"));
    assert!(cmd.contains("-d '@/run/hiawan/body-1'"));
    assert!(cmd.contains("--resolve 'cloudflareclient.com:443:162.159.143.174'"));
    assert!(cmd.contains("-H 'Host: api.cloudflareclient.com'"));
    // Регистрация без секретов работает как раньше.
    let plain = render_curl_command("POST", "https://example.com", &[], "{}");
    assert!(plain.contains("-d '{}'"));
}

#[test]
fn warp_license_file_is_parsed_without_leaking_key() {
    let cmd = parse(&argv(&[
        "warp",
        "register",
        "--license-file",
        "/run/hiawan/license",
    ]))
    .unwrap();
    assert_eq!(
        cmd,
        Command::Warp {
            action: WarpAction::Register,
            profile: DEFAULT_WARP_PROFILE.into(),
            license: None,
            license_file: Some("/run/hiawan/license".into()),
            obfuscation: false,
            apply: false,
            once: false,
            interval_sec: 30,
            endpoint_ip: None,
        }
    );
    assert!(usage().contains("--license-file"));
    assert!(!usage().contains("[--license K]"));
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
        ("watchdog", MasqueAction::Watchdog),
    ] {
        let cmd = parse(&argv(&["warp", "masque", word])).unwrap();
        match cmd {
            Command::WarpMasque {
                action: a,
                profile,
                config,
                apply,
                once,
                interval_sec,
                endpoint_ip,
                port,
                timeout_sec,
            } => {
                assert_eq!(a, action);
                assert!(!once);
                assert_eq!(interval_sec, 30);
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
            once,
            interval_sec,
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
            assert!(!once);
            assert_eq!(interval_sec, 30);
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
    let wd = parse(&argv(&[
        "warp",
        "masque",
        "watchdog",
        "--apply",
        "--once",
        "--interval",
        "5",
    ]))
    .unwrap();
    match wd {
        Command::WarpMasque {
            action,
            once,
            interval_sec,
            ..
        } => {
            assert_eq!(action, MasqueAction::Watchdog);
            assert!(once);
            assert_eq!(interval_sec, 5);
        }
        _ => panic!("ожидалась warp masque watchdog"),
    }
    assert!(matches!(
        parse(&argv(&["warp", "masque", "up", "--port", "x"])),
        Err(CliError::BadNumber(_))
    ));
}
