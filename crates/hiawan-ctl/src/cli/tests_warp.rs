//! Тесты разбора warp-команд и curl --resolve (§22/§26).

use super::*;

fn argv(parts: &[&str]) -> Vec<String> {
    parts.iter().map(|s| s.to_string()).collect()
}

#[test]
fn warp_parses_all_actions_and_flags() {
    let cmd = parse(&argv(&[
        "warp",
        "register",
        "--profile",
        "/tmp/w.json",
        "--license",
        "KEY",
        "--obfuscation",
        "--apply",
    ]))
    .unwrap();
    assert_eq!(
        cmd,
        Command::Warp {
            action: WarpAction::Register,
            profile: "/tmp/w.json".into(),
            license: Some("KEY".into()),
            license_file: None,
            obfuscation: true,
            apply: true,
            once: false,
            interval_sec: 30,
            endpoint_ip: None,
        }
    );
    for (text, action) in [
        ("up", WarpAction::Up),
        ("down", WarpAction::Down),
        ("status", WarpAction::Status),
        ("scan", WarpAction::Scan),
        ("watchdog", WarpAction::Watchdog),
    ] {
        let cmd = parse(&argv(&["warp", text])).unwrap();
        match cmd {
            Command::Warp { action: a, .. } => assert_eq!(a, action),
            _ => panic!("ожидалась warp-команда"),
        }
    }
    let cmd = parse(&argv(&[
        "warp",
        "register",
        "--endpoint-ip",
        "162.159.192.1",
        "--apply",
    ]))
    .unwrap();
    match cmd {
        Command::Warp {
            endpoint_ip,
            action,
            apply,
            ..
        } => {
            assert_eq!(action, WarpAction::Register);
            assert_eq!(endpoint_ip.as_deref(), Some("162.159.192.1"));
            assert!(apply);
        }
        _ => panic!("ожидалась warp-команда"),
    }
    assert_eq!(
        parse(&argv(&["warp"])),
        Err(CliError::MissingArg("warp <action>"))
    );
    assert!(matches!(
        parse(&argv(&["warp", "nope"])),
        Err(CliError::UnknownCommand(_))
    ));
}

#[test]
fn warp_interval_u64_and_curl_resolve_are_covered() {
    let cmd = parse(&argv(&[
        "warp",
        "watchdog",
        "--once",
        "--interval",
        "7",
        "--apply",
    ]))
    .unwrap();
    match cmd {
        Command::Warp {
            once,
            interval_sec,
            apply,
            ..
        } => {
            assert!(once && apply);
            assert_eq!(interval_sec, 7);
        }
        _ => panic!("ожидалась warp watchdog"),
    }
    assert_eq!(
        parse(&argv(&["warp", "watchdog", "--interval", "x"])),
        Err(CliError::BadNumber("x".into()))
    );
    let headers = vec![("User-Agent".to_string(), "okhttp/3.12.1".to_string())];
    let curl = render_curl_command_with_endpoint(
        "POST",
        "https://cloudflareclient.com/v0a2158/reg",
        &headers,
        "{}",
        Some("8.47.69.0"),
    );
    assert!(curl.contains("--resolve 'cloudflareclient.com:443:8.47.69.0'"));
    let curl2 = render_curl_command_with_endpoint(
        "POST",
        "https://example.com:8443/reg",
        &[],
        "{}",
        Some("8.47.69.0"),
    );
    assert!(curl2.contains("--resolve 'example.com:8443:8.47.69.0'"));
    let curl3 = render_curl_command_with_endpoint(
        "GET",
        "http://cloudflareclient.com/reg",
        &[],
        "",
        Some("8.47.69.0"),
    );
    assert!(curl3.contains("--resolve 'cloudflareclient.com:80:8.47.69.0'"));
}
