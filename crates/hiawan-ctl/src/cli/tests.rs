//! Unit-тесты парсера и рендереров CLI (§22/§24/§26).

use super::*;

fn argv(parts: &[&str]) -> Vec<String> {
    parts.iter().map(|s| s.to_string()).collect()
}

#[test]
fn emits_nft_and_ip_rules() {
    assert_eq!(
        parse(&argv(&["emit-nft"])).unwrap(),
        Command::EmitNft {
            route_id: None,
            check: false
        }
    );
    assert_eq!(
        parse(&argv(&["emit-nft", "--route", "1"])).unwrap(),
        Command::EmitNft {
            route_id: Some(1),
            check: false
        }
    );
    assert_eq!(
        parse(&argv(&["emit-nft", "--check"])).unwrap(),
        Command::EmitNft {
            route_id: None,
            check: true
        }
    );
    assert_eq!(
        parse(&argv(&["emit-nft", "--route", "1", "--check"])).unwrap(),
        Command::EmitNft {
            route_id: Some(1),
            check: true
        }
    );
    assert_eq!(
        parse(&argv(&[
            "emit-ip-rules",
            "--v4-table",
            "101",
            "--v6-table",
            "102"
        ]))
        .unwrap(),
        Command::EmitIpRules {
            v4_table: 101,
            v6_table: 102
        }
    );
    assert_eq!(
        parse(&argv(&["emit-ip-rules"])).unwrap(),
        Command::EmitIpRules {
            v4_table: 101,
            v6_table: 101
        }
    );
    assert_eq!(
        parse(&argv(&["emit-nft", "--route", "x"])),
        Err(CliError::BadNumber("x".into()))
    );
    assert!(matches!(
        parse(&argv(&["emit-nft", "extra"])),
        Err(CliError::ExtraArgs(_))
    ));
}

#[test]
fn awg_spec_command_parses_paths() {
    assert_eq!(
        parse(&argv(&["awg-spec", "/etc/hiawan/awg.conf"])).unwrap(),
        Command::AwgSpec {
            conf: "/etc/hiawan/awg.conf".into(),
            iface: "awg0".into(),
            spec: DEFAULT_SPEC_PATH.into(),
        }
    );
    assert_eq!(
        parse(&argv(&[
            "awg-spec",
            "/tmp/awg.conf",
            "--iface",
            "awg1",
            "--spec",
            "/tmp/spec.json",
            "--json"
        ]))
        .unwrap(),
        Command::AwgSpec {
            conf: "/tmp/awg.conf".into(),
            iface: "awg1".into(),
            spec: "/tmp/spec.json".into(),
        }
    );
    assert_eq!(
        parse(&argv(&["awg-spec"])),
        Err(CliError::MissingArg("awg-spec <conf>"))
    );
    assert_eq!(
        parse(&argv(&["awg-spec", "x", "--iface"])),
        Err(CliError::MissingArg("--iface"))
    );
    assert!(matches!(
        parse(&argv(&["awg-spec", "x", "extra"])),
        Err(CliError::ExtraArgs(_))
    ));
}

#[test]
fn logs_defaults_and_validation() {
    assert_eq!(
        parse(&argv(&["logs"])).unwrap(),
        Command::Logs {
            min_level: 2,
            limit: 100
        }
    );
    assert_eq!(
        parse(&argv(&[
            "--json",
            "logs",
            "--min-level",
            "0",
            "--limit",
            "7"
        ]))
        .unwrap(),
        Command::Logs {
            min_level: 0,
            limit: 7
        }
    );
    assert_eq!(
        parse(&argv(&["logs", "--min-level", "9"])),
        Err(CliError::BadLevel("9".into()))
    );
    assert_eq!(
        parse(&argv(&["logs", "--limit"])),
        Err(CliError::MissingArg("--limit"))
    );
}

#[test]
fn apply_command() {
    assert_eq!(parse(&argv(&["apply"])).unwrap(), Command::Apply);
    assert_eq!(parse(&argv(&["spec-schema"])).unwrap(), Command::SpecSchema);
    assert!(matches!(
        parse(&argv(&["apply", "extra"])),
        Err(CliError::ExtraArgs(_))
    ));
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
fn emu_parses_actions_profile_json_and_passthrough() {
    let cmd = parse(&argv(&[
        "emu",
        "run",
        "--profile",
        "aarch64-virt",
        "--json",
        "--",
        "-s",
        "-S",
    ]))
    .unwrap();
    assert_eq!(
        cmd,
        Command::Emu {
            action: EmuAction::Run,
            profile: Some("aarch64-virt".into()),
            json: true,
            passthrough: argv(&["-s", "-S"]),
        }
    );
    for (text, action) in [
        ("list", EmuAction::List),
        ("check", EmuAction::Check),
        ("trace", EmuAction::Trace),
    ] {
        let cmd = parse(&argv(&["emu", text])).unwrap();
        match cmd {
            Command::Emu {
                action: a, json, ..
            } => {
                assert_eq!(a, action);
                assert!(!json);
            }
            _ => panic!("ожидалась emu-команда"),
        }
    }
    assert_eq!(
        parse(&argv(&["emu"])),
        Err(CliError::MissingArg("emu <action>"))
    );
    assert!(matches!(
        parse(&argv(&["emu", "snapshot"])),
        Err(CliError::UnknownCommand(_))
    ));
    assert_eq!(EmuAction::List.as_str(), "list");
    assert_eq!(EmuAction::parse("run"), Some(EmuAction::Run));
    assert_eq!(EmuAction::parse("gdb-stub"), None);
}

#[test]
fn top_level_commands_and_errors() {
    assert_eq!(parse(&argv(&["help"])).unwrap(), Command::Help);
    assert_eq!(parse(&argv(&["-h"])).unwrap(), Command::Help);
    assert_eq!(parse(&argv(&["version"])).unwrap(), Command::Version);
    assert_eq!(parse(&argv(&["--version"])).unwrap(), Command::Version);
    assert_eq!(parse(&[]), Err(CliError::NoCommand));
    assert!(matches!(
        parse(&argv(&["bogus"])),
        Err(CliError::UnknownCommand(_))
    ));
    assert!(usage().contains("emu <list|check|run|trace>"));
    assert!(usage().contains("apply"));
    assert!(!usage().contains("gdb-stub"));
}

#[test]
fn emu_output_renderers() {
    let profiles = vec!["aarch64-virt".to_string(), "mipsel".to_string()];
    assert_eq!(render_emu_list(&profiles, false), "aarch64-virt\nmipsel");
    let json = render_emu_list(&profiles, true);
    let v: serde_json::Value = serde_json::from_str(&json).unwrap();
    assert_eq!(v.as_array().unwrap().len(), 2);

    assert_eq!(render_emu_trace("line\n", false), "line\n");
    let t = render_emu_trace("line\n", true);
    let v: serde_json::Value = serde_json::from_str(&t).unwrap();
    assert_eq!(v["uart_log"], UART_LOG);
    assert_eq!(v["text"], "line\n");
}

#[test]
fn emu_report_line_and_exit_code() {
    let out = "uart: boot ok\n{\"profile\":\"aarch64-virt\",\"backend\":\"qemu-user\",\"target\":\"aarch64-unknown-linux-musl\",\"ok\":true,\"uart_log_path\":\"emu/artifacts/uart.log\"}\n";
    let line = emu_report_line(out).unwrap();
    assert!(line.contains("aarch64-virt"));
    assert_eq!(emu_exit_code(line), Ok(0));
    assert_eq!(
        emu_exit_code("{\"ok\":false}"),
        Ok(1),
        "§18: при недоступном эмуляторе отчёт ok=false, а не skipped"
    );
    assert_eq!(emu_exit_code("not json"), Err(CliError::EmuBadReport));
    assert_eq!(emu_exit_code("{}"), Err(CliError::EmuBadReport));
    assert_eq!(emu_report_line("no json here"), None);
}

#[test]
fn curl_and_down_commands_are_shell_safe() {
    assert_eq!(shell_quote("abc"), "'abc'");
    assert_eq!(shell_quote("a'b"), "'a'\\''b'");
    let headers = vec![
        ("User-Agent".to_string(), "okhttp/3.12.1".to_string()),
        ("Content-Type".to_string(), "application/json".to_string()),
    ];
    let cmd = render_curl_command("POST", "https://example.com/reg", &headers, "{\"a\":1}");
    assert!(cmd.starts_with("curl -sS -X POST"));
    assert!(cmd.contains("'{\"a\":1}'"));
    assert!(cmd.contains("'https://example.com/reg'"));
    assert!(cmd.contains("'User-Agent: okhttp/3.12.1'"));

    let down = render_warp_down_commands();
    assert!(down.iter().any(|c| c.contains("ip link del dev wg_warp")));
    assert!(down.iter().any(|c| c.contains("0x00010000/0x00ff0000")));
    assert!(down.iter().any(|c| c.contains("hiawan-warp-bypass")));
    assert!(down
        .iter()
        .any(|c| c.contains("rm -f /run/hiawan/warp.key")));
}

#[test]
fn profile_names_and_error_texts() {
    assert_eq!(
        profile_id_from_filename("aarch64-virt.json"),
        Some("aarch64-virt".into())
    );
    assert_eq!(profile_id_from_filename("x.txt"), None);
    assert_eq!(profile_id_from_filename(".json"), None);
    assert_eq!(profile_id_from_filename("a/b.json"), None);
    for e in [
        CliError::NoCommand,
        CliError::UnknownCommand("x".into()),
        CliError::MissingArg("--x"),
        CliError::BadNumber("x".into()),
        CliError::BadLevel("9".into()),
        CliError::ExtraArgs("x".into()),
        CliError::EmuBadReport,
    ] {
        assert!(!e.to_string().is_empty());
        let boxed: Box<dyn std::error::Error> = Box::new(e);
        assert!(!boxed.to_string().is_empty());
    }
}

#[test]
fn parse_upstream_add() {
    assert_eq!(
        parse(&argv(&[
            "upstream",
            "add",
            "tls://1.1.1.1:853#cloudflare-dns.com"
        ]))
        .unwrap(),
        Command::UpstreamAdd {
            uri: "tls://1.1.1.1:853#cloudflare-dns.com".into(),
            spec: DEFAULT_SPEC_PATH.into(),
            detour: None,
            bootstrap: None,
            sni: None,
            ipv4_only: false,
            ipv6_only: false,
        }
    );
    assert_eq!(
        parse(&argv(&[
            "upstream",
            "add",
            "https://1.1.1.1/dns-query#dns.example",
            "--spec",
            "/tmp/spec.json",
            "--detour",
            "wg0",
            "--bootstrap",
            "1.1.1.1",
            "--sni",
            "dns.example",
            "--ipv4-only",
        ]))
        .unwrap(),
        Command::UpstreamAdd {
            uri: "https://1.1.1.1/dns-query#dns.example".into(),
            spec: "/tmp/spec.json".into(),
            detour: Some("wg0".into()),
            bootstrap: Some("1.1.1.1".into()),
            sni: Some("dns.example".into()),
            ipv4_only: true,
            ipv6_only: false,
        }
    );
    assert!(matches!(
        parse(&argv(&["upstream"])),
        Err(CliError::MissingArg("upstream <action>"))
    ));
    assert!(matches!(
        parse(&argv(&["upstream", "add"])),
        Err(CliError::MissingArg("upstream add <uri>"))
    ));
    assert!(matches!(
        parse(&argv(&["upstream", "rm", "x"])),
        Err(CliError::UnknownCommand(_))
    ));
}

#[test]
fn bad_numbers_for_u32_and_usize_options() {
    assert_eq!(
        parse(&argv(&["emit-ip-rules", "--v4-table", "x"])),
        Err(CliError::BadNumber("x".into()))
    );
    assert_eq!(
        parse(&argv(&["emit-ip-rules", "--v6-table", "x"])),
        Err(CliError::BadNumber("x".into()))
    );
    assert_eq!(
        parse(&argv(&["logs", "--limit", "x"])),
        Err(CliError::BadNumber("x".into()))
    );
}

#[test]
fn parse_upstream_refresh() {
    assert_eq!(
        parse(&argv(&["upstream", "refresh"])).unwrap(),
        Command::UpstreamRefresh {
            spec: DEFAULT_SPEC_PATH.into(),
            bootstrap: None,
            ipv4_only: false,
            ipv6_only: false,
        }
    );
    assert_eq!(
        parse(&argv(&[
            "upstream",
            "refresh",
            "--spec",
            "/tmp/s.json",
            "--bootstrap",
            "1.1.1.1",
            "--ipv6-only"
        ]))
        .unwrap(),
        Command::UpstreamRefresh {
            spec: "/tmp/s.json".into(),
            bootstrap: Some("1.1.1.1".into()),
            ipv4_only: false,
            ipv6_only: true,
        }
    );
}

#[test]
fn parse_curl_http_output_extracts_status() {
    let (body, status) = parse_curl_http_output("ok\n__HIAWAN_HTTP_STATUS:200__");
    assert_eq!(body, "ok");
    assert_eq!(status, Some(200));
    let (body, status) = parse_curl_http_output("error code: 522\n__HIAWAN_HTTP_STATUS:522__");
    assert_eq!(body, "error code: 522");
    assert_eq!(status, Some(522));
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
