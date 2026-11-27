//! Unit-тесты парсера конфигурации демона (§22/§26).

use super::*;
use std::string::ToString;

#[test]
fn log_level_accepts_all_aliases() {
    assert_eq!(parse_log_level("error"), Some(0));
    assert_eq!(parse_log_level("ERR"), Some(0));
    assert_eq!(parse_log_level("warn"), Some(1));
    assert_eq!(parse_log_level("warning"), Some(1));
    assert_eq!(parse_log_level("Info"), Some(2));
    assert_eq!(parse_log_level("debug"), Some(3));
    assert_eq!(parse_log_level("trace"), Some(3));
    assert_eq!(parse_log_level("bogus"), None);
}

#[test]
fn empty_config_is_default() {
    let cfg = parse_config("").unwrap();
    assert_eq!(cfg, DaemonConfig::default());
    assert!(cfg.enabled);
    assert_eq!(cfg.log_level, 1);
    assert_eq!(cfg.log_buffer_kb, 64);
    assert_eq!(cfg.metrics_listen, "127.0.0.1:9842");
    assert_eq!(cfg.genl_family, "HIAWAN_GENL");
    assert_eq!(cfg.spec_path, "/etc/hiawan/spec.json");
    assert!(!cfg.allow_unsigned_plugins);
    assert!(cfg.require_manifests);
    assert!(!cfg.require_manifest_signatures);
    assert!(!cfg.require_index_signatures);
    assert_eq!(cfg.index_path, "/etc/hiawan/index.json");
    assert_eq!(cfg.index_sig_path, "/etc/hiawan/index.json.sig");
    assert_eq!(cfg.allowed_uids, [0]);
    assert_eq!(cfg.allowed_gids, [0]);
    assert!(!cfg.plugin_isolation);
    assert_eq!(cfg.dnsd_uid, 65534);
    assert_eq!(cfg.dnsd_gid, 65534);
    assert_eq!(cfg.max_inspect_packets, 5);
}

#[test]
fn full_config_parses_quotes_comments_and_unknown_keys() {
    let text = r#"
config hiawan 'main'
    option enabled '0'
    option log_level "debug"
    option log_buffer_kb '128' # комментарий
    option metrics_listen '127.0.0.1:9842'
    option dns_socket '/tmp/hiawan-test/dns.sock'
    option ctl_socket '/tmp/hiawan-test/ctl.sock'
    option genl_family 'HIAWAN_GENL'
    option spec_path '/etc/hiawan/custom.json'
    option allow_unsigned_plugins '1'
    option require_manifests '0'
    option require_manifest_signatures '1'
    option require_index_signatures '1'
    option index_path '/etc/hiawan/custom-index.json'
    option index_sig_path '/etc/hiawan/custom-index.json.sig'
    option allowed_uids '0,1000'
    option allowed_gids '0'
    option plugin_isolation '1'
    option dnsd_uid '1234'
    option dnsd_gid '4321'
    option max_cache_entries '512'
    option min_ttl '30'
    option max_inspect_packets '3'
    option future_key 'ignored'
    list extra 'ignored'
"#;
    let cfg = parse_config(text).unwrap();
    assert!(!cfg.enabled);
    assert_eq!(cfg.log_level, 3);
    assert_eq!(cfg.log_buffer_kb, 128);
    assert_eq!(cfg.dns_socket, "/tmp/hiawan-test/dns.sock");
    assert_eq!(cfg.ctl_socket, "/tmp/hiawan-test/ctl.sock");
    assert_eq!(cfg.spec_path, "/etc/hiawan/custom.json");
    assert!(cfg.allow_unsigned_plugins);
    assert!(!cfg.require_manifests);
    assert!(cfg.require_manifest_signatures);
    assert!(cfg.require_index_signatures);
    assert_eq!(cfg.index_path, "/etc/hiawan/custom-index.json");
    assert_eq!(cfg.index_sig_path, "/etc/hiawan/custom-index.json.sig");
    assert_eq!(cfg.allowed_uids, [0, 1000]);
    assert_eq!(cfg.allowed_gids, [0]);
    assert!(cfg.plugin_isolation);
    assert_eq!(cfg.dnsd_uid, 1234);
    assert_eq!(cfg.dnsd_gid, 4321);
    assert_eq!(cfg.max_cache_entries, 512);
    assert_eq!(cfg.min_ttl, 30);
    assert_eq!(cfg.max_inspect_packets, 3);
}

#[test]
fn log_buffer_kb_accepts_power_of_two_in_range() {
    for kb in [16usize, 32, 64, 128, 256] {
        let cfg = parse_config(&format!("option log_buffer_kb '{kb}'")).unwrap();
        assert_eq!(cfg.log_buffer_kb, kb, "{kb}");
    }
}

#[test]
fn booleans_accept_all_aliases() {
    for v in ["1", "true", "on", "yes"] {
        let cfg = parse_config(&format!("option enabled '{v}'")).unwrap();
        assert!(cfg.enabled, "{v}");
    }
    for v in ["0", "false", "off", "no"] {
        let cfg = parse_config(&format!("option enabled '{v}'")).unwrap();
        assert!(!cfg.enabled, "{v}");
    }
}

#[test]
fn plugin_isolation_options_validate_values() {
    for v in ["1", "on"] {
        let cfg = parse_config(&format!("option plugin_isolation '{v}'")).unwrap();
        assert!(cfg.plugin_isolation, "{v}");
    }
    assert!(parse_config("option plugin_isolation 'maybe'").is_err());
    assert!(parse_config("option dnsd_uid 'nope'").is_err());
    assert!(parse_config("option dnsd_uid '0'").is_err());
    assert!(parse_config("option dnsd_gid 'nope'").is_err());
    assert!(parse_config("option dnsd_gid '0'").is_err());
    let cfg = parse_config("option dnsd_uid '1001'\noption dnsd_gid '1002'").unwrap();
    assert_eq!((cfg.dnsd_uid, cfg.dnsd_gid), (1001, 1002));
}

#[test]
fn malformed_option_lines_are_ignored() {
    let cfg = parse_config("option\nonlykey 'x'\noption k 'v' extra\n   \t\n").unwrap();
    assert_eq!(cfg, DaemonConfig::default());
}

#[test]
fn bad_values_report_the_key() {
    for (line, key) in [
        ("option enabled 'maybe'", "enabled"),
        ("option log_level 'verbose'", "log_level"),
        ("option log_buffer_kb 'x'", "log_buffer_kb"),
        ("option log_buffer_kb '0'", "log_buffer_kb"),
        ("option log_buffer_kb '15'", "log_buffer_kb"), // ниже минимума
        ("option log_buffer_kb '17'", "log_buffer_kb"), // в диапазоне, но не степень двойки
        ("option log_buffer_kb '48'", "log_buffer_kb"), // не степень двойки
        ("option log_buffer_kb '257'", "log_buffer_kb"), // выше максимума
        ("option log_buffer_kb '512'", "log_buffer_kb"), // выше максимума (степень двойки)
        ("option log_buffer_kb '1025'", "log_buffer_kb"),
        (
            "option allow_unsigned_plugins 'maybe'",
            "allow_unsigned_plugins",
        ),
        ("option require_manifests 'maybe'", "require_manifests"),
        (
            "option require_manifest_signatures 'maybe'",
            "require_manifest_signatures",
        ),
        (
            "option require_index_signatures 'maybe'",
            "require_index_signatures",
        ),
        ("option allowed_uids 'x,1'", "allowed_uids"),
        ("option allowed_gids '-1'", "allowed_gids"),
        ("option max_cache_entries 'x'", "max_cache_entries"),
        ("option min_ttl 'x'", "min_ttl"),
        ("option max_inspect_packets 'x'", "max_inspect_packets"),
    ] {
        let err = parse_config(line).unwrap_err();
        let text = err.to_string();
        assert!(text.contains(key), "{text}");
        assert!(!text.is_empty());
    }
}

#[test]
fn oversized_config_is_rejected() {
    let big = "x".repeat(MAX_CONFIG_BYTES + 1);
    assert_eq!(
        parse_config(&big),
        Err(ConfigError::TooLarge(MAX_CONFIG_BYTES + 1))
    );
    let display = ConfigError::BadValue {
        key: "k",
        value: "v".into(),
    }
    .to_string();
    assert!(display.contains("k") && display.contains("v"));
    let e: Box<dyn std::error::Error> = Box::new(ConfigError::TooLarge(1));
    assert_eq!(e.to_string(), "конфиг слишком большой: 1 байт");
}
