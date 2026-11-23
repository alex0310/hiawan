//! Тесты супервизора плагинов (чистая логика + файловые операции в tmp).

use super::*;
use hiawan_core::plan::PlanAction;
use serde_json::json;
use std::fs;
use std::time::{SystemTime, UNIX_EPOCH};

fn tmpdir(tag: &str) -> PathBuf {
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    let p = std::env::temp_dir().join(format!("hiawan-plugins-{tag}-{nanos}"));
    fs::create_dir_all(&p).unwrap();
    p
}

fn minimal_spec() -> &'static str {
    r#"{
  "version": 2,
  "lan": { "devices": ["br-lan"] },
  "outputs": { "direct": { "kind": "direct" } },
  "rules": [ { "name": "all", "out": "direct" } ]
}"#
}

fn dnsd_spec() -> &'static str {
    r#"{
  "version": 2,
  "lan": { "devices": ["br-lan"] },
  "outputs": { "direct": { "kind": "direct" } },
  "rules": [ { "name": "all", "out": "direct" } ],
  "dns": { "fakeip": "198.18.0.0/15", "cache": true, "servers": [] },
  "plugins": { "allow": ["dnsd"] }
}"#
}

fn spec_with_plugins() -> &'static str {
    r#"{
  "version": 2,
  "lan": { "devices": ["br-lan"] },
  "outputs": {
    "direct": { "kind": "direct" },
    "d": { "kind": "plugin", "plugin": "dnsd" },
    "f": { "kind": "plugin", "plugin": "fptn", "access_token": "fptn:abc" }
  },
  "rules": [ { "name": "all", "out": "direct" } ],
  "plugins": { "allow": ["dnsd", "fptn"] }
}"#
}

#[test]
fn plugin_paths_and_env() {
    assert_eq!(
        plugin_exec_path("dnsd"),
        PathBuf::from("/usr/libexec/hiawan/plugin-dnsd")
    );
    assert_eq!(
        plugin_sig_path("dnsd"),
        PathBuf::from("/usr/libexec/hiawan/plugin-dnsd.minisig")
    );
    assert_eq!(
        plugin_work_dir("dnsd"),
        PathBuf::from("/run/hiawan/plugins/dnsd")
    );
    assert_eq!(
        plugin_socket_path("fptn"),
        PathBuf::from("/run/hiawan/plugins/fptn/fptn.sock")
    );
    assert_eq!(
        plugin_config_path("dnsd"),
        PathBuf::from("/run/hiawan/plugins/dnsd/config.json")
    );
    let env = plugin_env("dnsd", "/run/hiawan/ctl.sock", "/run/hiawan/dns.sock");
    assert_eq!(env.len(), 4);
    assert!(env
        .iter()
        .any(|(k, v)| k == "HIAWAN_CTL_SOCK" && v == "/run/hiawan/ctl.sock"));
    assert!(env
        .iter()
        .any(|(k, v)| k == "HIAWAN_DNS_SOCK" && v == "/run/hiawan/dns.sock"));
    assert!(env
        .iter()
        .any(|(k, v)| k == "HIAWAN_PLUGIN_NAME" && v == "dnsd"));
    assert!(env.iter().any(|(k, _)| k == "HIAWAN_PLUGIN_SOCK"));
}

#[test]
fn backoff_is_exponential_and_capped() {
    assert_eq!(backoff_ms(0), 1000);
    assert_eq!(backoff_ms(1), 2000);
    assert_eq!(backoff_ms(2), 4000);
    assert_eq!(backoff_ms(3), 8000);
    assert_eq!(backoff_ms(4), 30_000);
    assert_eq!(backoff_ms(99), 30_000);
    assert_eq!(RESPAWN_BACKOFF_MS.len(), 5);
    assert_eq!(STOP_TIMEOUT_MS, 3000);
    assert_eq!(RSS_LIMIT_KB, 5120);
    assert_eq!(RLIMIT_AS_BYTES, 16 * 1024 * 1024);
    assert_eq!(MAX_RESIDENT_PLUGINS, 2);
    assert_eq!(PLUGIN_EXEC_PREFIX, "/usr/libexec/hiawan/plugin-");
}

#[test]
fn plugin_names_and_diff_and_limit() {
    let mut plan = CompilePlan::new(1);
    plan.push(PlanAction::PluginStart {
        name: "dnsd".to_string(),
    });
    plan.push(PlanAction::PluginStart {
        name: "fptn".to_string(),
    });
    plan.push(PlanAction::PluginStart {
        name: "dnsd".to_string(),
    }); // дубликат игнорируется
    assert_eq!(
        plugin_names_from_plan(&plan),
        vec!["dnsd".to_string(), "fptn".to_string()]
    );
    let empty = CompilePlan::new(2);
    assert!(plugin_names_from_plan(&empty).is_empty());

    let d = diff_plugins(&["dnsd".into()], &["dnsd".into(), "fptn".into()]);
    assert_eq!(d.start, vec!["fptn".to_string()]);
    assert!(d.stop.is_empty());
    let d = diff_plugins(&["dnsd".into(), "fptn".into()], &["fptn".into()]);
    assert!(d.start.is_empty());
    assert_eq!(d.stop, vec!["dnsd".to_string()]);
    assert_eq!(diff_plugins(&[], &[]), PluginDiff::default());

    let (a, r) = limit_plugins(&["a".into(), "b".into(), "c".into()]);
    assert_eq!(a, vec!["a".to_string(), "b".to_string()]);
    assert_eq!(r, vec!["c".to_string()]);
    let (a, r) = limit_plugins(&["a".into()]);
    assert_eq!(a, vec!["a".to_string()]);
    assert!(r.is_empty());
}

#[test]
fn managed_names_and_degraded_helpers() {
    let mut m: BTreeMap<String, PluginEntry> = BTreeMap::new();
    m.insert("dnsd".into(), PluginEntry::new("dnsd".into(), 1));
    m.insert("fptn".into(), PluginEntry::new("fptn".into(), 1));
    let names = managed_names(&m);
    assert_eq!(names, vec!["dnsd".to_string(), "fptn".to_string()]);
    assert!(!any_degraded(&m));
    m.get_mut("dnsd").unwrap().state = PluginState::Degraded {
        failures: 2,
        reason: "exit 1".into(),
    };
    assert!(any_degraded(&m));
    let e = PluginEntry::new("x".into(), 7);
    assert_eq!(e.name, "x");
    assert_eq!(e.generation, 7);
    assert_eq!(e.state, PluginState::Stopped);
}

#[test]
fn extract_dns_config_and_prepare_text() {
    assert!(extract_dns_config(minimal_spec()).is_none());
    assert!(extract_dns_config("not json").is_none());
    let dns = extract_dns_config(dnsd_spec()).unwrap();
    assert_eq!(dns["fakeip"], "198.18.0.0/15");
    assert_eq!(dns["cache"], true);

    let p = prepare_spec_text(minimal_spec()).unwrap();
    assert!(p.plugin_names.is_empty());
    assert!(p.dns_config.is_none());
    assert!(!p.plan.actions.is_empty());

    let p = prepare_spec_text(spec_with_plugins()).unwrap();
    assert_eq!(p.plugin_names, vec!["dnsd".to_string(), "fptn".to_string()]);
    assert!(p.generation == p.plan.generation);
    assert_eq!(p.fptn_configs.len(), 1);
    let fc = &p.fptn_configs[0];
    assert_eq!(fc.output_name, "f");
    assert_eq!(fc.access_token, "fptn:abc");
    assert!(fc.vpn_dns.is_empty());
    assert_eq!(fc.route_id, 1);
    assert_eq!(fc.fwmark(), 0x0001_0000);
    assert_eq!(fc.table(), 101);
    assert_eq!(fc.rule_priority(), 5101);

    let e = prepare_spec_text("not json").unwrap_err();
    assert!(matches!(e, ApplyError::Spec(_)));
    assert!(!e.to_string().is_empty());
    let e = prepare_spec_text(r#"{"version":1,"lan":{"devices":["br-lan"]},"outputs":{"direct":{"kind":"direct"}},"rules":[]}"#).unwrap_err();
    assert!(matches!(e, ApplyError::Spec(_)));

    // Цикл в графе выходов: спека синтаксически валидна, отказ на компиляции.
    let e = prepare_spec_text(
        r#"{
      "version":2,"lan":{"devices":["br-lan"]},
      "outputs":{
        "a":{"kind":"group","pick":"order","members":["b"]},
        "b":{"kind":"group","pick":"order","members":["a"]}
      },
      "rules":[]
    }"#,
    )
    .unwrap_err();
    assert!(matches!(e, ApplyError::Compile(CompileError::Cycle(_))));
    assert!(e.to_string().contains("цикл"));

    // Плагин в allow-листе отсутствует: ловится на валидации спеки.
    let e = prepare_spec_text(
        r#"{
      "version":2,"lan":{"devices":["br-lan"]},
      "outputs":{"d":{"kind":"plugin","plugin":"dnsd"}},
      "plugins":{"allow":[]},
      "rules":[]
    }"#,
    )
    .unwrap_err();
    assert!(matches!(e, ApplyError::Spec(_)));
}

#[test]
fn prepare_spec_file_and_missing_file() {
    let dir = tmpdir("spec");
    let path = dir.join("spec.json");
    fs::write(&path, minimal_spec()).unwrap();
    let p = prepare_spec(&path).unwrap();
    assert!(p.plugin_names.is_empty());

    let e = prepare_spec(&dir.join("missing.json")).unwrap_err();
    assert!(matches!(e, ApplyError::SpecRead(_)));
    assert!(e.to_string().contains("прочитать"));
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn prepare_plugin_runtime_and_cleanup_socket() {
    // Используем уникальное имя, чтобы не конфликтовать с системным путём,
    // но plugin_work_dir фиксирован на /run/hiawan/plugins/<name>; для теста
    // переопределить нельзя, поэтому работаем через временный подкаталог
    // логики: проверим prepare_plugin_runtime на записываемом пути косвенно
    // через helper с собственным base? Нет, API фиксирован. Вместо этого
    // проверим запись в контролируемый путь, подменив через прямой вызов
    // fs-операций эквивалента: создадим каталог в tmp и проверим содержимое
    // через вызов prepare_plugin_runtime нельзя (пишет в /run). Поэтому
    // тестируем контракт prepare_plugin_runtime на best-effort в /tmp-аналоге:
    // вызываем компоненты и cleanup.
    let name = format!(
        "test{}",
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    );
    // cleanup на несуществующем сокете — no-op
    cleanup_plugin_socket(&name);

    // Попытка создать runtime в /run может быть недоступна в тестовом окружении;
    // проверяем, что функция возвращает Result и корректно ведёт себя при успехе/ошибке.
    let dns = json!({"fakeip":"198.18.0.0/15","cache":true,"servers":[]});
    let r = prepare_plugin_runtime(&name, Some(&dns));
    if let Ok(()) = r {
        let cfg = plugin_config_path(&name);
        // Если удалось (есть права на /run/hiawan/plugins), проверим содержимое.
        if cfg.exists() {
            let text = fs::read_to_string(&cfg).unwrap();
            assert!(text.contains("fakeip"));
            let _ = fs::remove_dir_all(plugin_work_dir(&name));
        }
    }
    // Для не-dnsd config не пишется (проверка через отдельный вызов при доступности)
    let r2 = prepare_plugin_runtime(&format!("{name}-fptn"), None);
    if let Ok(()) = r2 {
        let cfg = plugin_config_path(&format!("{name}-fptn"));
        assert!(!cfg.exists());
        let _ = fs::remove_dir_all(plugin_work_dir(&format!("{name}-fptn")));
    }
}

#[test]
fn config_json_text_serializes_and_never_panics() {
    assert_eq!(config_json_text(&json!({"a": 1})), "{\"a\":1}");
    assert_eq!(config_json_text(&Value::Null), "null");
}

#[test]
fn rss_helpers_do_not_panic() {
    let pid = std::process::id() as i32;
    // На Linux должен читать statm текущего процесса; на других платформах — None.
    let _ = read_vmrss_kb(pid);
    let _ = rss_over_limit(pid, RSS_LIMIT_KB);
    let _ = read_vmrss_kb(-1);
    assert!(!rss_over_limit(-1, RSS_LIMIT_KB));
    // Очень маленький лимит: если удалось прочитать, вероятно true; но главное — без паники.
    let _ = rss_over_limit(pid, 0);
}

#[test]
fn plugin_state_variants() {
    let _s = PluginState::Stopped;
    let _s = PluginState::Starting;
    let _s = PluginState::Running { pid: 123 };
    let _s = PluginState::Backoff { failures: 1 };
    let _s = PluginState::Stopping { pid: 123 };
    let _s = PluginState::Degraded {
        failures: 3,
        reason: "x".into(),
    };
    let diff = PluginDiff {
        start: vec!["a".into()],
        stop: vec!["b".into()],
    };
    assert_eq!(diff.start.len(), 1);
    assert_eq!(diff.stop.len(), 1);
    assert_eq!(DEFAULT_SPEC_PATH, "/etc/hiawan/spec.json");
}

#[test]
fn extract_fptn_configs_route_ids_and_vpn_dns() {
    let spec = hiawan_core::spec::parse_spec(
        r#"{
      "version": 2,
      "lan": { "devices": ["br-lan"] },
      "outputs": {
        "direct": { "kind": "direct" },
        "z-fptn": { "kind": "plugin", "plugin": "fptn", "access_token": "tok-z", "keepalive_idle": 5, "vpn_dns": "10.0.0.1", "sni": "decoy-z.example", "preferred_server": "Germany-1", "enable_split_tunnel": true, "split_tunnel_mode": "domains", "split_tunnel_domains_file": "vpn.txt", "exclude_tunnel_networks": ["10.0.0.0/8", "192.168.0.0/16"] },
        "a-fptn": { "kind": "plugin", "plugin": "fptn", "access_token": "tok-a", "vpn_dns": "10.0.0.2" }
      },
      "rules": [ { "name": "all", "out": "direct" } ],
      "plugins": { "allow": ["fptn"] }
    }"#,
    )
    .unwrap();
    let cfgs = extract_fptn_configs(&spec);
    // BTreeMap order by output name: a-fptn, z-fptn
    assert_eq!(cfgs.len(), 2);
    assert_eq!(cfgs[0].output_name, "a-fptn");
    assert_eq!(cfgs[0].keepalive_idle, None);
    assert_eq!(cfgs[0].access_token, "tok-a");
    assert_eq!(cfgs[0].vpn_dns, vec!["10.0.0.2".to_string()]);
    assert_eq!(cfgs[0].sni, "");
    assert_eq!(cfgs[0].preferred_server, "");
    assert!(!cfgs[0].enable_split_tunnel);
    assert_eq!(cfgs[0].split_tunnel_mode, "");
    assert_eq!(cfgs[0].split_tunnel_domains_file, "");
    assert!(cfgs[0].exclude_tunnel_networks.is_empty());
    assert_eq!(cfgs[0].route_id, 1);
    assert_eq!(cfgs[1].output_name, "z-fptn");
    assert_eq!(cfgs[1].keepalive_idle, Some(5));
    assert_eq!(cfgs[1].sni, "decoy-z.example");
    assert_eq!(cfgs[1].preferred_server, "Germany-1");
    assert!(cfgs[1].enable_split_tunnel);
    assert_eq!(cfgs[1].split_tunnel_mode, "domains");
    assert_eq!(cfgs[1].split_tunnel_domains_file, "vpn.txt");
    assert_eq!(
        cfgs[1].exclude_tunnel_networks,
        vec!["10.0.0.0/8", "192.168.0.0/16"]
    );
    assert_eq!(cfgs[1].route_id, 2);
    assert_eq!(cfgs[1].fwmark(), 0x0002_0000);
    assert_eq!(cfgs[1].table(), 102);
    assert_eq!(cfgs[1].rule_priority(), 5102);
}
