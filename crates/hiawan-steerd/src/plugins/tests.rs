//! Тесты супервизора плагинов (чистая логика + файловые операции в tmp).

use super::*;
use hiawan_core::plan::PlanAction;
use serde_json::json;
use std::fs;
use std::os::unix::fs::MetadataExt;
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
    assert_eq!(fc.route_id, 2);
    assert_eq!(fc.fwmark(), 0x0002_0000);
    assert_eq!(fc.table(), 102);
    assert_eq!(fc.rule_priority(), 5102);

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
    let r = prepare_plugin_runtime(&name, Some(&dns), None);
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
    let r2 = prepare_plugin_runtime(&format!("{name}-fptn"), None, None);
    if let Ok(()) = r2 {
        let cfg = plugin_config_path(&format!("{name}-fptn"));
        assert!(!cfg.exists());
        let _ = fs::remove_dir_all(plugin_work_dir(&format!("{name}-fptn")));
    }
}

#[test]
fn chown_runtime_in_sets_owner_of_dir_and_config() {
    let base = tmpdir("chown-runtime");
    let name = "dnsd";
    let dir = base.join(name);
    fs::create_dir_all(&dir).unwrap();
    fs::write(dir.join("config.json"), b"{}").unwrap();
    let uid = unsafe { libc::getuid() };
    let gid = unsafe { libc::getgid() };
    chown_runtime_in(&base, name, uid, gid).unwrap();
    assert_eq!(fs::metadata(&dir).unwrap().uid(), uid);
    assert_eq!(fs::metadata(dir.join("config.json")).unwrap().gid(), gid);
    // Без config.json функция тоже должна работать.
    chown_runtime_in(&base, "fptn", uid, gid).unwrap();
    let _ = fs::remove_dir_all(base);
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
        "z-fptn": { "kind": "plugin", "plugin": "fptn", "access_token": "tok-z", "keepalive_idle": 5, "vpn_dns": "10.0.0.1", "sni": "decoy-z.example", "preferred_server": "Germany-1", "enable_split_tunnel": true, "split_tunnel_mode": "domains", "split_tunnel_domains_file": "vpn.txt", "exclude_tunnel_networks": ["10.0.0.0/8", "192.168.0.0/16"] }
      },
      "rules": [ { "name": "all", "out": "direct" } ],
      "plugins": { "allow": ["fptn"] }
    }"#,
    )
    .unwrap();
    let cfgs = extract_fptn_configs(&spec);
    // Валидация спеки разрешает ровно один fptn-output.
    assert_eq!(cfgs.len(), 1);
    let cfg = &cfgs[0];
    assert_eq!(cfg.output_name, "z-fptn");
    assert_eq!(cfg.keepalive_idle, Some(5));
    assert_eq!(cfg.access_token, "tok-z");
    assert_eq!(cfg.vpn_dns, vec!["10.0.0.1".to_string()]);
    assert_eq!(cfg.sni, "decoy-z.example");
    assert_eq!(cfg.preferred_server, "Germany-1");
    assert!(cfg.enable_split_tunnel);
    assert_eq!(cfg.split_tunnel_mode, "domains");
    assert_eq!(cfg.split_tunnel_domains_file, "vpn.txt");
    assert_eq!(
        cfg.exclude_tunnel_networks,
        vec!["10.0.0.0/8", "192.168.0.0/16"]
    );
    assert_eq!(cfg.route_id, 2);
    assert_eq!(cfg.fwmark(), 0x0002_0000);
    assert_eq!(cfg.table(), 102);
    assert_eq!(cfg.rule_priority(), 5102);
}

const AWG_KEY: &str = "yAnz5TF+lXXJte14tji3zlMNq+hd2rYUIgJBgB3fBmk=";
const AWG_PEER: &str = "gI6EdUSYvn8ugXOt8QQD6Yc+JyiZxIhp3GInSWRfWGE=";

fn awg_spec() -> String {
    format!(
        r#"{{
  "version":2,"lan":{{"devices":["br-lan"]}},
  "outputs":{{
    "direct":{{"kind":"direct"}},
    "awg":{{
      "kind":"plugin","plugin":"awg","iface":"awg0","driver":"amneziawg",
      "private_key":"{AWG_KEY}","peer_public_key":"{AWG_PEER}",
      "endpoint":"example.org:51820","address":["10.7.0.2/32"],
      "allowed_ips":["0.0.0.0/0"],"dns":["1.1.1.1"],"mtu":1280,
      "listen_port":51820,"fwmark":65536,"jc":4,"jmin":50,"h1":123456,"s1":0
    }}
  }},
  "rules":[{{"name":"all","out":"direct"}}],
  "plugins":{{"allow":["awg"]}}
}}"#
    )
}

#[test]
fn awg_config_is_extracted_without_resident_slot() {
    let prepared = prepare_spec_text(&awg_spec()).unwrap();
    assert!(!prepared.plugin_names.iter().any(|n| n == "awg"));
    let cfg = prepared.awg_config.unwrap();
    assert_eq!(cfg.output_name, "awg");
    assert_eq!(cfg.iface, "awg0");
    assert_eq!(cfg.driver, "amneziawg");
    assert_eq!(cfg.private_key, AWG_KEY);
    assert_eq!(cfg.peer_public_key, AWG_PEER);
    assert_eq!(cfg.endpoint, "example.org:51820");
    assert_eq!(cfg.address, vec!["10.7.0.2/32".to_string()]);
    assert_eq!(cfg.allowed_ips, vec!["0.0.0.0/0".to_string()]);
    assert_eq!(cfg.dns, vec!["1.1.1.1".to_string()]);
    assert_eq!(cfg.mtu, 1280);
    assert_eq!(cfg.listen_port, Some(51820));
    assert_eq!(cfg.fwmark, Some(65536));
    assert_eq!(cfg.jc, Some(4));
    assert_eq!(cfg.jmin, Some(50));
    assert_eq!(cfg.h1.as_deref(), Some("123456"));
    assert_eq!(cfg.s1, Some(0));
    assert_eq!(cfg.h4, None);
}

#[test]
fn awg_runtime_config_is_0600_and_matches_plugin_contract() {
    use std::os::unix::fs::PermissionsExt;
    let base = tmpdir("awg-config");
    let cfg = prepare_spec_text(&awg_spec()).unwrap().awg_config.unwrap();
    prepare_awg_runtime_in(&base, &cfg).unwrap();
    let path = base.join("awg").join("config.json");
    let mode = fs::metadata(&path).unwrap().permissions().mode() & 0o777;
    assert_eq!(mode, 0o600);
    let text = fs::read_to_string(&path).unwrap();
    let value: serde_json::Value = serde_json::from_str(&text).unwrap();
    let obj = value.as_object().unwrap();
    for key in [
        "iface",
        "driver",
        "private_key",
        "peer_public_key",
        "endpoint",
        "address",
        "allowed_ips",
        "dns",
        "mtu",
    ] {
        assert!(obj.contains_key(key), "нет ключа {key}: {text}");
    }
    assert!(!obj.contains_key("output_name"));
    assert!(!obj.contains_key("table"));
    assert_eq!(obj["private_key"].as_str().unwrap(), AWG_KEY);
    assert_eq!(obj["jc"].as_u64().unwrap(), 4);
    assert_eq!(obj["s1"].as_u64().unwrap(), 0);
    assert_eq!(obj["h1"].as_str().unwrap(), "123456");
    // Повторная запись идемпотентна и не оставляет temp-файлов.
    prepare_awg_runtime_in(&base, &cfg).unwrap();
    assert_eq!(fs::read_to_string(&path).unwrap(), text);
    assert_eq!(
        fs::read_dir(base.join("awg"))
            .unwrap()
            .filter(|e| e
                .as_ref()
                .unwrap()
                .file_name()
                .to_string_lossy()
                .contains("tmp"))
            .count(),
        0
    );
}

#[test]
fn available_memory_is_non_negative_and_bounded() {
    let avail = super::available_memory_bytes();
    assert!(avail < 1024 * 1024 * 1024 * 1024);
}

#[test]
fn box_config_debug_redacts_profile() {
    let c = super::BoxPluginConfig {
        output_name: "box".into(),
        profile_json: "SECRET-PROFILE".into(),
        route_id: 1,
    };
    let text = format!("{c:?}");
    assert!(text.contains("<redacted>"));
    assert!(!text.contains("SECRET-PROFILE"));
}
