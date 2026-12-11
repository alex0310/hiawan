//! Тесты runtime-супервизора плагинов.
//! Большая часть логики проверяется через синтетическое состояние, чтобы
//! не зависеть от наличия реальных плагинов/подписей и не порождать
//! неконтролируемые процессы.

use super::*;
use crate::plugins::{backoff_ms, PluginState, STOP_TIMEOUT_MS};
use std::cell::RefCell;
use std::fs;
use std::path::PathBuf;
use std::time::{SystemTime, UNIX_EPOCH};

thread_local! {
    static LOG: RefCell<Vec<String>> = const { RefCell::new(Vec::new()) };
}

fn log(m: &str) {
    LOG.with(|v| v.borrow_mut().push(m.to_string()));
}

fn take_log() -> Vec<String> {
    LOG.with(|v| std::mem::take(&mut *v.borrow_mut()))
}

fn tmpdir(tag: &str) -> PathBuf {
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    let p = std::env::temp_dir().join(format!("hiawan-sup-{tag}-{nanos}"));
    fs::create_dir_all(&p).unwrap();
    p
}

fn cfg(spec_path: &str, allow_unsigned: bool) -> SupervisorConfig {
    SupervisorConfig {
        spec_path: spec_path.to_string(),
        ctl_socket: "/run/hiawan/ctl.sock".to_string(),
        dns_socket: "/run/hiawan/dns.sock".to_string(),
        allow_unsigned_plugins: allow_unsigned,
        require_manifests: false,
        require_manifest_signatures: false,
        require_index_signatures: false,
        index_path: "/etc/hiawan/index.json".to_string(),
        index_sig_path: "/etc/hiawan/index.json.sig".to_string(),
        plugin_base_dir: "/usr/libexec/hiawan".to_string(),
        isolation: crate::plugin_isolation::IsolationConfig::default(),
    }
}

fn minimal_spec() -> &'static str {
    r#"{
  "version": 2,
  "lan": { "devices": ["br-lan"] },
  "outputs": { "direct": { "kind": "direct" } },
  "rules": [ { "name": "all", "out": "direct" } ]
}"#
}

fn plugin_spec() -> &'static str {
    r#"{
  "version": 2,
  "lan": { "devices": ["br-lan"] },
  "outputs": {
    "direct": { "kind": "direct" },
    "d": { "kind": "plugin", "plugin": "dnsd" }
  },
  "rules": [ { "name": "all", "out": "direct" } ],
  "plugins": { "allow": ["dnsd"] }
}"#
}

fn three_plugin_spec() -> &'static str {
    r#"{
  "version": 2,
  "lan": { "devices": ["br-lan"] },
  "outputs": {
    "direct": { "kind": "direct" },
    "d": { "kind": "plugin", "plugin": "dnsd" },
    "f": { "kind": "plugin", "plugin": "fptn", "access_token": "fptn:abc" },
    "x": { "kind": "plugin", "plugin": "extra" }
  },
  "rules": [ { "name": "all", "out": "direct" } ],
  "plugins": { "allow": ["dnsd", "fptn", "extra"] }
}"#
}

fn awg_spec() -> String {
    r#"{
  "version":2,"lan":{"devices":["br-lan"]},
  "outputs":{
    "direct":{"kind":"direct"},
    "awg":{
      "kind":"plugin","plugin":"awg","iface":"awg0","driver":"amneziawg",
      "private_key":"yAnz5TF+lXXJte14tji3zlMNq+hd2rYUIgJBgB3fBmk=",
      "peer_public_key":"gI6EdUSYvn8ugXOt8QQD6Yc+JyiZxIhp3GInSWRfWGE=",
      "endpoint":"example.org:51820","address":["10.7.0.2/32"],
      "allowed_ips":["0.0.0.0/0"],"dns":["1.1.1.1"],"mtu":1280
    }
  },
  "rules":[{"name":"all","out":"direct"}],
  "plugins":{"allow":["awg"]}
}"#
    .to_string()
}

#[test]
fn apply_awg_never_occupies_resident_slot() {
    let mut s = PluginSupervisor::new();
    let dir = tmpdir("awg-apply");
    let path = dir.join("spec.json");
    fs::write(&path, awg_spec()).unwrap();
    let c = cfg(path.to_str().unwrap(), true);
    let _ = take_log();
    let out = s.apply_spec_path(&c, 1000, &mut log);
    assert!(out.ok, "{}", out.message);
    assert!(!out.degraded);
    assert!(s.last_awg_config.is_some());
    assert!(!s.plugins.contains_key("awg"));
    // Повторное применение той же спеки не запускает one-shot повторно.
    let out2 = s.apply_spec_path(&c, 2000, &mut log);
    assert!(out2.ok);
    assert!(!s.plugins.contains_key("awg"));
    let _ = fs::remove_dir_all(dir);
}

#[test]
fn removing_awg_output_cleans_up_routing_state() {
    let mut s = PluginSupervisor::new();
    let dir = tmpdir("awg-down-apply");
    let path = dir.join("spec.json");
    fs::write(&path, awg_spec()).unwrap();
    let c = cfg(path.to_str().unwrap(), true);
    let _ = take_log();
    assert!(s.apply_spec_path(&c, 1000, &mut log).ok);
    assert!(s.last_awg_config.is_some());
    // Удаление awg-output должно пройти по ветке down без паники/ошибки apply.
    fs::write(&path, minimal_spec()).unwrap();
    let out = s.apply_spec_path(&c, 2000, &mut log);
    assert!(out.ok, "{}", out.message);
    assert!(s.last_awg_config.is_none());
    let _ = fs::remove_dir_all(dir);
}

#[test]
fn runtime_plugin_new_and_supervisor_new() {
    let rp = RuntimePlugin::new("dnsd".into(), 7);
    assert_eq!(rp.entry.name, "dnsd");
    assert_eq!(rp.entry.generation, 7);
    assert_eq!(rp.entry.state, PluginState::Stopped);
    assert_eq!(rp.pid, None);
    assert_eq!(rp.failures, 0);
    assert_eq!(rp.deadline_ms, None);
    assert!(rp.want_running);

    let s = PluginSupervisor::new();
    assert!(s.plugins.is_empty());
    assert_eq!(s.generation, None);
    assert!(!s.degraded);
    assert!(s.last_dns_config.is_none());
    let s2 = PluginSupervisor::default();
    assert!(s2.plugins.is_empty());
    assert!(!s2.status_degraded());
    assert!(!s2.has_live_children());
    assert_eq!(s2.next_deadline_ms(), None);
}

#[test]
fn status_degraded_and_next_deadline() {
    let mut s = PluginSupervisor::new();
    // Флаг сам по себе не делает статус деградированным: он выводится из состояний.
    s.degraded = true;
    assert!(!s.status_degraded());
    s.degraded = false;
    assert!(!s.status_degraded());

    let mut p = RuntimePlugin::new("a".into(), 1);
    p.entry.state = PluginState::Backoff { failures: 1 };
    p.deadline_ms = Some(5000);
    s.plugins.insert("a".into(), p);
    assert!(s.status_degraded());
    assert_eq!(s.next_deadline_ms(), Some(5000));

    let mut p2 = RuntimePlugin::new("b".into(), 1);
    p2.entry.state = PluginState::Running { pid: 123 };
    p2.pid = Some(123);
    p2.deadline_ms = Some(3000);
    s.plugins.insert("b".into(), p2);
    assert!(s.has_live_children());
    assert_eq!(s.next_deadline_ms(), Some(3000));
}

#[test]
fn apply_spec_path_missing_is_idle() {
    let mut s = PluginSupervisor::new();
    let dir = tmpdir("missing");
    let c = cfg(dir.join("nope.json").to_str().unwrap(), true);
    let _ = take_log();
    let out = s.apply_spec_path(&c, 1000, &mut log);
    assert!(out.ok);
    assert_eq!(out.generation, None);
    assert!(!out.degraded);
    assert_eq!(out.message, "spec missing: idle");
    assert!(s.plugins.is_empty());
    let logs = take_log();
    assert!(logs.iter().any(|l| l.contains("холостой")));
    let _ = fs::remove_dir_all(dir);
}

#[test]
fn apply_spec_path_invalid_keeps_state() {
    let mut s = PluginSupervisor::new();
    s.generation = Some(5);
    let dir = tmpdir("bad");
    let path = dir.join("spec.json");
    fs::write(&path, "not json").unwrap();
    let c = cfg(path.to_str().unwrap(), true);
    let _ = take_log();
    let out = s.apply_spec_path(&c, 1000, &mut log);
    assert!(!out.ok);
    assert_eq!(out.generation, Some(5)); // прежнее состояние сохранено
    let logs = take_log();
    assert!(logs.iter().any(|l| l.contains("ошибка спеки")));
    let _ = fs::remove_dir_all(dir);
}

#[test]
fn apply_spec_path_valid_no_plugins() {
    let mut s = PluginSupervisor::new();
    let dir = tmpdir("ok");
    let path = dir.join("spec.json");
    fs::write(&path, minimal_spec()).unwrap();
    let c = cfg(path.to_str().unwrap(), true);
    let _ = take_log();
    let out = s.apply_spec_path(&c, 1000, &mut log);
    assert!(out.ok);
    assert!(out.generation.is_some());
    assert!(!out.degraded);
    assert!(s.plugins.is_empty());
    let _ = fs::remove_dir_all(dir);
}

#[test]
fn apply_prepared_stops_removed_plugin() {
    let mut s = PluginSupervisor::new();
    // Синтетически добавим "лишний" плагин без pid.
    let mut p = RuntimePlugin::new("old".into(), 1);
    p.pid = None;
    p.entry.state = PluginState::Stopped;
    p.want_running = true;
    s.plugins.insert("old".into(), p);
    let c = cfg("/nope", true);
    let _ = take_log();
    let out = s.apply_prepared(&c, None, 1000, &mut log);
    assert!(out.ok);
    assert_eq!(out.generation, None);
    // Плагин, ушедший из плана и остановленный, должен быть удалён.
    assert!(!s.plugins.contains_key("old"));
}

#[test]
fn apply_rejects_spec_without_manifests_when_required() {
    let mut s = PluginSupervisor::new();
    let dir = tmpdir("manifest-apply");
    let path = dir.join("spec.json");
    fs::write(&path, plugin_spec()).unwrap();
    let mut c = cfg(path.to_str().unwrap(), true);
    c.require_manifests = true;
    let _ = take_log();
    let out = s.apply_spec_path(&c, 1000, &mut log);
    assert!(!out.ok);
    assert!(out.message.contains("manifest"), "{}", out.message);
    assert!(s.plugins.is_empty());
    assert!(s.last_dns_config.is_none());
    let logs = take_log();
    assert!(logs.iter().any(|l| l.contains("манифест")), "{logs:?}");
    let _ = fs::remove_dir_all(dir);
}

#[test]
fn apply_rejects_over_limit() {
    let mut s = PluginSupervisor::new();
    let dir = tmpdir("limit");
    let path = dir.join("spec.json");
    fs::write(&path, three_plugin_spec()).unwrap();
    let c = cfg(path.to_str().unwrap(), false); // unsigned запрещён -> не дойдём до spawn
    let _ = take_log();
    let out = s.apply_spec_path(&c, 1000, &mut log);
    assert!(out.ok);
    assert!(out.degraded);
    assert_eq!(out.message, "applied (degraded)");
    // Ровно один плагин отклонён по лимиту слотов, остальные приняты (и уйдут в backoff из-за отсутствия подписи).
    let rejected: Vec<_> = s
        .plugins
        .iter()
        .filter(|(_, p)| {
            matches!(p.entry.state, PluginState::Degraded { failures: 0, ref reason } if reason == "slot limit")
        })
        .map(|(n, _)| n.as_str())
        .collect();
    assert_eq!(
        rejected.len(),
        1,
        "plugins={:?}",
        s.plugins.keys().collect::<Vec<_>>()
    );
    let not_rejected: Vec<_> = s
        .plugins
        .iter()
        .filter(|(n, _)| !rejected.contains(&n.as_str()))
        .map(|(n, _)| n.as_str().to_string())
        .collect();
    assert_eq!(not_rejected.len(), 2);
    let logs = take_log();
    assert!(logs.iter().any(|l| l.contains("лимит")));
    let _ = fs::remove_dir_all(dir);
}

#[test]
fn try_start_unsigned_forbidden_goes_backoff() {
    let mut s = PluginSupervisor::new();
    s.plugins
        .insert("nosig".into(), RuntimePlugin::new("nosig".into(), 1));
    let c = cfg("/nope", false);
    let _ = take_log();
    s.try_start("nosig", &c, None, 1000, &mut log);
    let p = &s.plugins["nosig"];
    assert!(matches!(
        p.entry.state,
        PluginState::Backoff { failures: 1 }
    ));
    assert_eq!(p.deadline_ms, Some(1000 + backoff_ms(0)));
    let logs = take_log();
    assert!(logs.iter().any(|l| l.contains("unsigned запрещён")));
    assert!(s.status_degraded());
}

#[test]
fn try_start_requires_manifest_when_enabled() {
    let mut s = PluginSupervisor::new();
    s.plugins
        .insert("nosig".into(), RuntimePlugin::new("nosig".into(), 1));
    let mut c = cfg("/nope", true);
    c.require_manifests = true;
    let _ = take_log();
    s.try_start("nosig", &c, None, 1000, &mut log);
    let p = &s.plugins["nosig"];
    assert!(matches!(
        p.entry.state,
        PluginState::Backoff { failures: 1 }
    ));
    assert_eq!(p.deadline_ms, Some(1000 + backoff_ms(0)));
    let logs = take_log();
    assert!(logs.iter().any(|l| l.contains("manifest")), "{logs:?}");
    assert!(s.status_degraded());
}

#[test]
fn try_start_requires_signed_index_when_enabled() {
    let mut s = PluginSupervisor::new();
    s.plugins
        .insert("idx".into(), RuntimePlugin::new("idx".into(), 1));
    let mut c = cfg("/nope", true);
    c.require_index_signatures = true;
    let _ = take_log();
    s.try_start("idx", &c, None, 1000, &mut log);
    assert!(matches!(
        s.plugins["idx"].entry.state,
        PluginState::Backoff { failures: 1 }
    ));
    let logs = take_log();
    assert!(
        logs.iter()
            .any(|l| l.contains("нет подписанного index.json")),
        "{logs:?}"
    );
    assert!(s.signature_failures >= 1);
}

#[test]
fn try_start_runtime_dir_error_goes_backoff() {
    let mut s = PluginSupervisor::new();
    // NUL в имени делает путь runtime заведомо невалидным без записи в /run.
    let name = "p4\0runtime-error";
    s.plugins
        .insert(name.into(), RuntimePlugin::new(name.into(), 1));
    let c = cfg("/nope", true);
    let _ = take_log();
    s.try_start(name, &c, None, 1000, &mut log);
    assert!(matches!(
        s.plugins[name].entry.state,
        PluginState::Backoff { failures: 1 }
    ));
    let logs = take_log();
    assert!(logs.iter().any(|l| l.contains("runtime dir")), "{logs:?}");
}

#[test]
fn try_start_unknown_plugin_is_noop() {
    let mut s = PluginSupervisor::new();
    let c = cfg("/nope", true);
    let _ = take_log();
    s.try_start("missing", &c, None, 1000, &mut log);
    let logs = take_log();
    assert!(logs.is_empty());
}

#[test]
fn try_start_not_wanted_is_noop() {
    let mut s = PluginSupervisor::new();
    let mut rp = RuntimePlugin::new("x".into(), 1);
    rp.want_running = false;
    s.plugins.insert("x".into(), rp);
    let c = cfg("/nope", false);
    let _ = take_log();
    s.try_start("x", &c, None, 1000, &mut log);
    assert_eq!(s.plugins["x"].entry.state, PluginState::Stopped);
    let logs = take_log();
    assert!(logs.is_empty());
}

#[test]
fn request_stop_without_pid_cleans() {
    let mut s = PluginSupervisor::new();
    let mut p = RuntimePlugin::new("x".into(), 1);
    p.pid = None;
    s.plugins.insert("x".into(), p);
    let _ = take_log();
    s.request_stop("x", 1000, false, &mut log);
    assert_eq!(s.plugins["x"].entry.state, PluginState::Stopped);
    assert_eq!(s.plugins["x"].deadline_ms, None);
    assert!(!s.plugins["x"].want_running);
    // Несуществующий плагин — no-op.
    s.request_stop("nope", 1000, false, &mut log);
}

#[test]
fn request_stop_with_pid_sets_stopping() {
    let mut s = PluginSupervisor::new();
    let mut p = RuntimePlugin::new("x".into(), 1);
    p.pid = Some(999_999); // несуществующий pid, kill вернёт ошибку, но состояние выставится
    p.entry.state = PluginState::Running { pid: 999_999 };
    s.plugins.insert("x".into(), p);
    let _ = take_log();
    s.request_stop("x", 1000, true, &mut log);
    let p = &s.plugins["x"];
    assert!(matches!(
        p.entry.state,
        PluginState::Stopping { pid: 999_999 }
    ));
    assert!(p.want_running);
    assert_eq!(p.deadline_ms, Some(1000 + STOP_TIMEOUT_MS));
    let logs = take_log();
    assert!(logs.iter().any(|l| l.contains("SIGTERM")));
}

#[path = "tests_index.rs"]
mod tests_index;

#[path = "tests_more.rs"]
mod tests_more;

#[test]
fn box_fd_helpers_are_safe_without_plugin() {
    let mut sup = PluginSupervisor::default();
    assert_eq!(sup.box_fd(), None);
    let mut logs = Vec::new();
    sup.handle_box_fd(&mut |m| logs.push(m.to_string()));
}

#[test]
fn try_start_box_finds_profile_in_memory() {
    use crate::plugins::BoxPluginConfig;
    let mut s = PluginSupervisor::default();
    s.last_box_configs.push(BoxPluginConfig {
        output_name: "box".into(),
        profile_json: r#"{"outbound_kind":"socks5"}"#.into(),
        route_id: 1,
    });
    s.plugins
        .insert("box".into(), RuntimePlugin::new("box".into(), 1));
    let c = cfg("/no/such/spec.json", true);
    s.try_start("box", &c, None, 1000, &mut |_| {});
}

#[path = "fd_glue_tests.rs"]
mod fd_glue_tests;
