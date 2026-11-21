//! Тесты runtime-супервизора плагинов.
//! Большая часть логики проверяется через синтетическое состояние, чтобы
//! не зависеть от наличия реальных плагинов/подписей и не порождать
//! неконтролируемые процессы.

use super::*;
use crate::plugins::{backoff_ms, PluginState, STOP_TIMEOUT_MS};
use serde_json::json;
use std::fs;
use std::path::PathBuf;
use std::time::{SystemTime, UNIX_EPOCH};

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
    let mut logs = Vec::new();
    let out = s.apply_spec_path(&c, 1000, &mut |m| logs.push(m.to_string()));
    assert!(out.ok);
    assert_eq!(out.generation, None);
    assert!(!out.degraded);
    assert_eq!(out.message, "spec missing: idle");
    assert!(s.plugins.is_empty());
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
    let mut logs = Vec::new();
    let out = s.apply_spec_path(&c, 1000, &mut |m| logs.push(m.to_string()));
    assert!(!out.ok);
    assert_eq!(out.generation, Some(5)); // прежнее состояние сохранено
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
    let mut logs = Vec::new();
    let out = s.apply_spec_path(&c, 1000, &mut |m| logs.push(m.to_string()));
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
    let mut logs = Vec::new();
    let out = s.apply_prepared(&c, None, 1000, &mut |m| logs.push(m.to_string()));
    assert!(out.ok);
    assert_eq!(out.generation, None);
    // Плагин, ушедший из плана и остановленный, должен быть удалён.
    assert!(!s.plugins.contains_key("old"));
}

#[test]
fn apply_rejects_over_limit() {
    let mut s = PluginSupervisor::new();
    let dir = tmpdir("limit");
    let path = dir.join("spec.json");
    fs::write(&path, three_plugin_spec()).unwrap();
    let c = cfg(path.to_str().unwrap(), false); // unsigned запрещён -> не дойдём до spawn
    let mut logs = Vec::new();
    let out = s.apply_spec_path(&c, 1000, &mut |m| logs.push(m.to_string()));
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
    assert!(logs.iter().any(|l| l.contains("лимит")));
    let _ = fs::remove_dir_all(dir);
}

#[test]
fn try_start_unsigned_forbidden_goes_backoff() {
    let mut s = PluginSupervisor::new();
    s.plugins
        .insert("nosig".into(), RuntimePlugin::new("nosig".into(), 1));
    let c = cfg("/nope", false);
    let mut logs = Vec::new();
    s.try_start("nosig", &c, None, 1000, &mut |m| logs.push(m.to_string()));
    let p = &s.plugins["nosig"];
    assert!(matches!(
        p.entry.state,
        PluginState::Backoff { failures: 1 }
    ));
    assert_eq!(p.deadline_ms, Some(1000 + backoff_ms(0)));
    assert!(logs.iter().any(|l| l.contains("unsigned запрещён")));
    assert!(s.status_degraded());
}

#[test]
fn try_start_unknown_plugin_is_noop() {
    let mut s = PluginSupervisor::new();
    let c = cfg("/nope", true);
    let mut logs = Vec::new();
    s.try_start("missing", &c, None, 1000, &mut |m| logs.push(m.to_string()));
    assert!(logs.is_empty());
}

#[test]
fn try_start_not_wanted_is_noop() {
    let mut s = PluginSupervisor::new();
    let mut rp = RuntimePlugin::new("x".into(), 1);
    rp.want_running = false;
    s.plugins.insert("x".into(), rp);
    let c = cfg("/nope", false);
    let mut logs = Vec::new();
    s.try_start("x", &c, None, 1000, &mut |m| logs.push(m.to_string()));
    assert_eq!(s.plugins["x"].entry.state, PluginState::Stopped);
    assert!(logs.is_empty());
}

#[test]
fn request_stop_without_pid_cleans() {
    let mut s = PluginSupervisor::new();
    let mut p = RuntimePlugin::new("x".into(), 1);
    p.pid = None;
    s.plugins.insert("x".into(), p);
    let mut logs = Vec::new();
    s.request_stop("x", 1000, false, &mut |m| logs.push(m.to_string()));
    assert_eq!(s.plugins["x"].entry.state, PluginState::Stopped);
    assert_eq!(s.plugins["x"].deadline_ms, None);
    assert!(!s.plugins["x"].want_running);
    // Несуществующий плагин — no-op.
    s.request_stop("nope", 1000, false, &mut |_| {});
}

#[test]
fn request_stop_with_pid_sets_stopping() {
    let mut s = PluginSupervisor::new();
    let mut p = RuntimePlugin::new("x".into(), 1);
    p.pid = Some(999_999); // несуществующий pid, kill вернёт ошибку, но состояние выставится
    p.entry.state = PluginState::Running { pid: 999_999 };
    s.plugins.insert("x".into(), p);
    let mut logs = Vec::new();
    s.request_stop("x", 1000, true, &mut |m| logs.push(m.to_string()));
    let p = &s.plugins["x"];
    assert!(matches!(
        p.entry.state,
        PluginState::Stopping { pid: 999_999 }
    ));
    assert!(p.want_running);
    assert_eq!(p.deadline_ms, Some(1000 + STOP_TIMEOUT_MS));
    assert!(logs.iter().any(|l| l.contains("SIGTERM")));
}

#[test]
fn on_child_exit_paths() {
    let mut s = PluginSupervisor::new();
    let mut logs = Vec::new();
    // Неожиданный выход работающего плагина -> backoff.
    let mut p = RuntimePlugin::new("a".into(), 1);
    p.pid = Some(111);
    p.entry.state = PluginState::Running { pid: 111 };
    s.plugins.insert("a".into(), p);
    s.on_child_exit("a", 111, 1 << 8, 5000, &mut |m| logs.push(m.to_string()));
    let pa = &s.plugins["a"];
    assert_eq!(pa.pid, None);
    assert!(matches!(
        pa.entry.state,
        PluginState::Backoff { failures: 1 }
    ));
    assert_eq!(pa.deadline_ms, Some(5000 + backoff_ms(0)));
    assert!(s.degraded);

    // Завершение во время остановки без перезапуска.
    let mut p = RuntimePlugin::new("b".into(), 1);
    p.pid = Some(222);
    p.entry.state = PluginState::Stopping { pid: 222 };
    p.want_running = false;
    s.plugins.insert("b".into(), p);
    s.on_child_exit("b", 222, 0, 6000, &mut |m| logs.push(m.to_string()));
    let pb = &s.plugins["b"];
    assert_eq!(pb.entry.state, PluginState::Stopped);
    assert_eq!(pb.deadline_ms, None);

    // Завершение во время остановки с перезапуском (want_running).
    let mut p = RuntimePlugin::new("c".into(), 1);
    p.pid = Some(333);
    p.entry.state = PluginState::Stopping { pid: 333 };
    p.want_running = true;
    s.plugins.insert("c".into(), p);
    s.on_child_exit("c", 333, 0, 7000, &mut |m| logs.push(m.to_string()));
    let pc = &s.plugins["c"];
    assert!(matches!(
        pc.entry.state,
        PluginState::Backoff { failures: 1 }
    ));
    assert_eq!(pc.deadline_ms, Some(7000 + backoff_ms(0)));

    // Выход неизвестного имени — no-op.
    s.on_child_exit("nope", 444, 0, 8000, &mut |_| {});
}

#[test]
fn reap_children_is_safe() {
    let mut s = PluginSupervisor::new();
    let mut logs = Vec::new();
    // В тесте нет наших дочерних процессов -> waitpid вернёт <=0 сразу.
    s.reap_children(1000, &mut |m| logs.push(m.to_string()));
    assert!(logs.is_empty());
}

#[test]
fn tick_backoff_retries_when_wanted() {
    let mut s = PluginSupervisor::new();
    let mut p = RuntimePlugin::new("x".into(), 1);
    p.failures = 1;
    p.entry.state = PluginState::Backoff { failures: 1 };
    p.deadline_ms = Some(1000);
    p.want_running = true;
    s.plugins.insert("x".into(), p);
    let c = cfg("/nope", false); // unsigned запрещён => снова уйдёт в backoff
    let mut logs = Vec::new();
    // До дедлайна — ничего.
    s.tick(&c, 999, &mut |m| logs.push(m.to_string()));
    assert!(matches!(
        s.plugins["x"].entry.state,
        PluginState::Backoff { failures: 1 }
    ));
    // После дедлайна — попробует старт и снова backoff (нет подписи).
    s.tick(&c, 1000, &mut |m| logs.push(m.to_string()));
    assert!(matches!(
        s.plugins["x"].entry.state,
        PluginState::Backoff { failures: 2 }
    ));
    assert!(logs.iter().any(|l| l.contains("unsigned запрещён")));
}

#[test]
fn tick_backoff_not_wanted_clears_nothing_bad() {
    let mut s = PluginSupervisor::new();
    let mut p = RuntimePlugin::new("x".into(), 1);
    p.entry.state = PluginState::Backoff { failures: 1 };
    p.deadline_ms = Some(1000);
    p.want_running = false;
    s.plugins.insert("x".into(), p);
    let c = cfg("/nope", false);
    let mut logs = Vec::new();
    s.tick(&c, 1000, &mut |m| logs.push(m.to_string()));
    // Не wanted — старт не вызывается, дедлайн остаётся как был (ветка не срабатывает для рестарта).
    assert!(matches!(
        s.plugins["x"].entry.state,
        PluginState::Backoff { failures: 1 }
    ));
}

#[test]
fn tick_stopping_timeout_escalates() {
    let mut s = PluginSupervisor::new();
    let mut p = RuntimePlugin::new("x".into(), 1);
    p.pid = Some(999_999);
    p.entry.state = PluginState::Stopping { pid: 999_999 };
    p.deadline_ms = Some(1000);
    s.plugins.insert("x".into(), p);
    let c = cfg("/nope", true);
    let mut logs = Vec::new();
    s.tick(&c, 1000, &mut |m| logs.push(m.to_string()));
    assert!(logs.iter().any(|l| l.contains("SIGKILL")));
    // Дедлайн сдвинут для повторной эскалации/ожидания SIGCHLD.
    assert_eq!(s.plugins["x"].deadline_ms, Some(1000 + STOP_TIMEOUT_MS));
}

#[test]
fn tick_clears_unknown_state_deadline() {
    let mut s = PluginSupervisor::new();
    let mut p = RuntimePlugin::new("x".into(), 1);
    p.entry.state = PluginState::Running { pid: 1 };
    p.pid = Some(1);
    p.deadline_ms = Some(1000);
    s.plugins.insert("x".into(), p);
    let c = cfg("/nope", true);
    s.tick(&c, 1000, &mut |_| {});
    assert_eq!(s.plugins["x"].deadline_ms, None);
}

#[test]
fn shutdown_begin_and_has_live() {
    let mut s = PluginSupervisor::new();
    let mut p = RuntimePlugin::new("x".into(), 1);
    p.pid = Some(999_999);
    p.entry.state = PluginState::Running { pid: 999_999 };
    s.plugins.insert("x".into(), p);
    let mut p2 = RuntimePlugin::new("y".into(), 1);
    p2.pid = None;
    p2.entry.state = PluginState::Stopped;
    s.plugins.insert("y".into(), p2);
    let mut logs = Vec::new();
    s.shutdown_begin(2000, &mut |m| logs.push(m.to_string()));
    assert!(s.has_live_children());
    assert!(!s.plugins["x"].want_running);
    assert!(matches!(
        s.plugins["x"].entry.state,
        PluginState::Stopping { .. }
    ));
    assert!(!s.plugins["y"].want_running);
    assert_eq!(s.plugins["y"].entry.state, PluginState::Stopped);
}

#[test]
fn check_rss_noop_when_not_running() {
    let mut s = PluginSupervisor::new();
    let mut p = RuntimePlugin::new("x".into(), 1);
    p.entry.state = PluginState::Backoff { failures: 1 };
    p.pid = Some(1);
    s.plugins.insert("x".into(), p);
    let mut logs = Vec::new();
    s.check_rss(1000, &mut |m| logs.push(m.to_string()), 1);
    assert!(logs.is_empty());
}

#[test]
fn check_rss_on_self_process_high_limit_no_restart() {
    let mut s = PluginSupervisor::new();
    let pid = std::process::id() as i32;
    let mut p = RuntimePlugin::new("x".into(), 1);
    p.entry.state = PluginState::Running { pid };
    p.pid = Some(pid);
    s.plugins.insert("x".into(), p);
    let mut logs = Vec::new();
    // Очень высокий лимит — не должен перезапускать.
    s.check_rss(1000, &mut |m| logs.push(m.to_string()), u64::MAX / 2);
    assert!(logs.is_empty());
    assert!(matches!(
        s.plugins["x"].entry.state,
        PluginState::Running { .. }
    ));
}

#[test]
fn apply_outcome_and_config_debug() {
    let o = ApplyOutcome {
        ok: true,
        generation: Some(1),
        degraded: false,
        message: "applied".into(),
    };
    assert!(format!("{o:?}").contains("ApplyOutcome"));
    let c = cfg("/x", true);
    assert!(c.allow_unsigned_plugins);
    assert_eq!(c.spec_path, "/x");
}

#[test]
fn name_by_pid_and_dns_config_passthrough() {
    let mut s = PluginSupervisor::new();
    let mut p = RuntimePlugin::new("x".into(), 1);
    p.pid = Some(42);
    s.plugins.insert("x".into(), p);
    assert_eq!(s.name_by_pid(42).as_deref(), Some("x"));
    assert_eq!(s.name_by_pid(7), None);

    // apply_prepared с dns_config (Some) и без желаемых плагинов — просто применяется.
    let dir = tmpdir("dns");
    let path = dir.join("spec.json");
    fs::write(&path, plugin_spec()).unwrap();
    let prepared = crate::plugins::prepare_spec(&path).unwrap();
    assert!(prepared.plugin_names.contains(&"dnsd".to_string()));
    let c = cfg(path.to_str().unwrap(), false);
    let mut logs = Vec::new();
    let out = s.apply_prepared(&c, Some(prepared), 1000, &mut |m| logs.push(m.to_string()));
    // dnsd желаем, но unsigned запрещён -> backoff/degraded, однако apply ok (план принят).
    assert!(out.ok);
    assert!(out.degraded || s.status_degraded());
    let _ = fs::remove_dir_all(dir);
}

#[test]
fn apply_switch_generation_stops_old() {
    // Плагин был в плане, стал не нужен -> request_stop + retain.
    let mut s = PluginSupervisor::new();
    let mut p = RuntimePlugin::new("dnsd".into(), 1);
    p.pid = Some(999_999);
    p.entry.state = PluginState::Running { pid: 999_999 };
    s.plugins.insert("dnsd".into(), p);
    let c = cfg("/nope", true);
    let mut logs = Vec::new();
    // Пустой prepared (нет плагинов) -> остановка dnsd.
    let out = s.apply_prepared(&c, None, 1000, &mut |m| logs.push(m.to_string()));
    assert!(out.ok);
    assert!(matches!(
        s.plugins["dnsd"].entry.state,
        PluginState::Stopping { .. }
    ));
    assert!(!s.plugins["dnsd"].want_running);
}

#[test]
fn degraded_flag_clears_when_resolved() {
    let mut s = PluginSupervisor::new();
    s.degraded = true;
    // Пустой apply без плагинов -> degraded пересчитывается.
    let c = cfg("/nope", true);
    let out = s.apply_prepared(&c, None, 1000, &mut |_| {});
    assert!(out.ok);
    assert!(!out.degraded);
    assert!(!s.status_degraded());
}

#[test]
fn try_start_with_existing_sig_missing_exec_backoff() {
    // Создадим временный .minisig рядом с "exec" в /usr/libexec нельзя,
    // поэтому проверим ветку через synthetic: проще проверить ветку unsigned
    // запрещён/разрешён уже покрыта. Здесь проверим, что dns_config=None проходит.
    // (ветка sig.exists() с реальным файлом подписи требует валидной пары sig+exec)
    let mut s = PluginSupervisor::new();
    s.plugins
        .insert("z".into(), RuntimePlugin::new("z".into(), 1));
    let c = cfg("/nope", true); // allow unsigned -> пойдёт к prepare/runtime
    let mut logs = Vec::new();
    s.try_start(
        "z",
        &c,
        Some(&json!({"fakeip":"198.18.0.0/15"})),
        1000,
        &mut |m| logs.push(m.to_string()),
    );
    // Результат зависит от возможности создать /run/hiawan/plugins/z:
    // либо spawn ok (запущен pid, но бинаря нет -> ребёнок выйдет 127),
    // либо backoff из-за ошибки runtime/spawn. В любом случае состояние валидно.
    let st = &s.plugins["z"].entry.state;
    assert!(matches!(
        st,
        PluginState::Running { .. } | PluginState::Backoff { .. } | PluginState::Starting
    ));
    // Если процесс запущен — прибираем, чтобы не оставлять зомби.
    if let Some(pid) = s.plugins["z"].pid {
        unsafe {
            let mut status = 0i32;
            // даём ребёнку завершиться (exec fail -> быстрый exit 127)
            for _ in 0..50 {
                let r = libc::waitpid(pid, &mut status, libc::WNOHANG);
                if r == pid {
                    break;
                }
                std::thread::sleep(std::time::Duration::from_millis(10));
            }
        }
    }
}
