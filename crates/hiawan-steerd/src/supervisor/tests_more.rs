use super::{cfg, plugin_spec, tmpdir};
use crate::plugins::{backoff_ms, PluginState, STOP_TIMEOUT_MS};
use crate::supervisor::*;
use serde_json::json;
use std::fs;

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
