//! Runtime-супервизор резидентных плагинов: применение спеки/плана,
//! запуск/останов/надзор процессов, backoff и RSS-контроль.
//! Состояние и решения отделены от epoll-обвязки демона.

use crate::fptn_runtime::FptnRuntime;
use crate::minisig::ArtifactType;
use crate::oneshot::{awg_actions, run_bootstrap, AwgBootstrap, SystemOneShotExecutor};
use crate::plugins::{
    backoff_ms, cleanup_plugin_socket, diff_plugins, limit_plugins, plugin_exec_path,
    plugin_sig_path, prepare_awg_runtime_in, prepare_plugin_runtime, prepare_spec, read_vmrss_kb,
    rss_over_limit, AwgPluginConfig, FptnPluginConfig, PluginEntry, PluginState, PreparedPlan,
    PLUGIN_RUN_BASE, READY_TIMEOUT_MS, STOP_TIMEOUT_MS,
};
use crate::rtnetlink::Rtnetlink;
use crate::supervisor_proc::{exit_code, kill_process_group, spawn_plugin, wait_ready};
use crate::verifier::verify_artifact;
use std::collections::BTreeMap;
use std::fs::File;
use std::os::unix::io::AsRawFd;
use std::path::Path;
use std::string::{String, ToString};
use std::vec::Vec;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ApplyOutcome {
    pub ok: bool,
    pub generation: Option<u32>,
    pub degraded: bool,
    pub message: String,
}

/// Конфигурация, нужная супервизору (подмножество `DaemonConfig`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SupervisorConfig {
    pub spec_path: String,
    pub ctl_socket: String,
    pub dns_socket: String,
    pub allow_unsigned_plugins: bool,
    pub require_manifests: bool,
    pub require_manifest_signatures: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RuntimePlugin {
    pub entry: PluginEntry,
    pub pid: Option<i32>,
    pub failures: u32,
    /// Момент (ms, monotonic), когда можно перезапустить (backoff) или убить (stop timeout).
    pub deadline_ms: Option<u64>,
    /// Нужно ли перезапустить после остановки (смена generation/падение/лимит).
    pub want_running: bool,
}

impl RuntimePlugin {
    pub fn new(name: String, generation: u32) -> RuntimePlugin {
        RuntimePlugin {
            entry: PluginEntry::new(name, generation),
            pid: None,
            failures: 0,
            deadline_ms: None,
            want_running: true,
        }
    }
}

#[derive(Debug, Default)]
pub struct PluginSupervisor {
    pub plugins: BTreeMap<String, RuntimePlugin>,
    pub generation: Option<u32>,
    pub degraded: bool,
    pub last_dns_config: Option<serde_json::Value>,
    pub last_fptn_configs: Vec<FptnPluginConfig>,
    /// Последний применённый конфиг awg: при изменении запускается one-shot.
    pub last_awg_config: Option<AwgPluginConfig>,
    /// Сколько раз запуск/тик был отклонён общим бюджетом 15,9 МБ.
    pub rss_budget_rejections: u64,
    pub fptn: FptnRuntime,
    pub rt: Option<Rtnetlink>,
}

impl PluginSupervisor {
    pub fn new() -> PluginSupervisor {
        PluginSupervisor::default()
    }

    pub fn status_degraded(&self) -> bool {
        self.plugins.values().any(|p| {
            matches!(
                p.entry.state,
                PluginState::Degraded { .. } | PluginState::Backoff { .. }
            )
        })
    }

    /// Попытка запуска одного плагина (без учёта backoff-дедлайна — вызывающий решает).
    pub fn try_start(
        &mut self,
        name: &str,
        cfg: &SupervisorConfig,
        dns_config: Option<&serde_json::Value>,
        now_ms: u64,
        log: &mut dyn FnMut(&str),
    ) {
        // Общий бюджет считаем до заимствования `p`: read_vmrss_kb ходит в /proc.
        let budget = self.admit_plugin();
        let Some(p) = self.plugins.get_mut(name) else {
            return;
        };
        if !p.want_running {
            return;
        }
        // Манифест проверяется до запуска: id/kind/class/api/arch/helper.prog.
        // Подпись проверяется отдельно и не подменяет эту проверку.
        if cfg.require_manifests {
            use hiawan_plugin_sdk::manifest::PluginClass;
            if let Err(e) = crate::manifests::check_plugin_signed(
                name,
                name,
                PluginClass::Resident,
                crate::manifests::host_arch(),
                cfg.require_manifest_signatures,
            ) {
                p.failures = p.failures.saturating_add(1);
                p.entry.state = PluginState::Backoff {
                    failures: p.failures,
                };
                p.deadline_ms =
                    Some(now_ms.saturating_add(backoff_ms(p.failures.saturating_sub(1))));
                log(&format!("plugin {name}: {e}"));
                self.degraded = self.status_degraded();
                return;
            }
        }
        // Проверка подписи (интерфейс обязателен; флаг позволяет отладку без .minisig).
        let exec = plugin_exec_path(name);
        let sig = plugin_sig_path(name);
        if sig.exists() {
            match File::open(&exec) {
                Ok(f) => {
                    let sig_str = sig.to_string_lossy();
                    if let Err(e) =
                        verify_artifact(f.as_raw_fd(), &sig_str, ArtifactType::Plugin, 0)
                    {
                        p.failures = p.failures.saturating_add(1);
                        p.entry.state = PluginState::Backoff {
                            failures: p.failures,
                        };
                        p.deadline_ms =
                            Some(now_ms.saturating_add(backoff_ms(p.failures.saturating_sub(1))));
                        log(&format!("plugin {name}: подпись: {e}"));
                        self.degraded = self.status_degraded();
                        return;
                    }
                }
                Err(e) => {
                    p.failures = p.failures.saturating_add(1);
                    p.entry.state = PluginState::Backoff {
                        failures: p.failures,
                    };
                    p.deadline_ms =
                        Some(now_ms.saturating_add(backoff_ms(p.failures.saturating_sub(1))));
                    log(&format!("plugin {name}: open exec: {e}"));
                    self.degraded = self.status_degraded();
                    return;
                }
            }
        } else if !cfg.allow_unsigned_plugins {
            p.failures = p.failures.saturating_add(1);
            p.entry.state = PluginState::Backoff {
                failures: p.failures,
            };
            p.deadline_ms = Some(now_ms.saturating_add(backoff_ms(p.failures.saturating_sub(1))));
            log(&format!("plugin {name}: нет .minisig и unsigned запрещён"));
            self.degraded = self.status_degraded();
            return;
        } else {
            log(&format!(
                "plugin {name}: запуск без подписи (allow_unsigned_plugins)"
            ));
        }

        if let Err(e) = prepare_plugin_runtime(name, dns_config) {
            p.failures = p.failures.saturating_add(1);
            p.entry.state = PluginState::Backoff {
                failures: p.failures,
            };
            p.deadline_ms = Some(now_ms.saturating_add(backoff_ms(p.failures.saturating_sub(1))));
            log(&format!("plugin {name}: runtime dir: {e}"));
            return;
        }
        if let Err(e) = budget {
            p.failures = p.failures.saturating_add(1);
            p.entry.state = PluginState::Backoff {
                failures: p.failures,
            };
            p.deadline_ms = Some(now_ms.saturating_add(backoff_ms(p.failures.saturating_sub(1))));
            log(&format!(
                "plugin {name}: общий RSS {} байт + слот {} байт > лимит {} байт, запуск отклонён",
                e.current_bytes, e.candidate_bytes, e.limit_bytes
            ));
            self.rss_budget_rejections = self.rss_budget_rejections.saturating_add(1);
            self.degraded = self.status_degraded();
            return;
        }
        // Очистка stale-сокета перед стартом (плагин создаёт его сам).
        cleanup_plugin_socket(name);

        p.entry.state = PluginState::Starting;
        match spawn_plugin(name, cfg) {
            Ok(pid) if wait_ready(name, READY_TIMEOUT_MS) => {
                p.pid = Some(pid);
                p.failures = 0;
                p.deadline_ms = None;
                p.entry.state = PluginState::Running { pid };
                log(&format!("plugin {name}: готов pid={pid}"));
                if name == "fptn" {
                    self.fptn.on_plugin_started(now_ms, log);
                }
            }
            Ok(pid) => {
                let _ = kill_process_group(pid, libc::SIGKILL);
                p.pid = None;
                p.failures = p.failures.saturating_add(1);
                p.entry.state = PluginState::Backoff {
                    failures: p.failures,
                };
                p.deadline_ms =
                    Some(now_ms.saturating_add(backoff_ms(p.failures.saturating_sub(1))));
                log(&format!(
                    "plugin {name}: маркер готовности не появился за {READY_TIMEOUT_MS} мс"
                ));
            }
            Err(e) => {
                p.pid = None;
                p.failures = p.failures.saturating_add(1);
                p.entry.state = PluginState::Backoff {
                    failures: p.failures,
                };
                p.deadline_ms =
                    Some(now_ms.saturating_add(backoff_ms(p.failures.saturating_sub(1))));
                log(&format!("plugin {name}: spawn: {e}"));
            }
        }
        self.degraded = self.status_degraded();
    }

    /// Запросить остановку плагина (SIGTERM группе, таймаут -> SIGKILL).
    pub fn request_stop(
        &mut self,
        name: &str,
        now_ms: u64,
        want_restart: bool,
        log: &mut dyn FnMut(&str),
    ) {
        let Some(p) = self.plugins.get_mut(name) else {
            return;
        };
        p.want_running = want_restart;
        let had_pid = p.pid;
        if let Some(pid) = p.pid {
            let _ = kill_process_group(pid, libc::SIGTERM);
            p.entry.state = PluginState::Stopping { pid };
            p.deadline_ms = Some(now_ms.saturating_add(STOP_TIMEOUT_MS));
            log(&format!("plugin {name}: SIGTERM pid={pid}"));
        } else {
            p.entry.state = PluginState::Stopped;
            p.deadline_ms = None;
            cleanup_plugin_socket(name);
        }
        if name == "fptn" {
            self.fptn_on_stopping(log);
            let _ = had_pid;
        }
    }

    /// Обработать SIGCHLD: собрать завершившихся детей и обновить состояние.
    pub fn reap_children(&mut self, now_ms: u64, log: &mut dyn FnMut(&str)) {
        loop {
            let mut status: i32 = 0;
            let pid = unsafe { libc::waitpid(-1, &mut status as *mut i32, libc::WNOHANG) };
            if pid <= 0 {
                break;
            }
            if let Some(name) = self.name_by_pid(pid) {
                self.on_child_exit(&name, pid, status, now_ms, log);
            }
        }
        self.degraded = self.status_degraded();
    }

    fn name_by_pid(&self, pid: i32) -> Option<String> {
        self.plugins.iter().find_map(|(n, p)| {
            if p.pid == Some(pid) {
                Some(n.clone())
            } else {
                None
            }
        })
    }

    fn on_child_exit(
        &mut self,
        name: &str,
        _pid: i32,
        status: i32,
        now_ms: u64,
        log: &mut dyn FnMut(&str),
    ) {
        let (_was_stopping, _want_running) = {
            let Some(p) = self.plugins.get_mut(name) else {
                return;
            };
            p.pid = None;
            cleanup_plugin_socket(name);
            let code = exit_code(status);
            let was_stopping = matches!(p.entry.state, PluginState::Stopping { .. });
            if was_stopping {
                log(&format!("plugin {name}: остановлен ({code})"));
                p.entry.state = PluginState::Stopped;
                p.deadline_ms = None;
                if p.want_running {
                    p.failures = p.failures.saturating_add(1);
                    p.entry.state = PluginState::Backoff {
                        failures: p.failures,
                    };
                    p.deadline_ms =
                        Some(now_ms.saturating_add(backoff_ms(p.failures.saturating_sub(1))));
                }
            } else {
                p.failures = p.failures.saturating_add(1);
                log(&format!(
                    "plugin {name}: неожиданный выход ({code}), backoff"
                ));
                p.entry.state = PluginState::Backoff {
                    failures: p.failures,
                };
                p.deadline_ms =
                    Some(now_ms.saturating_add(backoff_ms(p.failures.saturating_sub(1))));
                self.degraded = true;
            }
            (was_stopping, p.want_running)
        };
        if name == "fptn" {
            self.fptn_on_crash(now_ms, log);
        }
        let _ = _want_running;
    }

    /// Обработать истечение дедлайнов (backoff/restart и stop-timeout).
    pub fn tick(&mut self, cfg: &SupervisorConfig, now_ms: u64, log: &mut dyn FnMut(&str)) {
        let names: Vec<String> = self.plugins.keys().cloned().collect();
        for name in names {
            let Some(deadline) = self.plugins.get(&name).and_then(|p| p.deadline_ms) else {
                continue;
            };
            if now_ms < deadline {
                continue;
            }
            let (state, pid, want_running) = {
                let p = &self.plugins[&name];
                (p.entry.state.clone(), p.pid, p.want_running)
            };
            match state {
                PluginState::Stopping { pid: spid } => {
                    // Таймаут после SIGTERM -> SIGKILL.
                    let target = pid.unwrap_or(spid);
                    let _ = kill_process_group(target, libc::SIGKILL);
                    log(&format!("plugin {name}: SIGKILL pid={target}"));
                    if let Some(p) = self.plugins.get_mut(&name) {
                        p.deadline_ms = Some(now_ms.saturating_add(STOP_TIMEOUT_MS));
                        // Дальнейшее завершение придёт через SIGCHLD; если нет — повторим kill.
                    }
                }
                PluginState::Backoff { .. } => {
                    if want_running {
                        if let Some(p) = self.plugins.get_mut(&name) {
                            p.deadline_ms = None;
                            p.entry.state = PluginState::Stopped;
                        }
                        let dns = self.last_dns_config.clone();
                        self.try_start(&name, cfg, dns.as_ref(), now_ms, log);
                    }
                }
                _ => {
                    if let Some(p) = self.plugins.get_mut(&name) {
                        p.deadline_ms = None;
                    }
                }
            }
        }
        self.tick_fptn(now_ms, log);
        self.degraded = self.status_degraded();
    }

    /// Суммарный RSS работающих плагинов в байтах (best-effort: нет `/proc` → 0).
    pub fn running_rss_bytes(&self) -> u64 {
        use crate::rss_budget::total_bytes;
        let samples: Vec<u64> = self
            .plugins
            .values()
            .filter_map(|p| match &p.entry.state {
                PluginState::Running { pid } => {
                    read_vmrss_kb(*pid).map(|kb| kb.saturating_mul(1024))
                }
                _ => None,
            })
            .collect();
        total_bytes(&samples)
    }

    /// Решение о запуске следующего плагина с учётом общего бюджета (§1/§14).
    pub fn admit_plugin(&self) -> Result<(), crate::rss_budget::RssBudgetError> {
        self.admit_plugin_with(self.running_rss_bytes())
    }

    /// То же решение на готовой сумме — тестируется без `/proc`.
    pub fn admit_plugin_with(
        &self,
        current_bytes: u64,
    ) -> Result<(), crate::rss_budget::RssBudgetError> {
        crate::rss_budget::admit(current_bytes, crate::rss_budget::PLUGIN_SLOT_BYTES)
    }

    /// Периодическая проверка общего бюджета: при превышении — `degraded` + лог.
    pub fn check_total_budget(&mut self, log: &mut dyn FnMut(&str)) -> bool {
        let total = self.running_rss_bytes();
        self.check_total_budget_with(total, log)
    }

    /// Та же проверка на готовой сумме — тестируется без `/proc`.
    pub fn check_total_budget_with(&mut self, total: u64, log: &mut dyn FnMut(&str)) -> bool {
        if crate::rss_budget::exceeded(total) {
            log(&format!(
                "общий RSS {total} байт > лимита {} байт",
                crate::rss_budget::TOTAL_BUDGET_BYTES
            ));
            self.rss_budget_rejections = self.rss_budget_rejections.saturating_add(1);
            self.degraded = true;
            true
        } else {
            false
        }
    }

    /// Проверить RSS работающих плагинов и перезапустить превысивших лимит.
    pub fn check_rss(&mut self, now_ms: u64, log: &mut dyn FnMut(&str), limit_kb: u64) {
        let names: Vec<String> = self.plugins.keys().cloned().collect();
        for name in names {
            let pid = match self.plugins.get(&name) {
                Some(p) if matches!(p.entry.state, PluginState::Running { .. }) => p.pid,
                _ => None,
            };
            let Some(pid) = pid else { continue };
            if rss_over_limit(pid, limit_kb) {
                let kb = read_vmrss_kb(pid).unwrap_or(0);
                log(&format!(
                    "plugin {name}: VmRSS {kb} kB > {limit_kb} kB, перезапуск"
                ));
                self.request_stop(&name, now_ms, true, log);
            }
        }
    }

    /// Остановить все плагины (shutdown steerd): SIGTERM -> ожидание через tick/reap.
    pub fn shutdown_begin(&mut self, now_ms: u64, log: &mut dyn FnMut(&str)) {
        let names: Vec<String> = self.plugins.keys().cloned().collect();
        for name in names {
            if let Some(p) = self.plugins.get_mut(&name) {
                p.want_running = false;
            }
            self.request_stop(&name, now_ms, false, log);
        }
    }

    /// Есть ли ещё живые/останавливаемые процессы.
    pub fn has_live_children(&self) -> bool {
        self.plugins
            .values()
            .any(|p| p.pid.is_some() || matches!(p.entry.state, PluginState::Stopping { .. }))
    }

    /// Ближайший дедлайн (ms) среди backoff/stop таймаутов, если есть.
    pub fn next_deadline_ms(&self) -> Option<u64> {
        self.plugins.values().filter_map(|p| p.deadline_ms).min()
    }
}

mod apply;
mod fptn;

#[cfg(test)]
mod tests;
#[cfg(test)]
mod tests_fptn;
