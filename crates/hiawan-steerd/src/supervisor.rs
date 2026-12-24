//! Runtime-супервизор резидентных плагинов: применение спеки/плана,
//! запуск/останов/надзор процессов, backoff и RSS-контроль.
//! Состояние и решения отделены от epoll-обвязки демона.

use crate::catalog::IndexFile;
use crate::fptn_runtime::FptnRuntime;
use crate::oneshot::{awg_actions, run_bootstrap, AwgBootstrap, SystemOneShotExecutor};
use crate::plugin_isolation::IsolationConfig;
use crate::plugins::{
    backoff_ms, cleanup_plugin_socket, diff_plugins, limit_plugins, prepare_awg_runtime_in,
    prepare_spec, read_vmrss_kb, rss_over_limit, AwgPluginConfig, FptnPluginConfig, PluginEntry,
    PluginState, PreparedPlan, PLUGIN_RUN_BASE, STOP_TIMEOUT_MS,
};
use crate::rtnetlink::Rtnetlink;
use crate::supervisor_proc::{exit_code, kill_process_group};
use std::collections::BTreeMap;
use std::path::Path;
use std::string::String;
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
    pub require_index_signatures: bool,
    pub index_path: String,
    pub index_sig_path: String,
    /// Каталог установленных плагинов; в shipped-сборке фиксирован, в тестах подменяется.
    pub plugin_base_dir: String,
    /// seccomp/uid изоляция; по умолчанию выключена до проверки на устройстве.
    pub isolation: IsolationConfig,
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
    /// Последние конфиги `plugin-box` (секретный profile_json в памяти).
    pub last_box_configs: Vec<crate::plugins::BoxPluginConfig>,
    /// Последний применённый конфиг awg: при изменении запускается one-shot.
    pub last_awg_config: Option<AwgPluginConfig>,
    /// Каталог плагинов, прошедший проверку подписи на этапе apply.
    pub signed_index: Option<IndexFile>,
    /// Отказы проверки подписей/хэшей (§8: метрика `hiawan_signature_failures_total`).
    pub signature_failures: u64,
    /// Счётчики apply для метрик §9 (обновляются glue-слоем демона).
    pub applies_ok: u64,
    pub applies_failed: u64,
    pub applies_rolled_back: u64,
    pub last_apply_ms: u64,
    /// Отпечаток nft-значимых действий последнего успешно применённого плана.
    pub last_nft_fingerprint: Option<u64>,
    /// Отказы валидации/загрузки ruleset (метрика §9).
    pub nft_batch_failures: u64,
    /// Текст последней успешно применённой спеки — база для снимка/rollback.
    pub last_applied_spec: Option<String>,
    /// Сколько раз запуск/тик был отклонён общим бюджетом 15,9 МБ.
    pub rss_budget_rejections: u64,
    /// Последний зафиксированный уровень давления памяти (для разовых предупреждений).
    pub mem_pressure_level: u64,
    pub fptn: FptnRuntime,
    pub box_runtime: crate::box_runtime::BoxRuntime,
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
        if name == "box" {
            if let Some(rt) = self.rt.as_mut() {
                self.box_runtime.on_plugin_stopping(rt, log);
            }
            let _ = had_pid;
        }
    }

    /// Обработать SIGCHLD: собрать завершившихся детей и обновить состояние.
    /// Только по известным PID: `waitpid(-1)` крадёт потомков у потоков,
    /// запускающих внешние команды (`Command::output()` → ECHILD), например
    /// установщик Zapret2.
    pub fn reap_children(&mut self, now_ms: u64, log: &mut dyn FnMut(&str)) {
        let known: Vec<i32> = self.plugins.values().filter_map(|p| p.pid).collect();
        for pid in known {
            let mut status: i32 = 0;
            let r = unsafe { libc::waitpid(pid, &mut status as *mut i32, libc::WNOHANG) };
            if r == pid {
                if let Some(name) = self.name_by_pid(pid) {
                    self.on_child_exit(&name, pid, status, now_ms, log);
                }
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
        if name == "box" {
            if let Some(rt) = self.rt.as_mut() {
                self.box_runtime.on_plugin_crash(rt, log);
            }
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
        if self.box_runtime.is_configured() {
            self.box_runtime.tick();
        }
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

    /// Решение о запуске следующего плагина с учётом общего бюджета (§1/§14)
    /// и реальной свободной памяти хоста (защита от OOM на малых роутерах).
    pub fn admit_plugin(&self) -> Result<(), crate::rss_budget::RssBudgetError> {
        self.admit_plugin_with_available(
            self.running_rss_bytes(),
            crate::plugins::available_memory_bytes(),
        )
    }

    /// То же решение на готовой сумме — тестируется без `/proc`.
    pub fn admit_plugin_with(
        &self,
        current_bytes: u64,
    ) -> Result<(), crate::rss_budget::RssBudgetError> {
        crate::rss_budget::admit(current_bytes, crate::rss_budget::PLUGIN_SLOT_BYTES)
    }

    /// Решение на готовой сумме и известной `MemAvailable`.
    pub fn admit_plugin_with_available(
        &self,
        current_bytes: u64,
        available_bytes: u64,
    ) -> Result<(), crate::rss_budget::RssBudgetError> {
        crate::rss_budget::admit_with_available(
            current_bytes,
            crate::rss_budget::PLUGIN_SLOT_BYTES,
            available_bytes,
        )
    }

    /// Периодическая проверка общего бюджета: при превышении — `degraded` + лог.
    pub fn check_total_budget(&mut self, log: &mut dyn FnMut(&str)) -> bool {
        let available = crate::plugins::available_memory_bytes();
        let level = crate::rss_budget::pressure_level(available);
        if level > self.mem_pressure_level && available > 0 {
            log(&format!(
                "давление памяти: уровень {level}, MemAvailable={available} байт"
            ));
        }
        self.mem_pressure_level = level;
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
mod index;
mod start;

#[cfg(test)]
mod tests;
#[cfg(test)]
mod tests_fptn;
