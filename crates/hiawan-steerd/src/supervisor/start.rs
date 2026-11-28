//! Запуск одного плагина: проверки, подготовка runtime, spawn, готовность (§22–§26).
//! Системные операции вынесены за трейт `StartProbe`, чтобы все ветви
//! тестировались без root, реальных подписей и дочерних процессов.

use super::{PluginSupervisor, RuntimePlugin, SupervisorConfig};
use crate::minisig::ArtifactType;
use crate::plugins::{
    backoff_ms, chown_runtime_in, cleanup_plugin_socket, plugin_exec_path, plugin_sig_path,
    prepare_plugin_runtime, BoxPluginConfig, PluginState, PLUGIN_RUN_BASE, READY_TIMEOUT_MS,
};
use crate::supervisor_proc::{kill_process_group, spawn_plugin, wait_ready};
use crate::verifier::verify_artifact;
use std::fs::File;
use std::os::unix::io::AsRawFd;
use std::path::Path;

/// Единая процедура перевода плагина в backoff — убирает дублирование ветвей.
fn backoff(p: &mut RuntimePlugin, now_ms: u64) {
    p.failures = p.failures.saturating_add(1);
    p.entry.state = PluginState::Backoff {
        failures: p.failures,
    };
    p.deadline_ms = Some(now_ms.saturating_add(backoff_ms(p.failures.saturating_sub(1))));
}

/// Все петли запуска, которые нельзя выполнить в unit-тесте напрямую.
pub trait StartProbe {
    fn sig_exists(&self, name: &str) -> bool;
    fn verify_signature(&self, name: &str) -> Result<(), String>;
    fn check_manifest(&self, name: &str, require_signature: bool) -> Result<(), String>;
    fn prepare_runtime(
        &self,
        name: &str,
        dns_config: Option<&serde_json::Value>,
        box_profile: Option<&BoxPluginConfig>,
    ) -> Result<(), String>;
    fn chown_runtime(&self, name: &str, uid: u32, gid: u32) -> Result<(), String>;
    fn cleanup_socket(&self, name: &str);
    fn spawn(&self, name: &str, cfg: &SupervisorConfig) -> Result<i32, String>;
    fn wait_ready(&self, name: &str, timeout_ms: u64) -> bool;
    fn kill(&self, pid: i32);
}

/// Рабочая реализация: stderr-логирование HERE не производится, только syscalls.
pub struct RealProbe;

impl StartProbe for RealProbe {
    fn sig_exists(&self, name: &str) -> bool {
        plugin_sig_path(name).exists()
    }

    fn verify_signature(&self, name: &str) -> Result<(), String> {
        let exec = plugin_exec_path(name);
        let sig = plugin_sig_path(name);
        let file = File::open(&exec).map_err(|e| format!("open exec: {e}"))?;
        let sig_str = sig.to_string_lossy();
        match verify_artifact(file.as_raw_fd(), &sig_str, ArtifactType::Plugin, 0) {
            Ok(_) => Ok(()),
            Err(e) => Err(format!("подпись: {e}")),
        }
    }

    fn check_manifest(&self, name: &str, require_signature: bool) -> Result<(), String> {
        use hiawan_plugin_sdk::manifest::PluginClass;
        crate::manifests::check_plugin_signed(
            name,
            name,
            PluginClass::Resident,
            crate::manifests::host_arch(),
            require_signature,
        )
        .map_err(|e| e.to_string())
    }

    fn prepare_runtime(
        &self,
        name: &str,
        dns_config: Option<&serde_json::Value>,
        box_profile: Option<&BoxPluginConfig>,
    ) -> Result<(), String> {
        prepare_plugin_runtime(name, dns_config, box_profile).map_err(|e| e.to_string())
    }

    fn chown_runtime(&self, name: &str, uid: u32, gid: u32) -> Result<(), String> {
        chown_runtime_in(Path::new(PLUGIN_RUN_BASE), name, uid, gid).map_err(|e| e.to_string())
    }

    fn cleanup_socket(&self, name: &str) {
        cleanup_plugin_socket(name);
    }

    fn spawn(&self, name: &str, cfg: &SupervisorConfig) -> Result<i32, String> {
        spawn_plugin(name, cfg).map_err(|e| e.to_string())
    }

    fn wait_ready(&self, name: &str, timeout_ms: u64) -> bool {
        wait_ready(name, timeout_ms)
    }

    fn kill(&self, pid: i32) {
        let _ = kill_process_group(pid, libc::SIGKILL);
    }
}

impl PluginSupervisor {
    pub fn try_start(
        &mut self,
        name: &str,
        cfg: &SupervisorConfig,
        dns_config: Option<&serde_json::Value>,
        now_ms: u64,
        log: &mut dyn FnMut(&str),
    ) {
        self.try_start_with(&RealProbe, name, cfg, dns_config, now_ms, log);
    }

    /// Та же логика с инъецированными системными операциями (для тестов).
    pub fn try_start_with<P: StartProbe>(
        &mut self,
        probe: &P,
        name: &str,
        cfg: &SupervisorConfig,
        dns_config: Option<&serde_json::Value>,
        now_ms: u64,
        log: &mut dyn FnMut(&str),
    ) {
        // Общий бюджет считаем до заимствования `p`: read_vmrss_kb ходит в /proc.
        let budget = self.admit_plugin();
        if let Err(e) = self.check_index_at_load(name, cfg) {
            self.reject_start(name, now_ms, log, e, false, true);
            return;
        }
        let Some(p) = self.plugins.get_mut(name) else {
            return;
        };
        if !p.want_running {
            return;
        }
        if cfg.require_manifests {
            if let Err(e) = probe.check_manifest(name, cfg.require_manifest_signatures) {
                backoff(p, now_ms);
                log(&format!("plugin {name}: {e}"));
                self.reject_tail(true, false);
                return;
            }
        }
        if probe.sig_exists(name) {
            if let Err(e) = probe.verify_signature(name) {
                backoff(p, now_ms);
                log(&format!("plugin {name}: {e}"));
                self.reject_tail(true, false);
                return;
            }
        } else if !cfg.allow_unsigned_plugins {
            backoff(p, now_ms);
            log(&format!("plugin {name}: нет .minisig и unsigned запрещён"));
            self.reject_tail(true, false);
            return;
        } else {
            log(&format!(
                "plugin {name}: запуск без подписи (allow_unsigned_plugins)"
            ));
        }

        let box_profile = self
            .last_box_configs
            .iter()
            .find(|c| c.output_name == name)
            .cloned();
        if let Err(e) = probe.prepare_runtime(name, dns_config, box_profile.as_ref()) {
            backoff(p, now_ms);
            log(&format!("plugin {name}: runtime dir: {e}"));
            return;
        }
        if let Some((uid, gid)) = cfg.isolation.drop_for(name) {
            if let Err(e) = probe.chown_runtime(name, uid, gid) {
                backoff(p, now_ms);
                log(&format!("plugin {name}: runtime chown: {e}"));
                return;
            }
        }
        if let Err(e) = budget {
            backoff(p, now_ms);
            log(&format!(
                "plugin {name}: общий RSS {} байт + слот {} байт > лимит {} байт, запуск отклонён",
                e.current_bytes, e.candidate_bytes, e.limit_bytes
            ));
            self.reject_tail(true, true);
            return;
        }
        probe.cleanup_socket(name);
        p.entry.state = PluginState::Starting;
        match probe.spawn(name, cfg) {
            Ok(pid) if probe.wait_ready(name, READY_TIMEOUT_MS) => {
                p.pid = Some(pid);
                p.failures = 0;
                p.deadline_ms = None;
                p.entry.state = PluginState::Running { pid };
                log(&format!("plugin {name}: готов pid={pid}"));
                if name == "fptn" {
                    self.fptn.on_plugin_started(now_ms, log);
                }
                if name == "box" {
                    self.box_runtime.on_plugin_started();
                }
            }
            Ok(pid) => {
                probe.kill(pid);
                backoff(p, now_ms);
                log(&format!(
                    "plugin {name}: маркер готовности не появился за {READY_TIMEOUT_MS} мс"
                ));
            }
            Err(e) => {
                backoff(p, now_ms);
                log(&format!("plugin {name}: spawn: {e}"));
            }
        }
        self.degraded = self.status_degraded();
    }

    /// Отказ до заимствования `p`: обновляем состояние плагина и флаги демона.
    fn reject_start(
        &mut self,
        name: &str,
        now_ms: u64,
        log: &mut dyn FnMut(&str),
        msg: String,
        rss: bool,
        degraded: bool,
    ) {
        if let Some(p) = self.plugins.get_mut(name) {
            backoff(p, now_ms);
        }
        log(&msg);
        self.reject_tail(rss, degraded);
    }

    fn reject_tail(&mut self, rss: bool, degraded: bool) {
        if rss {
            self.rss_budget_rejections = self.rss_budget_rejections.saturating_add(1);
        }
        if degraded {
            self.degraded = self.status_degraded();
        }
    }
}

#[cfg(test)]
#[path = "start_tests.rs"]
mod start_tests;
