//! Запуск одного плагина: проверки, подготовка runtime, spawn, готовность (§22–§26).
//! Методы вынесены из основного супервизора, чтобы файл оставался ≤500 строк.

use super::{PluginSupervisor, SupervisorConfig};
use crate::minisig::ArtifactType;
use crate::plugins::{
    backoff_ms, chown_runtime_in, cleanup_plugin_socket, plugin_exec_path, plugin_sig_path,
    prepare_plugin_runtime, PluginState, PLUGIN_RUN_BASE, READY_TIMEOUT_MS,
};
use crate::supervisor_proc::{kill_process_group, spawn_plugin, wait_ready};
use crate::verifier::verify_artifact;
use std::fs::File;
use std::os::unix::io::AsRawFd;
use std::path::Path;

impl PluginSupervisor {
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
        // Подписанный каталог проверяется до заимствования `p` и до spawn.
        if let Err(e) = self.check_index_at_load(name, cfg) {
            if let Some(p) = self.plugins.get_mut(name) {
                p.failures = p.failures.saturating_add(1);
                p.entry.state = PluginState::Backoff {
                    failures: p.failures,
                };
                p.deadline_ms =
                    Some(now_ms.saturating_add(backoff_ms(p.failures.saturating_sub(1))));
            }
            log(&e);
            self.degraded = self.status_degraded();
            return;
        }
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

        let box_profile = self
            .last_box_configs
            .iter()
            .find(|c| c.output_name == name)
            .cloned();
        if let Err(e) = prepare_plugin_runtime(name, dns_config, box_profile.as_ref()) {
            p.failures = p.failures.saturating_add(1);
            p.entry.state = PluginState::Backoff {
                failures: p.failures,
            };
            p.deadline_ms = Some(now_ms.saturating_add(backoff_ms(p.failures.saturating_sub(1))));
            log(&format!("plugin {name}: runtime dir: {e}"));
            return;
        }
        if let Some((uid, gid)) = cfg.isolation.drop_for(name) {
            if let Err(e) = chown_runtime_in(Path::new(PLUGIN_RUN_BASE), name, uid, gid) {
                p.failures = p.failures.saturating_add(1);
                p.entry.state = PluginState::Backoff {
                    failures: p.failures,
                };
                p.deadline_ms =
                    Some(now_ms.saturating_add(backoff_ms(p.failures.saturating_sub(1))));
                log(&format!("plugin {name}: runtime chown: {e}"));
                return;
            }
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
                if name == "box" {
                    self.box_runtime.on_plugin_started();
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
}
