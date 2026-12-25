//! Однократный запуск конфигуратора `plugin-awg` вне резидентного супервизора.
//! Процесс получает `config.json` (0600), живёт ≤2 с и не занимает слот,
//! не участвует в backoff и не учитывается в бюджете RSS резидентных плагинов.

use crate::catalog;
use crate::keys::KeyPool;
use crate::manifests::{check_plugin_signed, host_arch};
use crate::minisig::ArtifactType;
use crate::plugins::{
    cleanup_plugin_socket, plugin_exec_path, plugin_sig_path, prepare_awg_down_runtime_in,
    prepare_awg_runtime_in, AwgPluginConfig,
};
use crate::supervisor::SupervisorConfig;
use crate::supervisor_proc::{spawn_plugin, wait_one_shot};
use crate::verifier::verify_artifact;
use hiawan_plugin_sdk::manifest::PluginClass;
use std::fs::File;
use std::os::unix::io::AsRawFd;
use std::path::Path;
use std::string::{String, ToString};
use std::vec::Vec;

/// Конфигуратор живёт до 2 с (свой таймаут сервера) плюс время bootstrap
/// `awg setconf` на медленном mipsel. Прежние 2 с убивали его в гонке до
/// создания интерфейса; 5 с дают запас на старт и на awg 3.1.
pub const ONE_SHOT_TIMEOUT_MS: u64 = 15000;
pub const ONE_SHOT_PLUGIN: &str = "awg";

/// Что сделать с интерфейсом при изменении спеки.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AwgBootstrap {
    Up(Box<AwgPluginConfig>),
    Down(String),
}

impl AwgBootstrap {
    pub fn label(&self) -> &'static str {
        match self {
            AwgBootstrap::Up(_) => "up",
            AwgBootstrap::Down(_) => "down",
        }
    }
}

/// Список действий при смене конфига AWG. При смене имени интерфейса старый
/// снимается отдельным one-shot downstream до подъёма нового.
pub fn awg_actions(
    last: Option<&AwgPluginConfig>,
    new: Option<&AwgPluginConfig>,
) -> Vec<AwgBootstrap> {
    match (last, new) {
        (None, Some(cfg)) => vec![AwgBootstrap::Up(Box::new(cfg.clone()))],
        (Some(old), Some(new)) if old != new => {
            if old.iface != new.iface {
                vec![
                    AwgBootstrap::Down(old.iface.clone()),
                    AwgBootstrap::Up(Box::new(new.clone())),
                ]
            } else {
                vec![AwgBootstrap::Up(Box::new(new.clone()))]
            }
        }
        (Some(old), None) => vec![AwgBootstrap::Down(old.iface.clone())],
        _ => Vec::new(),
    }
}

/// Проверка подписи одноразового бинарника с теми же правилами, что и у
/// резидентных плагинов. Пути передаются явно, чтобы проверять без root.
pub fn verify_one_shot_in(exec: &Path, sig: &Path, allow_unsigned: bool) -> Result<(), String> {
    if !sig.exists() {
        return if allow_unsigned {
            Ok(())
        } else {
            Err("нет .minisig и unsigned запрещён".to_string())
        };
    }
    let file = File::open(exec).map_err(|e| format!("open exec: {e}"))?;
    verify_artifact(
        file.as_raw_fd(),
        &sig.to_string_lossy(),
        ArtifactType::Plugin,
        0,
    )
    .map(|_| ())
    .map_err(|e| format!("подпись: {e}"))
}

/// Исполнитель one-shot: только spawn + ожидание завершения, без состояния.
pub trait OneShotExecutor {
    fn spawn_and_wait(&self, name: &str, cfg: &SupervisorConfig) -> Result<String, String>;
}

#[derive(Debug, Default)]
pub struct SystemOneShotExecutor;

impl OneShotExecutor for SystemOneShotExecutor {
    fn spawn_and_wait(&self, name: &str, cfg: &SupervisorConfig) -> Result<String, String> {
        verify_one_shot_in(
            &plugin_exec_path(name),
            &plugin_sig_path(name),
            cfg.allow_unsigned_plugins,
        )?;
        if cfg.require_index_signatures {
            // Проверка при установке уже была в apply; здесь проверяем файлы
            // непосредственно перед запуском конфигуратора.
            let pool = match KeyPool::plugins() {
                Ok(pool) => pool,
                Err(e) => return Err(format!("ключи: {e}")),
            };
            let index = catalog::load_signed_index_in(
                Path::new(&cfg.index_path),
                Path::new(&cfg.index_sig_path),
                0,
                &pool,
            )
            .map_err(|e| format!("index.json: {e}"))?;
            if let Err(e) = catalog::check_plugin_in(
                &index,
                Path::new(&cfg.plugin_base_dir),
                name,
                host_arch(),
                cfg.require_manifests,
                &pool,
            ) {
                return Err(format!("plugin {name}: index.json: {e}"));
            }
        }
        if cfg.require_manifests {
            check_plugin_signed(
                name,
                name,
                PluginClass::Configurator,
                host_arch(),
                cfg.require_manifest_signatures,
            )?;
        }
        cleanup_plugin_socket(name);
        let pid = spawn_plugin(name, cfg).map_err(|e| format!("spawn: {e}"))?;
        wait_one_shot(pid, ONE_SHOT_TIMEOUT_MS)
    }
}

/// Записать bootstrap-конфиг и запустить конфигуратор один раз.
/// Возвращает true только при чистом `exit 0`; ошибки не переводят плагин
/// в `Backoff` и не влияют на `degraded` резидентных плагинов.
pub fn run_bootstrap<E: OneShotExecutor>(
    base: &Path,
    bootstrap: &AwgBootstrap,
    cfg: &SupervisorConfig,
    executor: &E,
    log: &mut dyn FnMut(&str),
) -> bool {
    let prepared = match bootstrap {
        AwgBootstrap::Up(config) => prepare_awg_runtime_in(base, config),
        AwgBootstrap::Down(iface) => prepare_awg_down_runtime_in(base, iface),
    };
    if let Err(e) = prepared {
        log(&format!("plugin awg: config.json: {e}"));
        return false;
    }
    match executor.spawn_and_wait(ONE_SHOT_PLUGIN, cfg) {
        Ok(code) => {
            log(&format!(
                "plugin awg: one-shot {} ({code})",
                bootstrap.label()
            ));
            true
        }
        Err(e) => {
            log(&format!("plugin awg: one-shot {}: {e}", bootstrap.label()));
            false
        }
    }
}

#[cfg(test)]
#[path = "oneshot/tests.rs"]
mod tests;
