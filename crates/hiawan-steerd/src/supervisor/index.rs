//! Проверка подписанного каталога при установке и загрузке плагина (§8 ТЗ).
//! Методы вынесены из основного супервизора, чтобы файл оставался ≤500 строк.

use super::{PluginSupervisor, SupervisorConfig};
use crate::catalog;
use crate::keys::KeyPool;
use std::path::Path;

impl PluginSupervisor {
    /// Проверка при установке (§8 ТЗ). Менеджер пакетов уже распаковал файлы;
    /// здесь сверяем их с подписанным индексом, не принимая путь от клиента.
    pub fn verify_plugin_install(
        &mut self,
        name: &str,
        cfg: &SupervisorConfig,
    ) -> Result<String, String> {
        if !cfg.require_index_signatures {
            return Ok(format!(
                "plugin {name}: проверка index.json выключена в конфиге"
            ));
        }
        self.check_index_at_load(name, cfg)?;
        Ok(format!(
            "plugin {name}: подпись index.json и SHA256 подтверждены"
        ))
    }

    /// Повторная проверка подписанного каталога прямо перед spawn (§8 ТЗ:
    /// проверка при установке и при каждой загрузке). Подпись каталога уже
    /// проверена на этапе apply; здесь сверяем реальные файлы на диске.
    pub fn check_index_at_load(
        &mut self,
        name: &str,
        cfg: &SupervisorConfig,
    ) -> Result<(), String> {
        if !cfg.require_index_signatures {
            return Ok(());
        }
        let Some(index) = self.signed_index.clone() else {
            self.signature_failures = self.signature_failures.saturating_add(1);
            return Err(format!("plugin {name}: нет подписанного index.json"));
        };
        let pool = match KeyPool::production() {
            Ok(pool) => pool,
            Err(e) => return Err(format!("ключи: {e}")),
        };
        catalog::check_plugin_in(
            &index,
            Path::new(&cfg.plugin_base_dir),
            name,
            crate::manifests::host_arch(),
            cfg.require_manifests,
            &pool,
        )
        .map_err(|e| {
            self.signature_failures = self.signature_failures.saturating_add(1);
            format!("plugin {name}: index.json: {e}")
        })
    }
}
