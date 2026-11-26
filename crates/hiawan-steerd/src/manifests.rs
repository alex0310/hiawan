//! Загрузка и проверка `plugin.json` перед запуском плагина-процесса (§7).
//!
//! Манифест обязателен в hardened-режиме (`require_manifests`). Проверяется
//! тождество id имени бинарника, наличие нужного `provides.kinds`, класс
//! (`resident`/`configurator`), совместимость `hiawan-api`, архитектура и
//! путь `helper.prog`. Лимит RSS и лицензия проверяются строгим парсером SDK.

use crate::minisig::ArtifactType;
use crate::plugins::plugin_exec_path;
use crate::verifier::verify_artifact;
use hiawan_plugin_sdk::manifest::{parse_manifest, Manifest, PluginClass};
use std::fs::{self, File};
use std::os::unix::io::AsRawFd;
use std::path::{Path, PathBuf};
use std::string::String;

pub const PLUGIN_MANIFEST_SUFFIX: &str = ".json";
pub const DEFAULT_MANIFEST_DIR: &str = "/usr/libexec/hiawan";

/// Путь к манифесту в заданном каталоге по тому же соглашению, что и у бинарника.
pub fn manifest_path_in(base: &Path, name: &str) -> PathBuf {
    base.join(format!("plugin-{name}{PLUGIN_MANIFEST_SUFFIX}"))
}

/// Путь к подписи манифеста (`ArtifactType::Manifest` в trusted comment).
pub fn sig_path_in(base: &Path, name: &str) -> PathBuf {
    let mut p = manifest_path_in(base, name).into_os_string();
    p.push(".minisig");
    PathBuf::from(p)
}

/// Путь к манифесту в штатном каталоге.
pub fn plugin_manifest_path(name: &str) -> PathBuf {
    manifest_path_in(Path::new(DEFAULT_MANIFEST_DIR), name)
}

/// Путь к подписи манифеста в штатном каталоге.
pub fn manifest_sig_path(name: &str) -> PathBuf {
    sig_path_in(Path::new(DEFAULT_MANIFEST_DIR), name)
}

pub fn load_manifest_in(path: &Path) -> Result<Manifest, String> {
    let text = fs::read_to_string(path).map_err(|e| format!("manifest {}: {e}", path.display()))?;
    parse_manifest(&text).map_err(|e| format!("manifest {}: {e}", path.display()))
}

/// Совместимость `^1.x` — API мажорной версии 1. Форму гарантирует парсер SDK.
pub fn api_compatible(s: &str) -> bool {
    s.strip_prefix("^1.")
        .is_some_and(|r| !r.is_empty() && r.bytes().all(|b| b.is_ascii_digit() || b == b'.'))
}

/// Архитектура хоста в терминах OpenWrt. Ядра x86_64/aarch64 совпадают с
/// именами пакетов; ARM/MIPS сопоставляются с ближайшим поддерживаемым ABI.
pub fn host_arch() -> &'static str {
    match std::env::consts::ARCH {
        "aarch64" => "aarch64_generic",
        "arm" => "arm_cortex-a7",
        // В Rust `target_arch` у mips/mipsel оба равны "mips": различаем
        // по порядку байтов, чтобы не подставить mips_24kc на mipsel-роутере.
        "mips" => {
            if cfg!(target_endian = "little") {
                "mipsel_24kc"
            } else {
                "mips_24kc"
            }
        }
        other => other,
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Expected<'a> {
    pub name: &'a str,
    pub kind: &'a str,
    pub class: PluginClass,
}

pub fn validate(manifest: &Manifest, expected: &Expected<'_>, arch: &str) -> Result<(), String> {
    if manifest.id != expected.name {
        return Err(format!(
            "manifest id '{}' != '{}'",
            manifest.id, expected.name
        ));
    }
    if !manifest.kinds.iter().any(|k| k == expected.kind) {
        return Err(format!(
            "plugin {} не предоставляет kind '{}'",
            expected.name, expected.kind
        ));
    }
    if manifest.class != expected.class {
        return Err(format!(
            "plugin {}: class {:?} != {:?}",
            expected.name, manifest.class, expected.class
        ));
    }
    if !api_compatible(&manifest.hiawan_api) {
        return Err(format!(
            "plugin {}: несовместимый hiawan-api '{}'",
            expected.name, manifest.hiawan_api
        ));
    }
    let want_prog = plugin_exec_path(expected.name);
    if manifest.helper_prog != want_prog.to_string_lossy() {
        return Err(format!(
            "plugin {}: helper.prog '{}' != '{}'",
            expected.name,
            manifest.helper_prog,
            want_prog.display()
        ));
    }
    if !manifest.arch.iter().any(|a| a == arch) {
        return Err(format!(
            "plugin {}: нет поддержки arch '{arch}'",
            expected.name
        ));
    }
    Ok(())
}

/// Полная проверка манифеста из явного пути (для тестов без root).
pub fn check_plugin_in(
    name: &str,
    kind: &str,
    class: PluginClass,
    path: &Path,
    arch: &str,
) -> Result<(), String> {
    let manifest = load_manifest_in(path)?;
    validate(&manifest, &Expected { name, kind, class }, arch)
}

/// Проверить подпись манифеста. При `require=false` отсутствие подписи
/// допускается (в репозитории signing pipeline ещё не настроен), но наличие
/// подписи всегда проверяется криптографически.
pub fn verify_manifest_signature_in(path: &Path, sig: &Path, require: bool) -> Result<(), String> {
    if !sig.exists() {
        return if require {
            Err(format!("manifest {}: нет .minisig", path.display()))
        } else {
            Ok(())
        };
    }
    let file = File::open(path).map_err(|e| format!("manifest {}: open: {e}", path.display()))?;
    verify_artifact(
        file.as_raw_fd(),
        &sig.to_string_lossy(),
        ArtifactType::Manifest,
        0,
    )
    .map(|_| ())
    .map_err(|e| format!("manifest {}: подпись: {e}", path.display()))
}

/// Проверка манифеста и его подписи из заданного каталога.
pub fn check_plugin_signed_at(
    base: &Path,
    name: &str,
    kind: &str,
    class: PluginClass,
    arch: &str,
    require_sig: bool,
) -> Result<(), String> {
    let path = manifest_path_in(base, name);
    check_plugin_in(name, kind, class, &path, arch)?;
    verify_manifest_signature_in(&path, &sig_path_in(base, name), require_sig)
}

pub fn check_plugin_signed(
    name: &str,
    kind: &str,
    class: PluginClass,
    arch: &str,
    require_sig: bool,
) -> Result<(), String> {
    check_plugin_signed_at(
        Path::new(DEFAULT_MANIFEST_DIR),
        name,
        kind,
        class,
        arch,
        require_sig,
    )
}

/// Проверка всех плагинов, которых требует спеку: резидентные из
/// `CompilePlan::plugin_names` плюс короткоживущий `awg`. Вызывается до запуска
/// чего бы то ни было, поэтому неверный `provides.kinds` отклоняет спеку целиком.
pub fn check_spec_plugins_with<F>(
    resident: &[String],
    awg: bool,
    require: bool,
    arch: &str,
    load: F,
) -> Result<(), String>
where
    F: Fn(&str) -> Result<Manifest, String>,
{
    if !require {
        return Ok(());
    }
    for name in resident {
        let manifest = load(name)?;
        validate(
            &manifest,
            &Expected {
                name,
                kind: name,
                class: PluginClass::Resident,
            },
            arch,
        )?;
    }
    if awg {
        let manifest = load("awg")?;
        validate(
            &manifest,
            &Expected {
                name: "awg",
                kind: "awg",
                class: PluginClass::Configurator,
            },
            arch,
        )?;
    }
    Ok(())
}

pub fn check_spec_plugins_signed_with<F, S>(
    resident: &[String],
    awg: bool,
    require: bool,
    arch: &str,
    load: F,
    verify: S,
) -> Result<(), String>
where
    F: Fn(&str) -> Result<Manifest, String>,
    S: Fn(&str) -> Result<(), String>,
{
    check_spec_plugins_with(resident, awg, require, arch, load)?;
    if !require {
        return Ok(());
    }
    for name in resident
        .iter()
        .map(String::as_str)
        .chain(awg.then_some("awg"))
    {
        verify(name)?;
    }
    Ok(())
}

/// Проверка манифестов и подписей всех плагинов спеки из заданного каталога.
pub fn check_spec_plugins_signed_at(
    base: &Path,
    resident: &[String],
    awg: bool,
    require: bool,
    require_sig: bool,
    arch: &str,
) -> Result<(), String> {
    check_spec_plugins_signed_with(
        resident,
        awg,
        require,
        arch,
        |name| load_manifest_in(&manifest_path_in(base, name)),
        |name| {
            verify_manifest_signature_in(
                &manifest_path_in(base, name),
                &sig_path_in(base, name),
                require_sig,
            )
        },
    )
}

pub fn check_spec_plugins_signed(
    resident: &[String],
    awg: bool,
    require: bool,
    require_sig: bool,
    arch: &str,
) -> Result<(), String> {
    check_spec_plugins_signed_at(
        Path::new(DEFAULT_MANIFEST_DIR),
        resident,
        awg,
        require,
        require_sig,
        arch,
    )
}

#[cfg(test)]
#[path = "manifests/tests.rs"]
mod tests;
