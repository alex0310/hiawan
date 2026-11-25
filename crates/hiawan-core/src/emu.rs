//! Контракт эмуляторных профилей (§18 ТЗ). Одна ответственность: описать и
//! проверить профиль `hiawan emu`, не запуская сам эмулятор.
//!
//! Ключевое правило §18: при недоступном эмуляторе проверка обязана вернуть
//! ошибку, а не «OK»/«skipped». Это проверяется здесь, без реального QEMU.

use alloc::format;
use alloc::string::{String, ToString};
use alloc::vec::Vec;
use serde::Deserialize;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum EmuBackend {
    QemuSystem,
    QemuUser,
    LabWired,
}

#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct EmuProfile {
    pub id: String,
    pub backend: EmuBackend,
    pub target: String,
    #[serde(default)]
    pub machine: Option<String>,
    #[serde(default)]
    pub cpu: Option<String>,
    #[serde(default)]
    pub kernel: Option<String>,
    #[serde(default)]
    pub rootfs: Option<String>,
    #[serde(default)]
    pub serial: Option<String>,
    #[serde(default)]
    pub timeout_s: Option<u32>,
    #[serde(default)]
    pub expected_uart: Vec<String>,
    #[serde(default)]
    pub cmd: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum EmuError {
    UnknownBackend(String),
    EmptyId,
    EmptyTarget,
    LabWiredNotForLinux(String),
    BackendUnavailable(String),
    SystemProfileIncomplete(String),
}

impl core::fmt::Display for EmuError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            EmuError::UnknownBackend(s) => write!(f, "неизвестный backend '{}'", s),
            EmuError::EmptyId => write!(f, "пустой id профиля"),
            EmuError::EmptyTarget => write!(f, "пустой target профиля"),
            EmuError::LabWiredNotForLinux(s) => write!(
                f,
                "LabWired не симулирует Linux-роутер (профиль '{}'); используйте QEMU",
                s
            ),
            EmuError::BackendUnavailable(s) => write!(
                f,
                "эмулятор '{}' недоступен: проверка НЕ пройдена (запрещено печатать OK/skipped)",
                s
            ),
            EmuError::SystemProfileIncomplete(s) => {
                write!(f, "system-профиль '{}': нужны kernel и rootfs", s)
            }
        }
    }
}

pub fn parse_profile(input: &str) -> Result<EmuProfile, String> {
    serde_json::from_str(input).map_err(|e| e.to_string())
}

/// Семантическая проверка профиля. `available` — список реально найденных
/// исполняемых файлов эмуляторов; пустой список = явная ошибка.
pub fn validate_profile(profile: &EmuProfile, available: &[&str]) -> Result<(), EmuError> {
    if profile.id.is_empty() {
        return Err(EmuError::EmptyId);
    }
    if profile.target.is_empty() {
        return Err(EmuError::EmptyTarget);
    }
    let binary = backend_binary_for(profile.backend, &profile.target);
    if !available.contains(&binary) {
        return Err(EmuError::BackendUnavailable(binary.to_string()));
    }
    if profile.backend == EmuBackend::LabWired {
        return Err(EmuError::LabWiredNotForLinux(profile.id.clone()));
    }
    if profile.backend == EmuBackend::QemuSystem
        && (profile.kernel.is_none() || profile.rootfs.is_none())
    {
        return Err(EmuError::SystemProfileIncomplete(profile.id.clone()));
    }
    Ok(())
}

/// Имя бинарника, который обязан существовать для backend'а и таргета.
/// System-mode QEMU для aarch64 и mipsel — разные исполняемые файлы.
pub fn backend_binary_for(backend: EmuBackend, target: &str) -> &'static str {
    match backend {
        EmuBackend::QemuSystem => {
            if target.contains("aarch64") || target.contains("armvirt") || target.contains("armsr")
            {
                "qemu-system-aarch64"
            } else {
                "qemu-system-mipsel"
            }
        }
        EmuBackend::QemuUser => "qemu-mipsel-static",
        EmuBackend::LabWired => "labwired",
    }
}

/// Имя бинарника по умолчанию (для обратной совместимости вызовов без target).
pub fn backend_binary(backend: EmuBackend) -> &'static str {
    backend_binary_for(backend, "")
}

/// Проверка «все профили валидны» для `hiawan emu check`.
pub fn validate_all(profiles: &[EmuProfile], available: &[&str]) -> Result<usize, EmuError> {
    for p in profiles {
        validate_profile(p, available)?;
    }
    Ok(profiles.len())
}

// --- CLI `hiawan emu` (ответ на вопрос §16.16) ----------------------------

/// Базовый набор команд. `snapshot` / `compare-trace` / `gdb-stub` сознательно
/// НЕ включены: для отладки под QEMU проще пробросить `-s -S` напрямую.
pub const EMU_COMMANDS: [&str; 4] = ["list", "check", "run", "trace"];
pub const EMU_UART_LOG: &str = "emu/artifacts/uart.log";

/// Структурированный JSON-отчёт в stdout (или `--json` для CI), текстовый
/// UART/console лог — в файл `EMU_UART_LOG` либо stderr.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize)]
pub struct EmuReport {
    pub profile: String,
    pub backend: String,
    pub target: String,
    pub ok: bool,
    pub tests: u32,
    pub failed: u32,
    pub duration_ms: u64,
    pub rss_bytes: u64,
    pub uart_log_path: String,
}

impl EmuReport {
    pub fn to_json(&self) -> String {
        serde_json::to_string(self).unwrap_or_default()
    }

    /// exit-code для CI: 0 только при `ok == true`.
    pub fn exit_code(&self) -> i32 {
        if self.ok {
            0
        } else {
            1
        }
    }

    pub fn render_cli(&self) -> String {
        format!(
            "emu {}: {} ({} тестов, {} мс, RSS {} байт); UART → {}",
            self.profile,
            if self.ok { "OK" } else { "FAIL" },
            self.tests,
            self.duration_ms,
            self.rss_bytes,
            self.uart_log_path
        )
    }
}

pub fn emu_cli_usage() -> String {
    format!(
        "hiawan emu <{}> [--profile <id>] [--json]\n  list   — профили из emu/profiles/*.json\n  check  — быстрая проверка (QEMU user-mode, exit-code + RSS)\n  run    — прогон образа, UART-лог → {}\n  trace  — последняя трассировка UART/шин/регистров\n  --json — структурированный отчёт в stdout",
        EMU_COMMANDS.join("|"),
        EMU_UART_LOG
    )
}

/// Отчёт для `hiawan emu check`: единая точка формирования JSON.
pub fn render_emu_report(
    profile: &str,
    backend: &str,
    target: &str,
    tests: u32,
    failed: u32,
    duration_ms: u64,
    rss_bytes: u64,
) -> EmuReport {
    EmuReport {
        profile: String::from(profile),
        backend: String::from(backend),
        target: String::from(target),
        ok: failed == 0 && tests > 0,
        tests,
        failed,
        duration_ms,
        rss_bytes,
        uart_log_path: String::from(EMU_UART_LOG),
    }
}

#[cfg(test)]
mod tests;
