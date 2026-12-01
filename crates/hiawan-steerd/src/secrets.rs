//! Fail-closed резолвер секретов `file:...` для конфигурации плагинов.
//!
//! Инлайн-значения (legacy) проходят без изменений. Ссылка читается только
//! из обычного файла с правами не шире `0600`; пустой файл, отсутствие файла
//! или симлинк — ошибка apply, а не тихий пустой токен.

use hiawan_core::secret;
use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::string::{String, ToString};

/// Каталог секретов Hiawan (создаётся с режимом `0700`).
pub const SECRETS_DIR: &str = "/etc/hiawan/secrets";

/// Имя файла секретов: только безопасные символы, без разделителей пути.
pub fn valid_name(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= 64
        && !name.starts_with('.')
        && !name.ends_with('.')
        && !name.contains("..")
        && name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-' | b'.'))
}

/// Абсолютный путь секрета по имени (`/etc/hiawan/secrets/<name>`).
pub fn file_path(name: &str) -> Option<String> {
    valid_name(name).then(|| format!("{SECRETS_DIR}/{name}"))
}

/// Путь секрета внутри заданного каталога спеки (`<base>/secrets/<name>`).
pub fn path_in(base: &Path, name: &str) -> Option<PathBuf> {
    valid_name(name).then(|| base.join("secrets").join(name))
}

/// Зарезолвить значение из спеки: `file:` → содержимое файла, иначе как есть.
pub fn resolve(value: &str) -> Result<String, String> {
    let Some(path) = secret::secret_path(value) else {
        return Ok(value.to_string());
    };
    let meta = match fs::symlink_metadata(path) {
        Ok(m) => m,
        Err(e) => return Err(format!("секрет {path}: {e}")),
    };
    if !meta.file_type().is_file() {
        return Err(format!("секрет {path}: не обычный файл"));
    }
    let mode = meta.permissions().mode() & 0o777;
    if mode & 0o077 != 0 {
        return Err(format!("секрет {path}: слишком открыт ({mode:04o})"));
    }
    let text = match fs::read_to_string(path) {
        Ok(t) => t,
        Err(e) => return Err(format!("секрет {path}: {e}")),
    };
    let trimmed = text.trim();
    if trimmed.is_empty() {
        return Err(format!("секрет {path}: пуст"));
    }
    Ok(trimmed.to_string())
}

/// Проверка, что путь лежит внутри каталога секретов (защита от подмены).
pub fn is_secret_file(path: &str) -> bool {
    Path::new(path)
        .parent()
        .and_then(Path::to_str)
        .is_some_and(|p| p == SECRETS_DIR)
}

#[cfg(test)]
#[path = "secrets/tests.rs"]
mod tests;
