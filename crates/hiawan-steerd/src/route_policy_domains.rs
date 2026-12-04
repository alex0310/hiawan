//! Разбор доменов из файлов списков и предупреждения о несовместимых записях.

use std::path::{Path, PathBuf};

pub(crate) fn resolve_path(base: &Path, file: &str) -> PathBuf {
    let p = Path::new(file);
    if p.is_absolute() {
        p.to_path_buf()
    } else {
        base.join(p)
    }
}

/// Строки файла списка: комментарии и пустые строки отбрасываются.
/// Списки Zapret2 поддерживают `!domain` как исключение, но Hiawan
/// сопоставляет домены буквально — такая запись никогда не сработает.
/// Отфильтровываем её и делаем предупреждение заметным в `apply`.
pub(crate) fn list_domains(text: &str, label: &str, warnings: &mut Vec<String>) -> Vec<String> {
    parse_domains(text)
        .into_iter()
        .filter(|domain| {
            if domain.starts_with('!') {
                warnings.push(format!(
                    "{label}: запись '{domain}' с префиксом '!' не будет сопоставляться — уберите '!'"
                ));
                false
            } else {
                true
            }
        })
        .collect()
}

pub fn parse_domains(text: &str) -> Vec<String> {
    text.lines()
        .map(str::trim)
        .filter(|s| !s.is_empty() && !s.starts_with('#'))
        .map(ToString::to_string)
        .collect()
}
