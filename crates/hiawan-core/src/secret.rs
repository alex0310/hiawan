//! Ссылки на секреты в `spec.json`: `"file:/etc/hiawan/secrets/name"`.
//!
//! Инлайн-значения остаются совместимыми (legacy). Ядро только разбирает
//! ссылку: чтение файла, проверка прав и fail-closed поведение живут в
//! системной обвязке (`hiawan-steerd`).

/// Префикс ссылки на секрет, хранящийся в отдельном файле `0600`.
pub const FILE_PREFIX: &str = "file:";

/// Путь из `file:...` бинарно: только абсолютный, без `..` и без пустоты.
pub fn secret_path(value: &str) -> Option<&str> {
    let path = value.strip_prefix(FILE_PREFIX)?;
    if path.len() > 1 && path.starts_with('/') && !path.contains("..") {
        Some(path)
    } else {
        None
    }
}

/// Признак ссылки на секрет (используется валидаторами ключей).
pub fn is_secret_ref(value: &str) -> bool {
    secret_path(value).is_some()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn secret_path_accepts_only_safe_absolute_paths() {
        assert_eq!(
            secret_path("file:/etc/hiawan/secrets/fptn.token"),
            Some("/etc/hiawan/secrets/fptn.token")
        );
        assert_eq!(secret_path("file:/bad/../path"), None);
        assert_eq!(secret_path("file:relative"), None);
        assert_eq!(secret_path("file:/"), None);
        assert_eq!(secret_path("plain-token"), None);
        assert!(is_secret_ref("file:/etc/hiawan/secrets/awg.key"));
        assert!(!is_secret_ref("plain-token"));
    }
}
