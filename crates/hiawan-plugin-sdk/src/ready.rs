//! Контракт готовности резидентного плагина.
//!
//! Плагин обязан записать маркер сразу после того, как socket/cfg готовы; супервизор
//! не переводит процесс в `Running` до появления маркера. Маркер содержит PID
//! и имеет режим 0600, чтобы не раскрывать окружение другим пользователям.

use std::io;
use std::path::{Path, PathBuf};

/// Путь маркера готовности рядом с UDS плагина.
pub fn marker_path(plugin_sock: &str) -> PathBuf {
    let mut path = PathBuf::from(plugin_sock);
    let name = path
        .file_name()
        .map(|s| format!("{}.ready", s.to_string_lossy()))
        .unwrap_or_else(|| "plugin.ready".to_string());
    path.set_file_name(name);
    path
}

/// Записать маркер готовности. Атомарно заменяет предыдущий файл.
pub fn mark_ready(plugin_sock: &str) -> io::Result<()> {
    let path = marker_path(plugin_sock);
    let tmp = path.with_extension(format!("ready.{}", std::process::id()));
    std::fs::write(&tmp, std::process::id().to_string())?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&tmp, std::fs::Permissions::from_mode(0o600))?;
    }
    std::fs::rename(tmp, path)
}

/// Удалить маркер (вызывается супервизором перед запуском/при остановке).
pub fn clear_ready(plugin_sock: &str) {
    let _ = std::fs::remove_file(marker_path(plugin_sock));
}

/// Есть ли маркер готовности (для супервизора и диагностики).
pub fn is_ready(plugin_sock: &str) -> bool {
    Path::new(&marker_path(plugin_sock)).exists()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn marker_path_is_derived_from_socket() {
        assert_eq!(
            marker_path("/run/hiawan/plugins/fptn.sock"),
            PathBuf::from("/run/hiawan/plugins/fptn.sock.ready")
        );
        assert_eq!(marker_path(""), PathBuf::from("plugin.ready"));
    }

    #[test]
    fn ready_lifecycle_in_temp_dir() {
        let dir = std::env::temp_dir().join(format!("hiawan-ready-{}", std::process::id()));
        let _ = std::fs::create_dir_all(&dir);
        let sock = dir.join("x.sock").to_string_lossy().to_string();
        clear_ready(&sock);
        assert!(!is_ready(&sock));
        mark_ready(&sock).unwrap();
        assert!(is_ready(&sock));
        let body = std::fs::read_to_string(marker_path(&sock)).unwrap();
        assert_eq!(body, std::process::id().to_string());
        clear_ready(&sock);
        assert!(!is_ready(&sock));
        let _ = std::fs::remove_dir_all(dir);
    }
}
