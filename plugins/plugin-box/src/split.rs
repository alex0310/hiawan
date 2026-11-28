//! Hostname-split для лёгкого среза `plugin-box` (§10.1 ТЗ).
//! Список доменов **внешний**: в бинарник не встраивается и читается только
//! из файла, заданного в конфиге output-а `box.domains_file`.
//! Как и `plugin-fptn`, использует общий парсер SDK.

use hiawan_plugin_sdk::domains as sdk;
use std::string::String;
use std::vec::Vec;

pub fn parse(text: &str) -> Vec<String> {
    sdk::parse(text)
}

/// Пустой путь — не ошибка, а отсутствие split (все соединения идут в upstream).
pub fn load(path: &str) -> Result<Vec<String>, String> {
    sdk::load_optional(path)
}

pub fn is_split(domains: &[String], host: &str) -> bool {
    sdk::is_split(domains, host)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::{SystemTime, UNIX_EPOCH};

    fn temp(name: &str, body: &str) -> (String, std::path::PathBuf) {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let dir = std::env::temp_dir().join(format!("hiawan-box-split-{name}-{nanos}"));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("domains.txt");
        std::fs::write(&path, body).unwrap();
        (path.to_string_lossy().into_owned(), dir)
    }

    #[test]
    fn parses_and_matches_suffixes() {
        let domains = parse("# comment\n*.EXAMPLE.com\n.EXAMPLE.com\n localhost.\n\n");
        assert_eq!(domains, vec!["example.com", "localhost"]);
        assert!(is_split(&domains, "a.example.com"));
        assert!(is_split(&domains, "EXAMPLE.COM."));
        assert!(is_split(&domains, "localhost"));
        assert!(!is_split(&domains, "notexample.com"));
        assert!(!is_split(&domains, ""));
    }

    #[test]
    fn loads_external_file_with_limits() {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        assert!(load("").unwrap().is_empty());
        assert!(load("/no/such/domains.txt").is_err());
        // Каталог открывается, но чтение завершается ошибкой — ветка map_err.
        let dir = std::env::temp_dir().join(format!("hiawan-box-split-dir-{nanos}"));
        std::fs::create_dir_all(&dir).unwrap();
        assert!(load(&dir.to_string_lossy()).is_err());
        let _ = std::fs::remove_dir_all(dir);

        let (path, dir) = temp("ok", "split.example\n");
        assert_eq!(load(&path).unwrap(), vec!["split.example"]);
        let _ = std::fs::remove_dir_all(dir);

        let (big, dir) = temp("big", &"x\n".repeat((sdk::MAX_LIST_BYTES / 2 + 1) as usize));
        assert!(load(&big).is_err());
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn rejects_non_utf8_list() {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let dir = std::env::temp_dir().join(format!("hiawan-box-split-bin-{nanos}"));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("domains.txt");
        std::fs::write(&path, [0xff, 0xfe]).unwrap();
        assert!(load(&path.to_string_lossy()).is_err());
        let _ = std::fs::remove_dir_all(dir);
    }
}
