//! Hostname-split для лёгкого среза `plugin-box` (§10.1 ТЗ).
//! Список доменов **внешний**: в бинарник не встраивается и читается только
//! из файла, заданного в конфиге output-а `box.domains_file`.

use std::fs::File;
use std::io::Read;
use std::string::String;
use std::vec::Vec;

pub const MAX_LIST_BYTES: u64 = 1024 * 1024;

/// Нормализовать имя: убрать `*.` и ведущую точку, привести к нижнему регистру.
pub fn normalize(raw: &str) -> String {
    let mut s = raw.trim().trim_start_matches("*.").to_ascii_lowercase();
    while s.starts_with('.') {
        s.remove(0);
    }
    while s.ends_with('.') {
        s.pop();
    }
    s
}

/// Разбор списка: комментарии и пустые строки отбрасываются, дубликаты — тоже.
pub fn parse(text: &str) -> Vec<String> {
    let mut out = Vec::new();
    for line in text.lines() {
        let raw = line.trim();
        if raw.is_empty() || raw.starts_with('#') {
            continue;
        }
        let domain = normalize(raw);
        if !domain.is_empty() && !out.contains(&domain) {
            out.push(domain);
        }
    }
    out
}

/// Загрузить список с жёстким лимитом размера. Пустой путь — не ошибка,
/// а отсутствие split (все соединения идут через upstream как раньше).
pub fn load(path: &str) -> Result<Vec<String>, String> {
    if path.trim().is_empty() {
        return Ok(Vec::new());
    }
    let mut file = File::open(path).map_err(|e| format!("{path}: {e}"))?;
    let mut buf = Vec::new();
    file.by_ref()
        .take(MAX_LIST_BYTES.saturating_add(1))
        .read_to_end(&mut buf)
        .map_err(|e| format!("{path}: {e}"))?;
    if buf.len() as u64 > MAX_LIST_BYTES {
        return Err(format!("{path}: список доменов слишком большой"));
    }
    let text = String::from_utf8(buf).map_err(|e| format!("{path}: {e}"))?;
    Ok(parse(&text))
}

/// Точное совпадение или суффикс домена (`example.com` ловит `a.example.com`).
pub fn is_split(domains: &[String], host: &str) -> bool {
    let host = normalize(host);
    if host.is_empty() {
        return false;
    }
    domains.iter().any(|d| {
        if d == &host {
            return true;
        }
        match host.strip_suffix(d) {
            Some(prefix) => prefix.ends_with('.'),
            None => false,
        }
    })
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

        let (big, dir) = temp("big", &"x\n".repeat((MAX_LIST_BYTES / 2 + 1) as usize));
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
