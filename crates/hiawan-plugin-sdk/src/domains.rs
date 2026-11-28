//! Общий парсер внешних списков доменов для резидентных плагинов (§4/§10.1).
//! Список никогда не встраивается в бинарник: только файл, заданный в конфиге.

use std::fs::File;
use std::io::Read;
use std::string::{String, ToString};
use std::vec::Vec;

pub const MAX_LIST_BYTES: u64 = 1024 * 1024;

/// Убрать `*.`/ведущую и ведомую точку, привести к нижнему регистру.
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

/// Комментарии и пустоты отбрасываются, дубликаты — тоже.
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

fn read(path: &str) -> Result<Vec<String>, String> {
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

/// Обязательный файл: пустой путь — ошибка (семантика `plugin-fptn`).
pub fn load(path: &str) -> Result<Vec<String>, String> {
    if path.trim().is_empty() {
        return Err("путь к файлу доменов не задан".to_string());
    }
    read(path)
}

/// Необязательный файл: пустой путь — пустой список (семантика `plugin-box`).
pub fn load_optional(path: &str) -> Result<Vec<String>, String> {
    if path.trim().is_empty() {
        return Ok(Vec::new());
    }
    read(path)
}

/// Точное совпадение или доменный суффикс.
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

/// Печать по домену на строку (`--print-split-tunnel-domains`).
pub fn render(domains: &[String]) -> String {
    let mut out = domains.join("\n");
    out.push('\n');
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::{SystemTime, UNIX_EPOCH};

    fn temp(name: &str, body: &[u8]) -> (String, std::path::PathBuf) {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let dir = std::env::temp_dir().join(format!("hiawan-sdk-domains-{name}-{nanos}"));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("domains.txt");
        std::fs::write(&path, body).unwrap();
        (path.to_string_lossy().into_owned(), dir)
    }

    #[test]
    fn parses_normalizes_and_matches() {
        let list = parse("# c\n*.EXAMPLE.com\n.Test.ORG.\n\nexample.com\n");
        assert_eq!(list, vec!["example.com", "test.org"]);
        assert!(is_split(&list, "a.example.com"));
        assert!(is_split(&list, "EXAMPLE.COM."));
        assert!(!is_split(&list, "notexample.com"));
        assert!(!is_split(&list, ""));
        assert_eq!(render(&list), "example.com\ntest.org\n");
        assert_eq!(render(&[]), "\n");
    }

    #[test]
    fn loads_required_and_optional_lists() {
        assert!(load("").is_err());
        assert!(load_optional("").unwrap().is_empty());
        assert!(load("/no/such/domains.txt").is_err());
        let (path, dir) = temp("ok", b"split.example\n");
        assert_eq!(load(&path).unwrap(), vec!["split.example"]);
        assert_eq!(load_optional(&path).unwrap(), vec!["split.example"]);
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn rejects_oversized_non_utf8_and_unreadable() {
        let (big, dir) = temp(
            "big",
            "x\n".repeat((MAX_LIST_BYTES / 2 + 1) as usize).as_bytes(),
        );
        assert!(load(&big).is_err());
        let _ = std::fs::remove_dir_all(dir);
        let (bad, dir) = temp("bad", &[0xff, 0xfe]);
        assert!(load(&bad).is_err());
        let _ = std::fs::remove_dir_all(dir);
        let dir = std::env::temp_dir().join(format!(
            "hiawan-sdk-domains-dir-{}",
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        assert!(load(&dir.to_string_lossy()).is_err());
        let _ = std::fs::remove_dir_all(dir);
    }
}
