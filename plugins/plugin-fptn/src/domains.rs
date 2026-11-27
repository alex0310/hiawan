//! Список доменов split-tunnel читается **только из внешнего файла**
//! (`split_tunnel_domains_file` в спеке / аргумент CLI). В бинарник список
//! не встраивается: см. §4/§10.1 ТЗ и `docs/spec.md`.

use std::fs;
use std::string::String;
use std::vec::Vec;

pub const DEFAULT_DOMAINS_FILE: &str = "/etc/hiawan/fptn-split-domains.txt";

/// Нормализованная строка: комментарии/пустоты отбрасываются, регистр и
/// префикс `*.` снимаются — как в эталонном `domains.rs`.
pub fn parse_domains(text: &str) -> Vec<String> {
    let mut out = Vec::new();
    for line in text.lines() {
        let raw = line.trim();
        if raw.is_empty() || raw.starts_with('#') {
            continue;
        }
        let mut domain = raw.trim_start_matches("*.").to_ascii_lowercase();
        if domain.starts_with('.') {
            domain.remove(0);
        }
        if !domain.is_empty() && !out.contains(&domain) {
            out.push(domain);
        }
    }
    out
}

/// Загрузить внешний файл списка. Отказ — явный, без fallback к встроенным
/// доменам (иначе politics split-tunnel тихо отличается от спеки).
pub fn load_domains(path: &str) -> Result<Vec<String>, String> {
    if path.trim().is_empty() {
        return Err("путь к файлу доменов не задан".to_string());
    }
    let text = fs::read_to_string(path).map_err(|e| format!("{path}: {e}"))?;
    Ok(parse_domains(&text))
}

/// Печать по домену на строку (эталонный `--print-split-tunnel-domains`).
pub fn render_domains(domains: &[String]) -> String {
    let mut out = domains.join("\n");
    out.push('\n');
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::{SystemTime, UNIX_EPOCH};

    fn temp_file(name: &str, body: &str) -> (String, std::path::PathBuf) {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let dir = std::env::temp_dir().join(format!("hiawan-domains-{name}-{nanos}"));
        fs::create_dir_all(&dir).unwrap();
        let path = dir.join("domains.txt");
        fs::write(&path, body).unwrap();
        (path.to_string_lossy().into_owned(), dir)
    }

    #[test]
    fn parses_external_list_and_skips_comments() {
        let domains = parse_domains("# comment\n*.EXAMPLE.com\n  .Test.ORG \n\nfoo.example\n");
        assert_eq!(
            domains,
            vec![
                "example.com".to_string(),
                "test.org".to_string(),
                "foo.example".to_string()
            ]
        );
    }

    #[test]
    fn loads_file_and_reports_failures() {
        let (path, dir) = temp_file("ok", "# list\nexample.com\n");
        assert_eq!(
            load_domains(&path).unwrap(),
            vec!["example.com".to_string()]
        );
        assert!(load_domains("").is_err());
        assert!(load_domains("/no/such/domains.txt").is_err());
        let _ = fs::remove_dir_all(dir);
    }

    #[test]
    fn render_produces_one_domain_per_line() {
        let two = vec!["example.com".to_string(), "test.org".to_string()];
        assert_eq!(render_domains(&two), "example.com\ntest.org\n");
        assert_eq!(render_domains(&[]), "\n");
    }
}
