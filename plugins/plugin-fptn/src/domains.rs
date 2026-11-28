//! Список доменов split-tunnel читается **только из внешнего файла**
//! (`split_tunnel_domains_file` в спеке / аргумент CLI). В бинарник список
//! не встраивается: см. §4/§10.1 ТЗ и `docs/spec.md`.
//! Парсер вынесен в `hiawan-plugin-sdk::domains` и используется также
//! `plugin-box`, чтобы не расходились normalise/suffix-семантики.

use hiawan_plugin_sdk::domains as sdk;
use std::string::String;
use std::vec::Vec;

pub const DEFAULT_DOMAINS_FILE: &str = "/etc/hiawan/fptn-split-domains.txt";

pub fn parse_domains(text: &str) -> Vec<String> {
    sdk::parse(text)
}

/// Отказ — явный, без fallback к встроенным доменам (иначе politics
/// split-tunnel тихо отличается от спеки).
pub fn load_domains(path: &str) -> Result<Vec<String>, String> {
    sdk::load(path)
}

pub fn render_domains(domains: &[String]) -> String {
    sdk::render(domains)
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
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("domains.txt");
        std::fs::write(&path, body).unwrap();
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
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn render_produces_one_domain_per_line() {
        let two = vec!["example.com".to_string(), "test.org".to_string()];
        assert_eq!(render_domains(&two), "example.com\ntest.org\n");
        assert_eq!(render_domains(&[]), "\n");
    }
}
