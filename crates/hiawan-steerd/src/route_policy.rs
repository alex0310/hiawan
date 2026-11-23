//! Построение политики «домен → route_id» из спеки (системная обвязка ядра).
//! Читает файлы списков доменов, но не меняет состояние: результат применяется
//! в `SteerEngine` только после успешного `apply` спеки.

use crate::plugins::extract_fptn_configs;
use hiawan_core::dns_cache::ROUTE_ID_WARP;
use hiawan_core::model::{OutputKind, Spec};
use hiawan_core::route_policy::RoutePolicy;
use hiawan_core::spec::parse_spec;
use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};
use std::string::{String, ToString};
use std::vec::Vec;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BuildResult {
    pub policy: RoutePolicy,
    pub warnings: Vec<String>,
}

/// Собрать политику из файла спеки. Ошибка чтения/разбора не меняет политику
/// вызывающего: возвращается политика по умолчанию и предупреждение.
pub fn build_from_spec(spec_path: &Path) -> BuildResult {
    let text = match fs::read_to_string(spec_path) {
        Ok(t) => t,
        Err(e) => {
            return BuildResult {
                policy: RoutePolicy::new(ROUTE_ID_WARP),
                warnings: vec![format!(
                    "не удалось прочитать спеку {}: {}",
                    spec_path.display(),
                    e
                )],
            }
        }
    };
    let base = spec_path.parent().unwrap_or_else(|| Path::new("/"));
    build_from_text(&text, base)
}

/// Чистая сборка из текста спеки: `base` — каталог для относительных `domains_file`.
pub fn build_from_text(text: &str, base: &Path) -> BuildResult {
    let spec = match parse_spec(text) {
        Ok(s) => s,
        Err(e) => {
            return BuildResult {
                policy: RoutePolicy::new(ROUTE_ID_WARP),
                warnings: vec![format!("не удалось разобрать спеку: {e}")],
            }
        }
    };
    build_from_parsed(&spec, base)
}

fn build_from_parsed(spec: &Spec, base: &Path) -> BuildResult {
    let mut warnings = Vec::new();
    let fptn = extract_fptn_configs(spec);
    let mut routes: BTreeMap<String, u8> = BTreeMap::new();
    for (name, output) in &spec.outputs {
        let route_id = match output.kind {
            OutputKind::Direct => Some(0u8),
            OutputKind::Plugin if output.plugin.as_deref() == Some("fptn") => fptn
                .iter()
                .find(|c| c.output_name == *name)
                .map(|c| c.route_id),
            _ => None,
        };
        if let Some(id) = route_id {
            routes.insert(name.clone(), id);
        }
    }

    let mut default_route = ROUTE_ID_WARP;
    let mut domains: Vec<(String, u8)> = Vec::new();
    for rule in &spec.rules {
        let route_id = match routes.get(&rule.out) {
            Some(id) => *id,
            None => continue,
        };
        let Some(to) = &rule.to else { continue };
        for item in to.items() {
            if item == "all" {
                default_route = route_id;
                continue;
            }
            let Some(list) = spec.lists.get(item) else {
                continue;
            };
            let Some(file) = &list.domains_file else {
                continue;
            };
            let path = resolve_path(base, file);
            match fs::read_to_string(&path) {
                Ok(text) => {
                    for domain in parse_domains(&text) {
                        domains.push((domain, route_id));
                    }
                }
                Err(e) => warnings.push(format!(
                    "список '{item}': не удалось прочитать {}: {}",
                    path.display(),
                    e
                )),
            }
        }
    }

    let mut policy = RoutePolicy::new(default_route);
    for (domain, route_id) in domains {
        policy.add_domain(&domain, route_id);
    }
    BuildResult { policy, warnings }
}

fn resolve_path(base: &Path, file: &str) -> PathBuf {
    let p = Path::new(file);
    if p.is_absolute() {
        p.to_path_buf()
    } else {
        base.join(p)
    }
}

/// Строки файла списка: комментарии и пустые строки отбрасываются.
pub fn parse_domains(text: &str) -> Vec<String> {
    text.lines()
        .map(str::trim)
        .filter(|s| !s.is_empty() && !s.starts_with('#'))
        .map(ToString::to_string)
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn temp_dir(name: &str) -> PathBuf {
        let p = std::env::temp_dir().join(format!("hiawan-route-policy-{name}"));
        let _ = fs::remove_dir_all(&p);
        fs::create_dir_all(&p).unwrap();
        p
    }

    #[test]
    fn parse_domains_skips_comments_and_blanks() {
        let got = parse_domains(" # comment\n\n  EXAMPLE.COM.  \nsub.example\n");
        assert_eq!(got, vec!["EXAMPLE.COM.", "sub.example"]);
    }

    #[test]
    fn lists_map_to_fptn_route_and_all_to_default() {
        let dir = temp_dir("map");
        fs::write(dir.join("vpn.txt"), "ifconfig.me\n2ip.ru\n").unwrap();
        let spec = r#"{
          "version":2,
          "lan":{"devices":["br-lan"]},
          "lists":{"vpn":{"domains_file":"vpn.txt"}},
          "outputs":{
            "direct":{"kind":"direct"},
            "fptn":{"kind":"plugin","plugin":"fptn","access_token":"x"}
          },
          "plugins":{"allow":["fptn"]},
          "rules":[
            {"name":"vpn","out":"fptn","to":["vpn"]},
            {"name":"all","out":"direct","to":["all"]}
          ]
        }"#;
        let out = build_from_text(spec, &dir);
        assert!(out.warnings.is_empty(), "{:?}", out.warnings);
        assert_eq!(out.policy.default_route_id(), 0);
        assert_eq!(out.policy.route_id_for("ifconfig.me"), 1);
        assert_eq!(out.policy.route_id_for("www.2ip.ru"), 1);
        assert_eq!(out.policy.route_id_for("unknown.example"), 0);
        assert_eq!(out.policy.len(), 2);
        let _ = fs::remove_dir_all(dir);
    }

    #[test]
    fn missing_domain_file_is_a_warning_not_a_failure() {
        let dir = temp_dir("missing");
        let spec = r#"{
          "version":2,
          "lan":{"devices":["br-lan"]},
          "lists":{"vpn":{"domains_file":"nope.txt"}},
          "outputs":{"direct":{"kind":"direct"},
            "fptn":{"kind":"plugin","plugin":"fptn","access_token":"x"}},
          "plugins":{"allow":["fptn"]},
          "rules":[{"name":"vpn","out":"fptn","to":["vpn"]}]
        }"#;
        let out = build_from_text(spec, &dir);
        assert_eq!(out.warnings.len(), 1);
        assert!(out.policy.is_empty());
        assert_eq!(out.policy.default_route_id(), ROUTE_ID_WARP);
        let _ = fs::remove_dir_all(dir);
    }

    #[test]
    fn bad_spec_text_keeps_default_policy() {
        let out = build_from_text("not json", Path::new("/tmp"));
        assert_eq!(out.policy.default_route_id(), ROUTE_ID_WARP);
        assert_eq!(out.warnings.len(), 1);
    }
}
