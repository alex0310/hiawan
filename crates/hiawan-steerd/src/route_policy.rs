//! Построение политики «домен → route_id» из спеки (системная обвязка ядра).
//! Читает файлы списков доменов, но не меняет состояние: результат применяется
//! в `SteerEngine` только после успешного `apply` спеки.

#[path = "route_policy_domains.rs"]
mod route_policy_domains;
use crate::plugins::extract_fptn_configs;
use crate::rtnetlink::{parse_ipv4, parse_ipv6};
use hiawan_core::dns_cache::ROUTE_ID_WARP;
use hiawan_core::model::{OutputKind, Spec};
use hiawan_core::route_policy::{Cidr, RoutePolicy};
use hiawan_core::spec::parse_spec;
pub use route_policy_domains::parse_domains;
use route_policy_domains::{list_domains, resolve_path};
use std::collections::BTreeMap;
use std::fs;
use std::path::Path;
use std::string::String;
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
    let base = spec_path.parent().unwrap_or(Path::new("/"));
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
    // Единый источник desync-марки — spec.external.desync_marks (уже в схеме).
    let desync_mark = spec
        .external
        .as_ref()
        .and_then(|e| {
            e.desync_marks
                .iter()
                .find_map(|m| hiawan_core::mark::parse_mark(m))
        })
        .unwrap_or(0);
    let mut desync_domains: Vec<String> = Vec::new();
    for rule in &spec.rules {
        let route_id = match routes.get(&rule.out) {
            Some(id) => *id,
            None => continue,
        };
        let Some(to) = &rule.to else {
            // Правило без `to` означает «всё» — ровно как в explain/compile.
            default_route = route_id;
            continue;
        };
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
                    let label = format!("список '{item}'");
                    for domain in list_domains(&text, &label, &mut warnings) {
                        if desync_mark != 0 && routes.get(&rule.out).copied() == Some(0u8) {
                            desync_domains.push(domain.clone());
                        }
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
    for domain in desync_domains {
        policy.add_desync_domain(&domain, desync_mark);
    }
    apply_split_tunnel(&mut policy, &fptn, base, &mut warnings);
    BuildResult { policy, warnings }
}

/// Поведенческий split-tunnel: режим `include` добавляет домены в туннель,
/// `exclude` (значение по умолчанию) — делает туннель маршрутом по умолчанию и
/// отправляет перечисленные домены в WAN. Сети-исключения действуют в обоих
/// режимах: движок выставляет для них принудительный route 0.
fn apply_split_tunnel(
    policy: &mut RoutePolicy,
    fptn: &[crate::plugins::FptnPluginConfig],
    base: &Path,
    warnings: &mut Vec<String>,
) {
    let mut direct_networks = Vec::new();
    for cfg in fptn.iter().filter(|c| c.enable_split_tunnel) {
        let include = cfg.split_tunnel_mode.eq_ignore_ascii_case("include");
        if cfg.split_tunnel_domains_file.is_empty() {
            warnings.push(format!(
                "fptn '{}': enable_split_tunnel без split_tunnel_domains_file",
                cfg.output_name
            ));
        } else {
            let path = resolve_path(base, &cfg.split_tunnel_domains_file);
            match fs::read_to_string(&path) {
                Ok(text) => {
                    let label = format!("fptn '{}': split-tunnel", cfg.output_name);
                    let domains = list_domains(&text, &label, warnings);
                    if domains.is_empty() {
                        warnings.push(format!(
                            "fptn '{}': пустой список доменов {}",
                            cfg.output_name,
                            path.display()
                        ));
                    }
                    let count = domains.len();
                    for domain in domains {
                        policy.add_domain(&domain, if include { cfg.route_id } else { 0 });
                    }
                    // Пустой список не должен отправлять в туннель весь трафик.
                    if !include && count > 0 {
                        policy.set_default_route(cfg.route_id);
                    }
                }
                Err(e) => warnings.push(format!(
                    "fptn '{}': не удалось прочитать {}: {}",
                    cfg.output_name,
                    path.display(),
                    e
                )),
            }
        }
        for net in &cfg.exclude_tunnel_networks {
            match parse_cidr(net) {
                Ok(cidr) => direct_networks.push(cidr),
                Err(_) => warnings.push(format!(
                    "fptn '{}': некорректная сеть-исключение '{net}'",
                    cfg.output_name
                )),
            }
        }
    }
    policy.set_direct_networks(direct_networks);
}

fn parse_cidr(s: &str) -> Result<Cidr, crate::rtnetlink::RtError> {
    if s.contains(':') {
        let (prefix, bytes) = parse_ipv6(s)?;
        Ok(Cidr::new_v6(bytes, prefix))
    } else {
        let (prefix, bytes) = parse_ipv4(s)?;
        Ok(Cidr::new_v4(bytes, prefix))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use hiawan_core::dns_cache::IpAddr;
    use std::path::PathBuf;

    fn temp_dir(name: &str) -> PathBuf {
        let p = std::env::temp_dir().join(format!("hiawan-route-policy-{name}"));
        let _ = fs::remove_dir_all(&p);
        fs::create_dir_all(&p).unwrap();
        p
    }

    #[test]
    fn bang_entries_warn_and_are_not_added() {
        let dir = temp_dir("bang");
        fs::write(dir.join("list.txt"), "!excluded.com\nyoutube.com\n").unwrap();
        let spec = r#"{
          "version":2,"lan":{"devices":["br-lan"]},
          "lists":{"l":{"domains_file":"list.txt"}},
          "outputs":{"direct":{"kind":"direct"}},
          "rules":[{"name":"list-l","to":"l","out":"direct"}]
        }"#;
        let built = build_from_text(spec, &dir);
        assert!(built.warnings.iter().any(|w| w.contains("!excluded.com")));
        assert_eq!(
            built.policy.route_id_for("excluded.com"),
            built.policy.default_route_id()
        );
        assert_eq!(built.policy.route_id_for("youtube.com"), 0);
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
        assert_eq!(out.policy.route_id_for("ifconfig.me"), 2);
        assert_eq!(out.policy.route_id_for("www.2ip.ru"), 2);
        assert_eq!(out.policy.route_id_for("unknown.example"), 0);
        assert_eq!(out.policy.len(), 2);
        let _ = fs::remove_dir_all(dir);
    }

    #[test]
    fn split_include_adds_domains_to_fptn_route() {
        let dir = temp_dir("split-include");
        fs::write(dir.join("split.txt"), "# comment\nsplit.example\n").unwrap();
        let spec = r#"{
          "version":2,
          "lan":{"devices":["br-lan"]},
          "outputs":{
            "direct":{"kind":"direct"},
            "fptn":{"kind":"plugin","plugin":"fptn","access_token":"x",
              "enable_split_tunnel":true,"split_tunnel_mode":"include",
              "split_tunnel_domains_file":"split.txt"}
          },
          "plugins":{"allow":["fptn"]},
          "rules":[{"name":"all","out":"direct","to":["all"]}]
        }"#;
        let out = build_from_text(spec, &dir);
        assert!(out.warnings.is_empty(), "{:?}", out.warnings);
        assert_eq!(out.policy.default_route_id(), 0);
        assert_eq!(out.policy.route_id_for("www.split.example"), 2);
        assert_eq!(out.policy.route_id_for("unknown.example"), 0);
        let _ = fs::remove_dir_all(dir);
    }

    #[test]
    fn split_exclude_makes_tunnel_default_and_domains_direct() {
        let dir = temp_dir("split-exclude");
        fs::write(dir.join("split.txt"), "split.example\n").unwrap();
        let spec = r#"{
          "version":2,
          "lan":{"devices":["br-lan"]},
          "lists":{"vpn":{"domains_file":"split.txt"}},
          "outputs":{
            "direct":{"kind":"direct"},
            "fptn":{"kind":"plugin","plugin":"fptn","access_token":"x",
              "enable_split_tunnel":true,"split_tunnel_mode":"exclude",
              "split_tunnel_domains_file":"split.txt"}
          },
          "plugins":{"allow":["fptn"]},
          "rules":[
            {"name":"vpn","out":"fptn","to":["vpn"]},
            {"name":"all","out":"direct","to":["all"]}
          ]
        }"#;
        let out = build_from_text(spec, &dir);
        assert!(out.warnings.is_empty(), "{:?}", out.warnings);
        assert_eq!(out.policy.default_route_id(), 2);
        assert_eq!(out.policy.route_id_for("split.example"), 0);
        assert_eq!(out.policy.route_id_for("www.split.example"), 0);
        assert_eq!(out.policy.route_id_for("unknown.example"), 2);
        let _ = fs::remove_dir_all(dir);
    }

    #[test]
    fn empty_exclude_list_keeps_direct_default() {
        let dir = temp_dir("split-empty");
        fs::write(dir.join("split.txt"), "# only a comment\n").unwrap();
        let spec = r#"{
          "version":2,
          "lan":{"devices":["br-lan"]},
          "outputs":{
            "direct":{"kind":"direct"},
            "fptn":{"kind":"plugin","plugin":"fptn","access_token":"x",
              "enable_split_tunnel":true,"split_tunnel_mode":"exclude",
              "split_tunnel_domains_file":"split.txt"}
          },
          "plugins":{"allow":["fptn"]},
          "rules":[{"name":"all","out":"direct","to":["all"]}]
        }"#;
        let out = build_from_text(spec, &dir);
        assert_eq!(out.warnings.len(), 1);
        assert!(out.warnings[0].contains("пустой список доменов"));
        assert_eq!(out.policy.default_route_id(), 0);
        assert_eq!(out.policy.route_id_for("unknown.example"), 0);
        let _ = fs::remove_dir_all(dir);
    }

    #[test]
    fn split_network_exceptions_and_invalid_cidr() {
        let dir = temp_dir("split-nets");
        fs::write(dir.join("split.txt"), "split.example\n").unwrap();
        let spec = r#"{
          "version":2,
          "lan":{"devices":["br-lan"]},
          "outputs":{
            "direct":{"kind":"direct"},
            "fptn":{"kind":"plugin","plugin":"fptn","access_token":"x",
              "enable_split_tunnel":true,"split_tunnel_mode":"include",
              "split_tunnel_domains_file":"split.txt",
              "exclude_tunnel_networks":["10.0.0.0/8","2001:db8::/32","bad-cidr"]}
          },
          "plugins":{"allow":["fptn"]},
          "rules":[{"name":"all","out":"direct","to":["all"]}]
        }"#;
        let out = build_from_text(spec, &dir);
        assert_eq!(out.warnings.len(), 1);
        assert!(out.warnings[0].contains("bad-cidr"), "{:?}", out.warnings);
        assert_eq!(
            out.policy.route_id_for_addr(&IpAddr::V4([10, 1, 2, 3])),
            Some(0)
        );
        let mut v6 = [0u8; 16];
        v6[..4].copy_from_slice(&[0x20, 0x01, 0x0d, 0xb8]);
        assert_eq!(out.policy.route_id_for_addr(&IpAddr::V6(v6)), Some(0));
        assert_eq!(
            out.policy.route_id_for_addr(&IpAddr::V4([11, 1, 2, 3])),
            None
        );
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
    fn build_from_spec_reads_file_and_reports_missing_file() {
        let dir = temp_dir("from-file");
        let path = dir.join("spec.json");
        fs::write(
            &path,
            r#"{
          "version":2,"lan":{"devices":["br-lan"]},
          "outputs":{"direct":{"kind":"direct"}},
          "rules":[{"name":"all","out":"direct","to":["all"]}]
        }"#,
        )
        .unwrap();
        let out = build_from_spec(&path);
        assert!(out.warnings.is_empty(), "{:?}", out.warnings);
        assert_eq!(out.policy.default_route_id(), 0);

        let missing = build_from_spec(&dir.join("missing.json"));
        assert_eq!(missing.policy.default_route_id(), ROUTE_ID_WARP);
        assert_eq!(missing.warnings.len(), 1);
        assert!(missing.warnings[0].contains("не удалось прочитать спеку"));
        let _ = fs::remove_dir_all(dir);
    }

    #[test]
    fn bad_spec_text_keeps_default_policy() {
        let out = build_from_text("not json", Path::new("/tmp"));
        assert_eq!(out.policy.default_route_id(), ROUTE_ID_WARP);
        assert_eq!(out.warnings.len(), 1);
    }

    #[test]
    fn external_desync_marks_are_applied_to_direct_list_rules() {
        let spec = r#"{
            "version":2,
            "lan":{"devices":["br-lan"]},
            "outputs":{"direct":{"kind":"direct"}},
            "lists":{"youtube":{"domains_file":"lists/youtube.txt"}},
            "rules":[
                {"name":"all","to":"all","out":"direct"},
                {"name":"list-youtube","to":"youtube","out":"direct"}
            ],
            "external":{"desync_marks":["0x40000000"]}
        }"#;
        let dir = std::env::temp_dir().join(format!("hiawan-desync-test-{}", std::process::id()));
        let _ = std::fs::create_dir_all(dir.join("lists"));
        std::fs::write(dir.join("lists/youtube.txt"), "youtube.com\n").unwrap();
        let res = build_from_text(spec, &dir);
        let policy = res.policy;
        assert_eq!(policy.desync_for("youtube.com"), Some(0x4000_0000));
        assert_eq!(policy.route_id_for("youtube.com"), 0);
        let _ = std::fs::remove_dir_all(&dir);
    }
}

#[cfg(test)]
mod catch_all_tests {
    use super::*;

    #[test]
    fn rule_without_to_sets_default_route() {
        let spec = r#"{"version":2,"lan":{"devices":["br-lan"]},
          "plugins":{"allow":["fptn"]},
          "outputs":{"fptn":{"kind":"plugin","plugin":"fptn","access_token":"x"}},
          "rules":[{"name":"all","out":"fptn"}]}"#;
        let dir = std::env::temp_dir().join(format!("hiawan-route-all-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        let out = build_from_text(spec, &dir);
        assert!(out.warnings.is_empty(), "{:?}", out.warnings);
        assert_eq!(out.policy.default_route_id(), 2);
        let _ = fs::remove_dir_all(&dir);
    }
}
