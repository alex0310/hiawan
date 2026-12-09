//! Чистое чтение правил, для которых нужен failover на direct.
//! Только JSON-модель: файлы списков и сеть остаются в системной обвязке.

use serde_json::Value;

/// `(имя списка, route_id)` для правил с выходом в туннель.
/// `all` пропускается: failover по всему трафику сделал бы туннель бесполезным.
pub fn tunnel_lists(spec_text: &str) -> Vec<(String, u8)> {
    let Ok(v) = serde_json::from_str::<Value>(spec_text) else {
        return Vec::new();
    };
    let mut out = Vec::new();
    if let Some(rules) = v.get("rules").and_then(Value::as_array) {
        for rule in rules {
            let Some(to) = rule.get("to").and_then(Value::as_str) else {
                continue;
            };
            if to.is_empty() || to == "all" {
                continue;
            }
            let route_id = match rule.get("out").and_then(Value::as_str) {
                Some("fptn") => 2,
                Some("masque") | Some("warp") => 1,
                _ => continue,
            };
            if !out.iter().any(|(n, _)| n == to) {
                out.push((to.to_string(), route_id));
            }
        }
    }
    out
}

/// Путь файла списка из spec (только абсолютные пути).
pub fn list_file(spec_text: &str, name: &str) -> Option<String> {
    let v = serde_json::from_str::<Value>(spec_text).ok()?;
    v.get("lists")?
        .get(name)?
        .get("domains_file")?
        .as_str()
        .filter(|p| p.starts_with('/'))
        .map(str::to_string)
}

#[cfg(test)]
mod tests {
    use super::*;

    const SPEC: &str = r#"{"lists":{"inside-kvas":{"domains_file":"/etc/hiawan/lists/inside-kvas.txt"}},"rules":[{"name":"list-inside-kvas","to":"inside-kvas","out":"fptn"},{"name":"list-x","to":"x","out":"masque"},{"name":"all","out":"direct"}]}"#;

    #[test]
    fn collects_tunnel_lists_with_route_ids() {
        let got = tunnel_lists(SPEC);
        assert_eq!(got, vec![("inside-kvas".into(), 2), ("x".into(), 1)]);
    }

    #[test]
    fn skips_all_and_direct_rules() {
        let spec = r#"{"rules":[{"name":"all","to":"all","out":"fptn"},{"name":"d","to":"x","out":"direct"}]}"#;
        assert!(tunnel_lists(spec).is_empty());
        assert!(tunnel_lists("not json").is_empty());
    }

    #[test]
    fn reads_only_absolute_list_paths() {
        assert_eq!(
            list_file(SPEC, "inside-kvas").as_deref(),
            Some("/etc/hiawan/lists/inside-kvas.txt")
        );
        assert_eq!(list_file(SPEC, "absent"), None);
        assert_eq!(
            list_file(r#"{"lists":{"x":{"domains_file":"rel.txt"}}}"#, "x"),
            None
        );
    }
}
