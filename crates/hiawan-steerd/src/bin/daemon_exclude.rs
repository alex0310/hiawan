//! Автоматическое добавление исключений Zapret2 в spec.json.

use hiawan_steerd::coexistence::{self, Probe};
use hiawan_steerd::supervisor::SupervisorConfig;
use serde_json::{json, Value};
use std::fs;

const ZAPRET_EXCLUDE_FILE: &str = "/opt/zapret2/ipset/zapret_hosts_user_exclude.txt";
const ZAPRET_EXCLUDE_LIST: &str = "zapret_user_exclude";

/// Добавить исключения Zapret2 в спеку по умолчанию: явный `direct`-маршрут
/// и корректная марка `0x40000000`. Чисто для тестов/переиспользования —
/// мутирует разобранный JSON и возвращает `true`, если были изменения.
fn spec_with_zapret_exclusion(mut spec: Value) -> Result<(Value, bool), String> {
    let obj = spec.as_object_mut().ok_or("spec: не объект")?;
    let mut changed = false;

    let lists = obj
        .entry("lists")
        .or_insert_with(|| json!({}))
        .as_object_mut()
        .ok_or("spec: lists не объект")?;
    if !lists.contains_key(ZAPRET_EXCLUDE_LIST) {
        lists.insert(
            ZAPRET_EXCLUDE_LIST.to_string(),
            json!({ "domains_file": ZAPRET_EXCLUDE_FILE }),
        );
        changed = true;
    }

    let outputs = obj
        .entry("outputs")
        .or_insert_with(|| json!({}))
        .as_object_mut()
        .ok_or("spec: outputs не объект")?;
    if !outputs.contains_key("zapret2") {
        outputs.insert("zapret2".to_string(), json!({ "kind": "direct" }));
        changed = true;
    }

    let marks = obj
        .entry("external")
        .or_insert_with(|| json!({ "desync_marks": [] }))
        .as_object_mut()
        .ok_or("spec: external не объект")?
        .entry("desync_marks")
        .or_insert_with(|| json!([]))
        .as_array_mut()
        .ok_or("spec: desync_marks не массив")?;
    let mark = json!("0x40000000");
    if !marks.contains(&mark) {
        marks.push(mark);
        changed = true;
    }

    let rule_name = format!("list-{ZAPRET_EXCLUDE_LIST}");
    let rules = obj
        .entry("rules")
        .or_insert_with(|| json!([]))
        .as_array_mut()
        .ok_or("spec: rules не массив")?;
    // Исключения Zapret2 должны срабатывать раньше всех остальных списков:
    // правило always first, иначе другой маршрут перехватит домен первым.
    match rules
        .iter()
        .position(|r| r.get("name").and_then(|v| v.as_str()) == Some(rule_name.as_str()))
    {
        Some(0) => {}
        Some(i) => {
            let rule = rules.remove(i);
            rules.insert(0, rule);
            changed = true;
        }
        None => {
            rules.insert(
                0,
                json!({
                    "name": rule_name,
                    "to": ZAPRET_EXCLUDE_LIST,
                    "out": "zapret2"
                }),
            );
            changed = true;
        }
    }
    Ok((spec, changed))
}

/// Применить исключения Zapret2 к spec.json при старте/на apply.
pub(crate) fn ensure_zapret_exclusion(scfg: &SupervisorConfig) -> Result<bool, String> {
    let probe = coexistence::SystemProbe;
    let installed =
        probe.path_exists(coexistence::ZAPRET2_INIT) || probe.path_exists("/usr/bin/nfqws2");
    if !installed || !probe.path_exists(ZAPRET_EXCLUDE_FILE) {
        return Ok(false);
    }
    let text = fs::read_to_string(&scfg.spec_path).unwrap_or_default();
    let spec: Value = serde_json::from_str(&text).map_err(|e| format!("spec: {e}"))?;
    let (spec, changed) = spec_with_zapret_exclusion(spec)?;
    if !changed {
        return Ok(false);
    }
    fs::write(
        &scfg.spec_path,
        serde_json::to_string(&spec).map_err(|e| format!("spec: {e}"))?,
    )
    .map_err(|e| format!("spec write: {e}"))?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = fs::set_permissions(&scfg.spec_path, fs::Permissions::from_mode(0o600));
    }
    Ok(true)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn zapret_exclusion_is_added_once_before_catch_all() {
        let base: serde_json::Value = serde_json::from_str(
        r#"{"version":2,"lists":{},"outputs":{"direct":{"kind":"direct"}},"rules":[{"name":"all","out":"direct"}]}"#,
    )
    .unwrap();
        let (first, changed) = super::spec_with_zapret_exclusion(base).unwrap();
        assert!(changed);
        let list = &first["lists"]["zapret_user_exclude"]["domains_file"];
        assert_eq!(list.as_str().unwrap(), super::ZAPRET_EXCLUDE_FILE);
        assert_eq!(first["outputs"]["zapret2"]["kind"], "direct");
        assert!(first["external"]["desync_marks"]
            .as_array()
            .unwrap()
            .contains(&serde_json::json!("0x40000000")));
        let names: Vec<&str> = first["rules"]
            .as_array()
            .unwrap()
            .iter()
            .map(|r| r["name"].as_str().unwrap())
            .collect();
        assert_eq!(names, vec!["list-zapret_user_exclude", "all"]);

        let (second, changed) = super::spec_with_zapret_exclusion(first.clone()).unwrap();
        assert!(!changed);
        assert_eq!(second, first);
    }

    #[test]
    fn zapret_exclusion_moves_to_first_position() {
        let base: serde_json::Value = serde_json::from_str(
            r#"{"version":2,"lists":{},"outputs":{"direct":{"kind":"direct"}},
                "rules":[{"name":"list-a","to":"a","out":"direct"},
                         {"name":"list-zapret_user_exclude","to":"zapret_user_exclude","out":"zapret2"},
                         {"name":"all","out":"direct"}]}"#,
        )
        .unwrap();
        let (out, changed) = super::spec_with_zapret_exclusion(base).unwrap();
        assert!(changed);
        let names: Vec<&str> = out["rules"]
            .as_array()
            .unwrap()
            .iter()
            .map(|r| r["name"].as_str().unwrap())
            .collect();
        assert_eq!(names, vec!["list-zapret_user_exclude", "list-a", "all"]);
        let (second, changed) = super::spec_with_zapret_exclusion(out.clone()).unwrap();
        assert!(!changed);
        assert_eq!(second, out);
    }
}
