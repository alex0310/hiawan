//! Правка секции `masque` в spec.json при создании/удалении профиля WARP.
//!
//! Обе операции меняют только `masque.enabled` и путь к профилю: остальные
//! разделы спеки (списки, правила, DNS) сохраняются как есть.

use serde_json::{json, Value};

/// Включить/выключить MASQUE и запомнить путь к профилю.
pub fn set_masque(spec_text: &str, enabled: bool, config: &str) -> Result<String, String> {
    let mut spec: Value = serde_json::from_str(spec_text).map_err(|e| format!("spec: {e}"))?;
    let obj = spec
        .as_object_mut()
        .ok_or_else(|| "spec: не объект".to_string())?;
    obj.insert(
        "masque".to_string(),
        json!({ "enabled": enabled, "config": config }),
    );
    // `Value` из парсера сериализуется всегда; отдельный match вместо
    // map_err-замыкания не оставляет недостижимую функцию для gate покрытия.
    match serde_json::to_string(&obj) {
        Ok(text) => Ok(text),
        Err(e) => Err(format!("spec: {e}")),
    }
}

/// Отключить MASQUE и убрать маршруты/выход WARP из spec.json.
/// Используется при удалении WARP-пакета или профиля: иначе в Host List
/// остаётся правило на несуществующий выход `masque`.
pub fn disable_masque_routing(spec_text: &str, config: &str) -> Result<String, String> {
    let mut spec: Value = serde_json::from_str(spec_text).map_err(|e| format!("spec: {e}"))?;
    let obj = spec
        .as_object_mut()
        .ok_or_else(|| "spec: не объект".to_string())?;
    if let Some(rules) = obj.get_mut("rules").and_then(Value::as_array_mut) {
        rules.retain(|r| r.get("out").and_then(Value::as_str) != Some("masque"));
    }
    if let Some(outputs) = obj.get_mut("outputs").and_then(Value::as_object_mut) {
        outputs.remove("masque");
    }
    obj.insert(
        "masque".to_string(),
        json!({ "enabled": false, "config": config }),
    );
    match serde_json::to_string(&spec) {
        Ok(text) => Ok(text),
        Err(e) => Err(format!("spec: {e}")),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const SPEC: &str = r#"{"version":2,"dns":{"cache":true},"lists":{"a":{"domains_file":"/etc/hiawan/lists/a.txt"}},"rules":[{"name":"all","out":"direct"}],"masque":{"config":"/etc/hiawan/warp-masque.json","enabled":false}}"#;

    #[test]
    fn create_enables_masque_and_keeps_the_rest() {
        let out = set_masque(SPEC, true, "/etc/hiawan/warp-masque.json").unwrap();
        let v: Value = serde_json::from_str(&out).unwrap();
        assert_eq!(v["masque"]["enabled"], true);
        assert_eq!(v["masque"]["config"], "/etc/hiawan/warp-masque.json");
        assert_eq!(v["dns"]["cache"], true);
        assert_eq!(v["rules"][0]["name"], "all");
        assert!(v["lists"]["a"].is_object());
    }

    #[test]
    fn delete_disables_masque_and_keeps_config_path() {
        let enabled = set_masque(SPEC, true, "/etc/hiawan/warp-masque.json").unwrap();
        let out = set_masque(&enabled, false, "/etc/hiawan/warp-masque.json").unwrap();
        let v: Value = serde_json::from_str(&out).unwrap();
        assert_eq!(v["masque"]["enabled"], false);
        assert_eq!(v["masque"]["config"], "/etc/hiawan/warp-masque.json");
        assert_eq!(v["version"], 2);
    }

    #[test]
    fn disable_routing_removes_masque_rule_and_output() {
        let spec = r#"{"version":2,"dns":{"cache":true},"lists":{"a":{"domains_file":"/etc/hiawan/lists/a.txt"}},"outputs":{"direct":{"kind":"direct"},"masque":{"kind":"interface","device":"hiawan-masque0"}},"rules":[{"name":"list-a","to":"a","out":"masque"},{"name":"all","out":"direct"}],"masque":{"config":"/etc/hiawan/warp-masque.json","enabled":true}}"#;
        let out = disable_masque_routing(spec, "/etc/hiawan/warp-masque.json").unwrap();
        let v: Value = serde_json::from_str(&out).unwrap();
        assert_eq!(v["masque"]["enabled"], false);
        assert_eq!(v["masque"]["config"], "/etc/hiawan/warp-masque.json");
        assert!(v["outputs"].get("masque").is_none());
        let rules = v["rules"].as_array().unwrap();
        assert_eq!(rules.len(), 1);
        assert_eq!(rules[0]["name"], "all");
        assert!(v["lists"]["a"].is_object());
        assert!(disable_masque_routing("not json", "/x").is_err());
        assert!(disable_masque_routing("[]", "/x").is_err());
    }

    #[test]
    fn missing_section_is_created_and_bad_spec_is_rejected() {
        let out = set_masque(r#"{"version":2}"#, true, "/tmp/mq.json").unwrap();
        let v: Value = serde_json::from_str(&out).unwrap();
        assert_eq!(v["masque"]["enabled"], true);
        assert_eq!(v["version"], 2);
        assert!(set_masque("not json", true, "/tmp/mq.json").is_err());
        assert!(set_masque("[]", true, "/tmp/mq.json").is_err());
    }
}
