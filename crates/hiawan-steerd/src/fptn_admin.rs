//! Правка FPTN-выхода в spec.json для LuCI: удаление токена вместе с выходом.
//!
//! Секретный файл удаляет вызывающий: здесь только JSON-модель, чтобы
//! логика покрывалась unit-тестами без файловой системы.

use serde_json::Value;

/// Удалить FPTN-выход `name`, связанные с ним правила и вернуть прежний
/// `access_token`. Если выход не FPTN или его нет, возвращается ошибка/no-op.
pub fn remove_output(spec_text: &str, name: &str) -> Result<(String, Option<String>), String> {
    // match вместо map_err-замыкания: недостижимый closure сбивает gate покрытия.
    let mut spec: Value = match serde_json::from_str(spec_text) {
        Ok(v) => v,
        Err(e) => return Err(format!("spec: {e}")),
    };
    let Some(obj) = spec.as_object_mut() else {
        return Err("spec: не объект".into());
    };
    let Some(output) = obj
        .get_mut("outputs")
        .and_then(Value::as_object_mut)
        .and_then(|outputs| outputs.get_mut(name))
        .and_then(Value::as_object_mut)
    else {
        return Err(format!("выхода {name} нет"));
    };
    if output.get("plugin").and_then(Value::as_str) != Some("fptn") {
        return Err(format!("выход {name} не FPTN"));
    }
    let removed = match output.remove("access_token") {
        Some(Value::String(s)) => Some(s),
        _ => None,
    };
    if let Some(outputs) = obj.get_mut("outputs").and_then(Value::as_object_mut) {
        outputs.remove(name);
    }
    // Правило с out == name без выхода невалидно — убираем его вместе с выходом.
    if let Some(rules) = obj.get_mut("rules").and_then(Value::as_array_mut) {
        rules.retain(|r| r.get("out").and_then(Value::as_str) != Some(name));
    }
    match serde_json::to_string(&spec) {
        Ok(text) => Ok((text, removed)),
        Err(e) => Err(format!("spec: {e}")),
    }
}

/// Убрать из spec.json все FPTN-выходы, правила на них и `plugins.allow` fptn.
/// Нужно при удалении пакета plugin-fptn, иначе apply падает на отсутствующем
/// манифесте, а Host List сохраняет маршрут на несуществующий выход.
pub fn disable_routing(spec_text: &str) -> Result<String, String> {
    let mut text = spec_text.to_string();
    for name in fptn_outputs(spec_text) {
        let (next, _) = remove_output(&text, &name)?;
        text = next;
    }
    let mut spec: Value = match serde_json::from_str(&text) {
        Ok(v) => v,
        Err(e) => return Err(format!("spec: {e}")),
    };
    let Some(obj) = spec.as_object_mut() else {
        return Err("spec: не объект".into());
    };
    if let Some(allow) = obj
        .get_mut("plugins")
        .and_then(|p| p.get_mut("allow"))
        .and_then(Value::as_array_mut)
    {
        allow.retain(|v| v.as_str() != Some("fptn"));
    }
    match serde_json::to_string(&spec) {
        Ok(text) => Ok(text),
        Err(e) => Err(format!("spec: {e}")),
    }
}

/// Имена FPTN-выходов спеки (для проверки имени перед удалением токена).
pub fn fptn_outputs(spec_text: &str) -> Vec<String> {
    let Ok(spec) = serde_json::from_str::<Value>(spec_text) else {
        return Vec::new();
    };
    spec.get("outputs")
        .and_then(Value::as_object)
        .map(|outputs| {
            outputs
                .iter()
                .filter(|(_, v)| v.get("plugin").and_then(Value::as_str) == Some("fptn"))
                .map(|(k, _)| k.clone())
                .collect()
        })
        .unwrap_or_default()
}

#[cfg(test)]
mod tests {
    use super::*;

    const SPEC: &str = r#"{"version":2,"outputs":{"fptn0":{"kind":"plugin","plugin":"fptn","access_token":"file:/etc/hiawan/secrets/fptn-fptn0.token"},"direct":{"kind":"direct"}},"rules":[{"name":"list-x","to":"x","out":"fptn0"},{"name":"all","out":"direct"}]}"#;

    #[test]
    fn removes_output_with_its_rules_and_returns_token() {
        let (text, removed) = remove_output(SPEC, "fptn0").unwrap();
        assert_eq!(
            removed.as_deref(),
            Some("file:/etc/hiawan/secrets/fptn-fptn0.token")
        );
        let v: Value = serde_json::from_str(&text).unwrap();
        assert!(v["outputs"].get("fptn0").is_none());
        assert_eq!(v["outputs"]["direct"]["kind"], "direct");
        // Правило, ссылавшееся на выход, удалено; остальное не тронуто.
        let rules = v["rules"].as_array().unwrap();
        assert_eq!(rules.len(), 1);
        assert_eq!(rules[0]["name"], "all");
    }

    #[test]
    fn rejects_missing_and_non_fptn_outputs() {
        assert!(remove_output(SPEC, "absent").unwrap_err().contains("нет"));
        assert!(remove_output(SPEC, "direct")
            .unwrap_err()
            .contains("не FPTN"));
        // Спека без outputs.
        assert!(remove_output(r#"{"version":2}"#, "fptn0").is_err());
    }

    #[test]
    fn output_without_token_is_still_removed() {
        let spec = r#"{"outputs":{"fptn0":{"plugin":"fptn"}},"rules":[]}"#;
        let (text, removed) = remove_output(spec, "fptn0").unwrap();
        assert_eq!(removed, None);
        let v: Value = serde_json::from_str(&text).unwrap();
        assert!(v["outputs"].get("fptn0").is_none());
    }

    #[test]
    fn bad_spec_is_rejected() {
        assert!(remove_output("not json", "fptn0").is_err());
        assert!(remove_output("[]", "fptn0").is_err());
    }

    #[test]
    fn lists_only_fptn_outputs() {
        assert_eq!(fptn_outputs(SPEC), ["fptn0"]);
        assert!(fptn_outputs("not json").is_empty());
        assert!(fptn_outputs(r#"{"outputs":{"a":{"plugin":"awg"}}}"#).is_empty());
    }

    #[test]
    fn disable_routing_removes_all_fptn_outputs_rules_and_allow() {
        let spec = r#"{"version":2,"outputs":{"fptn0":{"kind":"plugin","plugin":"fptn"},"fptn1":{"kind":"plugin","plugin":"fptn"},"direct":{"kind":"direct"}},"plugins":{"allow":["dnsd","fptn","awg"]},"rules":[{"name":"list-a","to":"a","out":"fptn0"},{"name":"list-b","to":"b","out":"fptn1"},{"name":"all","out":"direct"}]}"#;
        let text = disable_routing(spec).unwrap();
        let v: Value = serde_json::from_str(&text).unwrap();
        assert!(v["outputs"].get("fptn0").is_none());
        assert!(v["outputs"].get("fptn1").is_none());
        assert!(v["outputs"].get("direct").is_some());
        let rules = v["rules"].as_array().unwrap();
        assert_eq!(rules.len(), 1);
        assert_eq!(rules[0]["name"], "all");
        assert_eq!(v["plugins"]["allow"], serde_json::json!(["dnsd", "awg"]));
        assert!(disable_routing("bad").is_err());
        assert!(disable_routing("[]").is_err());
        let no_outputs = r#"{"outputs":{"direct":{"kind":"direct"}},"rules":[]}"#;
        assert!(disable_routing(no_outputs).is_ok());
    }
}
