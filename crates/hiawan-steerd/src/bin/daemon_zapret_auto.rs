//! Опциональный авто-импорт всех пользовательских списков Zapret2 в spec.
//! По умолчанию выключен: импортируется только user_exclude.

use super::*;
use hiawan_steerd::control_ext::ExtendedRequest;
use hiawan_steerd::zapret_hostlist;
use serde_json::{json, Value};
use std::collections::BTreeSet;
use std::fs;
use std::path::Path;

const FLAG_PATH: &str = "/etc/hiawan/zapret-autolists.enabled";
const LIST_DIR: &str = "/opt/zapret2/ipset";
const PREFIX: &str = "zapret_auto_";

fn valid_name(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= 32
        && s.bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_' || b == b'-')
}

/// `zapret_hosts_youtube.txt` → `zapret_auto_youtube`.
pub(crate) fn auto_name(file: &str) -> Option<String> {
    // user_exclude уже добавляется по умолчанию как `zapret_user_exclude`.
    if file == "zapret_hosts_user_exclude.txt" {
        return None;
    }
    let stem = file.strip_prefix("zapret_hosts_")?.strip_suffix(".txt")?;
    let name = format!("{PREFIX}{stem}");
    valid_name(&name).then_some(name)
}

pub(crate) fn enabled() -> bool {
    fs::read_to_string(FLAG_PATH)
        .map(|s| s.trim() == "1")
        .unwrap_or(false)
}

fn set_enabled(on: bool) -> Result<(), String> {
    fs::write(FLAG_PATH, if on { "1\n" } else { "0\n" }).map_err(|e| format!("flag write: {e}"))?;
    Ok(())
}

fn imported_names(spec: &Value) -> Vec<String> {
    spec.get("lists")
        .and_then(|l| l.as_object())
        .map(|o| {
            o.keys()
                .filter(|k| k.starts_with(PREFIX))
                .cloned()
                .collect()
        })
        .unwrap_or_default()
}

fn ensure_common(obj: &mut serde_json::Map<String, Value>) -> bool {
    let mut changed = false;
    let outputs = obj
        .entry("outputs")
        .or_insert_with(|| json!({}))
        .as_object_mut()
        .expect("outputs object");
    if !outputs.contains_key("zapret2") {
        outputs.insert("zapret2".to_string(), json!({ "kind": "direct" }));
        changed = true;
    }
    let marks = obj
        .entry("external")
        .or_insert_with(|| json!({ "desync_marks": [] }))
        .as_object_mut()
        .expect("external object")
        .entry("desync_marks")
        .or_insert_with(|| json!([]))
        .as_array_mut()
        .expect("desync_marks array");
    let mark = json!("0x40000000");
    if !marks.contains(&mark) {
        marks.push(mark);
        changed = true;
    }
    changed
}

fn insert_rule(spec: &mut Value, name: &str, list: &str) {
    let rules = spec
        .as_object_mut()
        .expect("spec object")
        .entry("rules")
        .or_insert_with(|| json!([]))
        .as_array_mut()
        .expect("rules array");
    let rule_name = format!("list-{list}");
    if rules
        .iter()
        .any(|r| r.get("name").and_then(|v| v.as_str()) == Some(rule_name.as_str()))
    {
        return;
    }
    let rule = json!({ "name": rule_name, "to": list, "out": "zapret2" });
    let pos = rules.iter().position(|r| {
        r.get("to")
            .and_then(|v| v.as_str())
            .is_some_and(|v| v == "all")
            || r.get("name")
                .and_then(|v| v.as_str())
                .is_some_and(|v| v == "all" || v == "default")
    });
    match pos {
        Some(i) => {
            rules.insert(i, rule);
        }
        None => {
            rules.push(rule);
        }
    }
    let _ = name;
}

/// Добавить/обновить все найденные файлы. Возвращает (spec, имена, изменения).
pub(crate) fn import_all(mut spec: Value) -> Result<(Value, Vec<String>, bool), String> {
    let mut names = Vec::new();
    let mut files = Vec::new();
    // Файлы, созданные hiawan для своих списков: импортировать их как
    // пользовательские (`zapret_auto_*`) нельзя — получился бы дубль.
    let owned = zapret_hostlist::manifest_filenames(Path::new(zapret_hostlist::MANIFEST_PATH));
    // Все файлы, которые автоимпорт вообще распознаёт: по ним считаем, что
    // ключ в spec устарел (файл исчез), а что — просто не импортируется.
    let mut present = BTreeSet::new();
    if let Ok(rd) = fs::read_dir(LIST_DIR) {
        for entry in rd.flatten() {
            let file = entry.file_name().to_string_lossy().into_owned();
            if !entry.path().is_file() {
                continue;
            }
            if auto_name(&file).is_some() {
                present.insert(file.clone());
            }
            if owned.contains(&file) {
                continue;
            }
            if let Some(name) = auto_name(&file) {
                files.push((name, entry.path()));
            }
        }
    }
    files.sort_by(|a, b| a.0.cmp(&b.0));
    let keys: Vec<&str> = spec
        .get("lists")
        .and_then(|l| l.as_object())
        .map(|o| {
            o.keys()
                .filter(|k| k.starts_with(PREFIX))
                .map(String::as_str)
                .collect()
        })
        .unwrap_or_default();
    let stale = zapret_hostlist::stale_auto_keys(keys, &present);
    if !stale.is_empty() {
        let (s, _) = remove_names(spec, &stale);
        spec = s;
    }
    let stale_changed = !stale.is_empty();
    let obj = spec.as_object_mut().ok_or("spec: не объект")?;
    let mut changed = ensure_common(obj) || stale_changed;
    let lists = obj
        .entry("lists")
        .or_insert_with(|| json!({}))
        .as_object_mut()
        .ok_or("spec: lists не объект")?;
    for (name, path) in &files {
        let entry = json!({ "domains_file": path.to_string_lossy() });
        if lists.get(name) != Some(&entry) {
            lists.insert(name.clone(), entry);
            changed = true;
        }
        names.push(name.clone());
    }
    for name in &names {
        insert_rule(&mut spec, name, name);
    }
    Ok((spec, names, changed))
}

fn remove_names(mut spec: Value, targets: &[String]) -> (Value, bool) {
    let mut changed = false;
    if let Some(lists) = spec.get_mut("lists").and_then(|l| l.as_object_mut()) {
        for name in targets {
            if lists.remove(name).is_some() {
                changed = true;
            }
        }
    }
    if let Some(rules) = spec.get_mut("rules").and_then(|r| r.as_array_mut()) {
        rules.retain(|r| {
            let name = r.get("name").and_then(|v| v.as_str()).unwrap_or("");
            let to = r.get("to").and_then(|v| v.as_str()).unwrap_or("");
            let drop = targets
                .iter()
                .any(|t| name == format!("list-{t}") || name == t.as_str() || to == t);
            if drop {
                changed = true;
            }
            !drop
        });
    }
    (spec, changed)
}

fn write_spec(scfg: &SupervisorConfig, spec: &Value) -> Result<(), String> {
    let text = serde_json::to_string(spec).map_err(|e| format!("spec json: {e}"))?;
    fs::write(&scfg.spec_path, text).map_err(|e| format!("spec write: {e}"))?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = fs::set_permissions(&scfg.spec_path, fs::Permissions::from_mode(0o600));
    }
    Ok(())
}

pub(crate) fn apply_if_enabled(scfg: &SupervisorConfig) -> Result<bool, String> {
    if !enabled() {
        return Ok(false);
    }
    let text = fs::read_to_string(&scfg.spec_path).unwrap_or_default();
    let spec: Value = serde_json::from_str(&text).map_err(|e| format!("spec: {e}"))?;
    let (spec, _, changed) = import_all(spec)?;
    if changed {
        write_spec(scfg, &spec)?;
    }
    Ok(changed)
}

fn wrap(v: Value) -> String {
    format!("{{\"jsonrpc\":\"2.0\",\"id\":1,\"result\":{v}}}")
}

pub(crate) fn handle(
    req: ExtendedRequest,
    ctx: &mut super::daemon_ctl::ExtContext<'_>,
    now: u64,
) -> String {
    match req {
        ExtendedRequest::ZapretAutoGet => {
            let text = fs::read_to_string(&ctx.scfg.spec_path).unwrap_or_default();
            let spec: Value = serde_json::from_str(&text).unwrap_or_default();
            let names = imported_names(&spec);
            wrap(json!({ "ok": true, "enabled": enabled(), "imported": names }))
        }
        ExtendedRequest::ZapretAutoSet { enabled: on } => {
            if let Err(e) = set_enabled(on) {
                return wrap(json!({ "ok": false, "error": e }));
            }
            let text = fs::read_to_string(&ctx.scfg.spec_path).unwrap_or_default();
            let spec: Value = match serde_json::from_str(&text) {
                Ok(v) => v,
                Err(e) => return wrap(json!({ "ok": false, "error": format!("spec: {e}") })),
            };
            let (spec, names, changed) = if on {
                match import_all(spec) {
                    Ok((s, n, c)) => (s, n, c),
                    Err(e) => return wrap(json!({ "ok": false, "error": e })),
                }
            } else {
                let imported = imported_names(&spec);
                let (s, c) = remove_names(spec, &imported);
                (s, Vec::new(), c)
            };
            if changed {
                if let Err(e) = write_spec(ctx.scfg, &spec) {
                    return wrap(json!({ "ok": false, "error": e }));
                }
            }
            let _ = now;
            wrap(json!({ "ok": true, "enabled": on, "imported": names }))
        }
        ExtendedRequest::ZapretAutoRemove { name } => {
            let text = fs::read_to_string(&ctx.scfg.spec_path).unwrap_or_default();
            let spec: Value = match serde_json::from_str(&text) {
                Ok(v) => v,
                Err(e) => return wrap(json!({ "ok": false, "error": format!("spec: {e}") })),
            };
            let (spec, changed) = remove_names(spec, std::slice::from_ref(&name));
            if changed {
                if let Err(e) = write_spec(ctx.scfg, &spec) {
                    return wrap(json!({ "ok": false, "error": e }));
                }
            }
            wrap(json!({ "ok": true, "removed": name, "changed": changed }))
        }
        _ => wrap(json!({ "ok": false, "error": "unsupported zapret auto operation" })),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn auto_name_maps_files() {
        assert_eq!(
            auto_name("zapret_hosts_youtube.txt").as_deref(),
            Some("zapret_auto_youtube")
        );
        assert_eq!(auto_name("zapret_hosts_user_exclude.txt"), None);
        assert_eq!(auto_name("other.txt"), None);
        assert_eq!(auto_name("zapret_ipset_x.txt"), None);
    }

    #[test]
    fn import_and_remove_roundtrip() {
        let spec: Value = serde_json::from_str(
            r#"{"version":2,"lists":{},"outputs":{"direct":{"kind":"direct"}},"rules":[{"name":"all","out":"direct"}]}"#,
        ).unwrap();
        let (imported, names, changed) = import_all(spec.clone()).unwrap();
        assert!(changed || names.is_empty());
        assert!(imported["external"]["desync_marks"]
            .as_array()
            .unwrap()
            .contains(&json!("0x40000000")));
        let (removed, changed) = remove_names(imported, &names);
        assert!(!removed["lists"]
            .as_object()
            .unwrap()
            .keys()
            .any(|k| k.starts_with(PREFIX)));
        assert!(!removed["rules"].as_array().unwrap().iter().any(|r| r
            .get("name")
            .and_then(|v| v.as_str())
            .unwrap_or("")
            .starts_with("list-zapret_auto_")));
        assert!(changed || names.is_empty());
    }
}
