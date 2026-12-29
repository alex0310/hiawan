//! Файловые операции Host List и загрузка списков по URL.

use super::*;
use hiawan_steerd::coexistence::{Probe, SystemProbe, ZAPRET2_INIT, ZAPRET_INIT};
use serde_json::json;

/// Проверка наличия файла списка на роутере (для Import from web).
pub(crate) fn list_exists(scfg: &SupervisorConfig, name: &str) -> String {
    let path = resolve_list_file(scfg, name);
    let exists = Path::new(&path).exists();
    json!({
        "jsonrpc": "2.0",
        "id": 1,
        "result": { "ok": true, "exists": exists, "path": path }
    })
    .to_string()
}

/// Путь файла списка из спеки. Для импортированных Zapret2-списков
/// `domains_file` указывает в /opt/zapret2/ipset — читать/писать надо именно
/// туда, а не в /etc/hiawan/lists/<name>.txt.
pub(crate) fn resolve_list_file(scfg: &SupervisorConfig, name: &str) -> String {
    let text = fs::read_to_string(&scfg.spec_path).unwrap_or_default();
    let v: serde_json::Value = serde_json::from_str(&text).unwrap_or_default();
    let file = v
        .get("lists")
        .and_then(|l| l.get(name))
        .and_then(|e| e.get("domains_file"))
        .and_then(|s| s.as_str())
        .unwrap_or("");
    let allowed = file.starts_with("/etc/hiawan/lists/") || file.starts_with("/opt/zapret2/ipset/");
    if allowed && !file.contains("..") && !file.is_empty() {
        file.to_string()
    } else {
        hostlist::list_path(name)
    }
}

/// Атомарная запись списка доменов: `0644`, tmp + fsync + rename.
pub(crate) fn write_list_file(path: &str, content: &str) -> io::Result<()> {
    if let Some(parent) = Path::new(path).parent() {
        fs::create_dir_all(parent)?;
        fs::set_permissions(parent, fs::Permissions::from_mode(0o755))?;
    }
    let tmp = format!("{path}.tmp");
    let _ = fs::remove_file(&tmp);
    {
        use std::io::Write;
        use std::os::unix::fs::OpenOptionsExt;
        let mut f = fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o644)
            .open(&tmp)?;
        f.write_all(content.as_bytes())?;
        f.sync_all()?;
    }
    fs::rename(&tmp, path)
}

/// Зарегистрировать `<name>` в `spec.json`, если записи ещё нет.
pub(crate) fn register_list(
    scfg: &SupervisorConfig,
    name: &str,
    path: &str,
) -> Result<bool, String> {
    let current = fs::read_to_string(&scfg.spec_path).unwrap_or_default();
    let mut spec: serde_json::Value =
        serde_json::from_str(&current).map_err(|e| format!("spec: {e}"))?;
    let lists = spec
        .as_object_mut()
        .ok_or_else(|| "spec: не объект".to_string())?
        .entry("lists")
        .or_insert_with(|| serde_json::json!({}));
    let obj = lists
        .as_object_mut()
        .ok_or_else(|| "spec: lists не объект".to_string())?;
    if obj.contains_key(name) {
        return Ok(false);
    }
    obj.insert(name.into(), serde_json::json!({ "domains_file": path }));
    let text = serde_json::to_string(&spec).map_err(|e| format!("spec: {e}"))?;
    validate_spec(&text)?;
    snapshot_before_apply(&current);
    write_0600(&scfg.spec_path, &text).map_err(|e| format!("spec: запись: {e}"))?;
    Ok(true)
}

pub(crate) fn fetch_url(url: &str) -> Result<String, String> {
    let resolved = hostlist::normalize_github_url(url);
    let out = Process::new("curl")
        .args([
            "--silent",
            "--show-error",
            "--fail",
            "--location",
            "--max-time",
            "10",
        ])
        .arg(format!("--max-filesize={MAX_LIST_BYTES}"))
        .arg(&resolved)
        .output()
        .map_err(|e| format!("curl: {e}"))?;
    if !out.status.success() {
        return Err(format!(
            "curl: HTTP outage: {}",
            String::from_utf8_lossy(&out.stderr).trim()
        ));
    }
    if out.stdout.len() > MAX_LIST_BYTES {
        return Err("curl: ответ слишком большой".into());
    }
    Ok(String::from_utf8_lossy(&out.stdout).into_owned())
}

/// Удалить запись списка из `spec.json` (со снимком и валидацией).
pub(crate) fn unregister_list(
    scfg: &hiawan_steerd::supervisor::SupervisorConfig,
    name: &str,
) -> Result<bool, String> {
    let current = fs::read_to_string(&scfg.spec_path).unwrap_or_default();
    let mut spec: serde_json::Value =
        serde_json::from_str(&current).map_err(|e| format!("spec: {e}"))?;
    let removed = spec
        .as_object_mut()
        .and_then(|m| m.get_mut("lists"))
        .and_then(|v| v.as_object_mut())
        .map(|m| m.remove(name).is_some())
        .unwrap_or(false);
    // `bind_target` создаёт правило list-<name> с `to: <name>`. Без его удаления
    // validate_spec отвергает спеку («список не существует») и удаление
    // списка навсегда застревает, хотя файл уже удалён.
    let rule_name = format!("list-{name}");
    if let Some(rules) = spec
        .as_object_mut()
        .and_then(|m| m.get_mut("rules"))
        .and_then(|v| v.as_array_mut())
    {
        rules.retain(|r| {
            let named = r.get("name").and_then(|v| v.as_str()) == Some(rule_name.as_str());
            let targeted = match r.get("to") {
                Some(serde_json::Value::String(to)) => to == name,
                Some(serde_json::Value::Array(items)) => {
                    items.iter().any(|v| v.as_str() == Some(name))
                }
                _ => false,
            };
            !(named || targeted)
        });
    }
    let text = serde_json::to_string(&spec).map_err(|e| format!("spec: {e}"))?;
    validate_spec(&text)?;
    snapshot_before_apply(&current);
    write_0600(&scfg.spec_path, &text).map_err(|e| format!("spec: запись: {e}"))?;
    Ok(removed)
}

/// Установлен ли плагин по соглашению `/usr/libexec/hiawan/plugin-<name>`.
pub(crate) fn plugin_installed(name: &str) -> bool {
    SystemProbe.path_exists(&format!("/usr/libexec/hiawan/plugin-{name}"))
}

/// Есть ли в спеке output этого плагина с непустым секретом (или allow для dnsd).
pub(crate) fn plugin_configured(spec: &serde_json::Value, name: &str) -> bool {
    let has_output = spec
        .get("outputs")
        .and_then(|v| v.as_object())
        .is_some_and(|outputs| {
            outputs
                .values()
                .any(|o| o.get("plugin").and_then(|p| p.as_str()) == Some(name))
        });
    if name == "dnsd" {
        return spec
            .get("plugins")
            .and_then(|p| p.get("allow"))
            .and_then(|a| a.as_array())
            .is_some_and(|a| a.iter().any(|v| v.as_str() == Some(name)));
    }
    if !has_output {
        return false;
    }
    let secret_key = match name {
        "fptn" => "access_token",
        "awg" => "private_key",
        "box" => "credential",
        _ => return false,
    };
    spec.get("outputs")
        .and_then(|v| v.as_object())
        .is_some_and(|outputs| {
            outputs.values().any(|o| {
                o.get("plugin").and_then(|p| p.as_str()) == Some(name)
                    && o.get("box")
                        .and_then(|b| b.get(secret_key))
                        .or_else(|| o.get(secret_key))
                        .and_then(|v| v.as_str())
                        .is_some_and(|v| !v.is_empty())
            })
        })
}

/// Доступные цели маршрутизации: только проверки наличия файлов (без UCI/сети).
pub(crate) fn detect_targets(
    scfg: &hiawan_steerd::supervisor::SupervisorConfig,
) -> serde_json::Value {
    let probe = SystemProbe;
    let text = fs::read_to_string(&scfg.spec_path).unwrap_or_default();
    let spec: serde_json::Value = serde_json::from_str(&text).unwrap_or_default();
    let masque = probe.path_exists("/usr/sbin/hiawan-masque");
    let fptn_installed = probe.path_exists("/usr/libexec/hiawan/plugin-fptn");
    let fptn_configured = plugin_configured(&spec, "fptn");
    let zapret2 = probe.path_exists(ZAPRET2_INIT)
        || probe.path_exists(ZAPRET_INIT)
        || probe.path_exists("/usr/bin/nfqws2");
    let mut targets = serde_json::json!({
        "direct": { "installed": true },
        "masque": { "installed": masque },
        "fptn": { "installed": fptn_installed, "configured": fptn_configured },
        "zapret2": { "installed": zapret2 }
    });
    for name in ["dnsd", "box", "awg"] {
        targets[name] = serde_json::json!({
            "installed": plugin_installed(name),
            "configured": plugin_configured(&spec, name)
        });
    }
    targets
}

/// Привязать список к цели: единственная точка правки spec.json для Host List.
pub(crate) fn bind_target(
    scfg: &hiawan_steerd::supervisor::SupervisorConfig,
    name: &str,
    target: &str,
) -> Result<(), String> {
    let probe = SystemProbe;
    let fptn_ok = probe.path_exists("/usr/libexec/hiawan/plugin-fptn");
    let zapret2_ok = probe.path_exists(ZAPRET2_INIT)
        || probe.path_exists(ZAPRET_INIT)
        || probe.path_exists("/usr/bin/nfqws2");
    let target = if target == "warp" { "masque" } else { target };
    if target == "fptn" && !fptn_ok {
        return Err("plugin-fptn не установлен".into());
    }
    // MARQUE/WARP: привязка списка это политика маршрутизации, а не состояние
    // туннеля. Приватный профиль (/etc/hiawan/warp*.json) может быть создан
    // позже; требовать его здесь значит блокировать сохранение правила.
    if target == "zapret2" && !zapret2_ok {
        return Err("zapret2 не установлен".into());
    }

    let current = fs::read_to_string(&scfg.spec_path).unwrap_or_default();
    let mut spec: serde_json::Value =
        serde_json::from_str(&current).map_err(|e| format!("spec: {e}"))?;

    // plugin=fptn без токена отвергается validate_spec — проверяем заранее.
    if target == "fptn" {
        let configured = spec
            .get("outputs")
            .and_then(|o| o.get("fptn"))
            .and_then(|f| f.get("access_token"))
            .and_then(|v| v.as_str())
            .is_some_and(|t| !t.is_empty());
        if !configured {
            return Err("fptn: нет access_token — добавьте токен в spec.json".into());
        }
    }

    // AWG привязывается к существующему awg-output: конфиг с ключами
    // создаётся импортом .conf, подменять его заглушкой нельзя.
    let mut rule_out = target.to_string();
    if target == "awg" {
        let awg_name = spec
            .get("outputs")
            .and_then(serde_json::Value::as_object)
            .and_then(|outs| {
                outs.iter().find_map(|(name, out)| {
                    (out.get("plugin").and_then(serde_json::Value::as_str) == Some("awg"))
                        .then(|| name.clone())
                })
            })
            .ok_or_else(|| "AWG output не настроен — импортируйте .conf".to_string())?;
        rule_out = awg_name;
        if let Some(allow) = spec
            .get_mut("plugins")
            .and_then(|p| p.get_mut("allow"))
            .and_then(serde_json::Value::as_array_mut)
        {
            let v = serde_json::Value::String("awg".into());
            if !allow.contains(&v) {
                allow.push(v);
            }
        }
    }

    //_outputs: каждый output создаём только при отсутствии.
    {
        let outs = spec
            .as_object_mut()
            .ok_or_else(|| "spec: не объект".to_string())?
            .entry("outputs")
            .or_insert_with(|| serde_json::json!({}))
            .as_object_mut()
            .ok_or_else(|| "spec: outputs не объект".to_string())?;
        match target {
            "fptn" => {
                outs.entry("fptn")
                    .or_insert_with(|| serde_json::json!({ "kind": "plugin", "plugin": "fptn" }));
            }
            "masque" => {
                outs.entry("masque").or_insert_with(|| {
                    serde_json::json!({
                        "kind": "interface", "device": "hiawan-masque0", "on_fail": "direct"
                    })
                });
            }
            "zapret2" => {
                outs.entry("zapret2")
                    .or_insert_with(|| serde_json::json!({ "kind": "direct" }));
            }
            _ => {}
        }
    }

    if target == "masque" {
        if let Some(m) = spec.get_mut("masque") {
            m["enabled"] = serde_json::Value::Bool(true);
        } else if let Some(obj) = spec.as_object_mut() {
            obj.insert(
                "masque".into(),
                serde_json::json!({
                    "enabled": true,
                    "config": "/etc/hiawan/warp-masque.json"
                }),
            );
        }
    }
    if target == "fptn" {
        if let Some(allow) = spec
            .get_mut("plugins")
            .and_then(|p| p.get_mut("allow"))
            .and_then(|v| v.as_array_mut())
        {
            let v = serde_json::Value::String("fptn".into());
            if !allow.contains(&v) {
                allow.push(v);
            }
        }
    }
    if target == "zapret2" {
        let external = spec
            .as_object_mut()
            .ok_or_else(|| "spec: не объект".to_string())?
            .entry("external")
            .or_insert_with(|| serde_json::json!({ "desync_marks": [] }));
        if let Some(marks) = external
            .as_object_mut()
            .and_then(|m| m.get_mut("desync_marks"))
            .and_then(|v| v.as_array_mut())
        {
            let v = serde_json::Value::String("0x40000000".into());
            if !marks.contains(&v) {
                marks.push(v);
            }
        }
    }

    // Правило списка — строго перед catch-all.
    let rule_name = format!("list-{name}");
    let rules = spec
        .as_object_mut()
        .ok_or_else(|| "spec: не объект".to_string())?
        .entry("rules")
        .or_insert_with(|| serde_json::json!([]))
        .as_array_mut()
        .ok_or_else(|| "spec: rules не массив".to_string())?;
    rules.retain(|r| r.get("name").and_then(|v| v.as_str()) != Some(rule_name.as_str()));
    let rule = serde_json::json!({ "name": rule_name, "to": name, "out": rule_out });
    let pos = rules.iter().position(|r| {
        r.get("to")
            .and_then(|v| v.as_str())
            .is_some_and(|v| v == "all")
            || r.get("name")
                .and_then(|v| v.as_str())
                .is_some_and(|v| v == "all" || v == "default")
    });
    match pos {
        Some(i) => rules.insert(i, rule),
        None => rules.push(rule),
    }

    let text = serde_json::to_string(&spec).map_err(|e| format!("spec: {e}"))?;
    validate_spec(&text)?;
    snapshot_before_apply(&current);
    write_0600(&scfg.spec_path, &text).map_err(|e| format!("spec: запись: {e}"))
}

#[cfg(test)]
#[path = "daemon_lists/tests.rs"]
mod tests;
