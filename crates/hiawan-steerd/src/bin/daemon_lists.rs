//! Файловые операции Host List и загрузка списков по URL.

use super::*;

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
    let text = serde_json::to_string(&spec).map_err(|e| format!("spec: {e}"))?;
    validate_spec(&text)?;
    snapshot_before_apply(&current);
    write_0600(&scfg.spec_path, &text).map_err(|e| format!("spec: запись: {e}"))?;
    Ok(removed)
}
