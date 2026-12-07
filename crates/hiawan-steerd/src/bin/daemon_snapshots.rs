//! Постоянные снимки спки для отката apply (§13 ТЗ). Вынесено из `daemon_ctl`,
//! чтобы тот оставался в пределе 500 строк: логика здесь прежняя.

use super::*;

/// Имя постоянной точки отката: монотонное по времени.
fn new_snapshot_name() -> String {
    let ms = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_millis();
    format!("snapshot-{ms}.json")
}

pub(crate) fn snapshot_entries() -> Result<Vec<String>, String> {
    let rd = fs::read_dir(SNAPSHOT_DIR).map_err(|e| format!("snapshots: {e}"))?;
    let mut names = Vec::new();
    for entry in rd.flatten() {
        let name = entry.file_name().to_string_lossy().into_owned();
        if snapshot_name_is_safe(&name) {
            names.push(name);
        }
    }
    names.sort();
    Ok(names)
}

/// Сохранить постоянный снимок и ограничить их число (§13: диск роутера).
pub(crate) fn write_named_snapshot(text: &str) -> Result<String, String> {
    fs::create_dir_all(SNAPSHOT_DIR).map_err(|e| format!("snapshots: {e}"))?;
    fs::set_permissions(SNAPSHOT_DIR, fs::Permissions::from_mode(0o700))
        .map_err(|e| format!("snapshots: chmod: {e}"))?;
    // Повторный снимок того же содержимого не создаём (apply делает snapshot
    // и сам, и через вызов spec.apply — иначе копии размножаются).
    if let Ok(names) = snapshot_entries() {
        if let Some(last) = names.last() {
            if fs::read_to_string(format!("{SNAPSHOT_DIR}/{last}")).unwrap_or_default() == text {
                return Ok(last.clone());
            }
        }
    }
    let name = new_snapshot_name();
    write_0600(&format!("{SNAPSHOT_DIR}/{name}"), text).map_err(|e| format!("snapshots: {e}"))?;
    let mut names = snapshot_entries()?;
    while names.len() > MAX_SNAPSHOTS {
        let oldest = names.remove(0);
        let _ = fs::remove_file(format!("{SNAPSHOT_DIR}/{oldest}"));
    }
    Ok(name)
}

pub(crate) fn restore_named(spec_path: &str, name: &str) -> Result<(), String> {
    if !snapshot_name_is_safe(name) {
        return Err("некорректное имя снимка".into());
    }
    let text = fs::read_to_string(format!("{SNAPSHOT_DIR}/{name}"))
        .map_err(|e| format!("снимок {name}: {e}"))?;
    write_0600(spec_path, &text).map_err(|e| format!("запись спки: {e}"))
}

/// Перед каждым apply сохраняем **последнюю применённую** спеку (из памяти
/// супервизора, а не из уже изменённого файла) — основа для rollback.
pub(crate) fn snapshot_before_apply(last_applied: &str) {
    let old = fs::read_to_string(SNAPSHOT_PATH).unwrap_or_default();
    if old != last_applied {
        let _ = write_0600(SNAPSHOT_PATH, last_applied);
    }
    let _ = write_named_snapshot(last_applied);
}

pub(crate) fn restore_snapshot(spec_path: &str) -> Result<(), String> {
    let text = fs::read_to_string(SNAPSHOT_PATH).map_err(|e| format!("снимок: {e}"))?;
    let current = fs::read_to_string(spec_path).unwrap_or_default();
    if current != text {
        write_0600(spec_path, &text).map_err(|e| format!("запись спки: {e}"))?;
    }
    Ok(())
}
