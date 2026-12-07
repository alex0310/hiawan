//! Файлы списков, которые hiawan генерирует для Zapret2 (§Host List → zapret2).
//!
//! Zapret2 читает списки только из своего каталога `/opt/zapret2/ipset`, поэтому
//! список, привязанный к цели `zapret2`, дублируется туда отдельным файлом.
//! Манифест `/etc/hiawan/zapret-hostlists.json` (0600, атомарная запись)
//! помечает файлы, созданные hiawan: автоимпорт не принимает их за
//! пользовательские (`zapret_auto_*`), а удаление списка убирает и файл.

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::io;
use std::path::{Path, PathBuf};

/// Каталог Zapret2: только сюда разрешено писать сгенерированные списки.
pub const ZAPRET_LIST_DIR: &str = "/opt/zapret2/ipset";
/// Манифест «имя списка hiawan → созданный файл».
pub const MANIFEST_PATH: &str = "/etc/hiawan/zapret-hostlists.json";
/// Лимит одного списка — тот же, что у hiawan-списков (§Host List).
pub const MAX_ZAPRET_LIST_BYTES: usize = 512 * 1024;
/// Префикс имён, которые автоимпорт создаёт из пользовательских файлов.
pub const AUTO_PREFIX: &str = "zapret_auto_";

/// Имя файла в каталоге Zapret2. LuCI Zapret2 принимает только
/// `zapret_(hosts|ipset)_[a-zA-Z0-9_]+\.txt`, поэтому дефисы → подчёркивания.
pub fn hostlist_filename(name: &str) -> String {
    format!("zapret_hosts_{}.txt", name.replace('-', "_"))
}

/// Список уже лежит в каталоге Zapret2 (например, `zapret_user_exclude`) —
/// hiawan не должен перезаписывать такой файл своим содержимым.
pub fn is_zapret_native(path: &str) -> bool {
    Path::new(path).starts_with(ZAPRET_LIST_DIR)
}

fn read_manifest(path: &Path) -> BTreeMap<String, String> {
    fs::read_to_string(path)
        .ok()
        .and_then(|text| serde_json::from_str(&text).ok())
        .unwrap_or_default()
}

/// Запись манифеста `0600` через tmp+rename: файл не появляется под именем
/// раньше времени и не теряется при обрыве питания.
fn write_manifest(path: &Path, map: &BTreeMap<String, String>) -> io::Result<()> {
    if map.is_empty() {
        let _ = fs::remove_file(path);
        return Ok(());
    }
    let text = serde_json::to_string(map).map_err(io::Error::other)?;
    let tmp = path.with_extension("json.tmp");
    let _ = fs::remove_file(&tmp);
    {
        use std::io::Write;
        use std::os::unix::fs::OpenOptionsExt;
        let mut f = fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(&tmp)?;
        f.write_all(text.as_bytes())?;
        f.sync_all()?;
    }
    fs::rename(&tmp, path)
}

/// Файлы, созданные hiawan (значения манифеста). Манифеста нет или он битый —
/// пустое множество: чужие файлы тогда не трогаем.
pub fn manifest_filenames(path: &Path) -> BTreeSet<String> {
    read_manifest(path).into_values().collect()
}

/// Создать файл списка в каталоге Zapret2 и запомнить его в манифесте.
pub fn write_hostlist_at(
    dir: &Path,
    manifest: &Path,
    name: &str,
    text: &str,
) -> Result<PathBuf, String> {
    if !hiawan_core::hostlist::valid_list_name(name) {
        return Err("некорректное имя списка".into());
    }
    if text.len() > MAX_ZAPRET_LIST_BYTES {
        return Err("слишком большой список".into());
    }
    let file = hostlist_filename(name);
    let mut map = read_manifest(manifest);
    let path = dir.join(&file);
    // Файл вне манифеста создал кто-то другой — не перезаписываем его.
    if path.exists() && map.get(name) != Some(&file) {
        return Err(format!("файл {file} уже существует и не создан hiawan"));
    }
    fs::create_dir_all(dir).map_err(|e| format!("mkdir: {e}"))?;
    fs::write(&path, text).map_err(|e| format!("write: {e}"))?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = fs::set_permissions(&path, fs::Permissions::from_mode(0o644));
    }
    map.insert(name.to_string(), file);
    write_manifest(manifest, &map).map_err(|e| format!("манифест: {e}"))?;
    Ok(path)
}

/// Удалить файл, созданный hiawan, и его запись в манифесте.
/// `Ok(false)` — файла hiawan не было (чужие файлы не трогаем).
pub fn remove_hostlist_at(dir: &Path, manifest: &Path, name: &str) -> Result<bool, String> {
    let mut map = read_manifest(manifest);
    let Some(file) = map.remove(name) else {
        return Ok(false);
    };
    let removed = fs::remove_file(dir.join(&file)).is_ok();
    write_manifest(manifest, &map).map_err(|e| format!("манифест: {e}"))?;
    Ok(removed)
}

/// `zapret_auto_youtube` → `zapret_hosts_youtube.txt`.
pub fn auto_import_file(key: &str) -> Option<String> {
    let stem = key.strip_prefix(AUTO_PREFIX)?;
    (!stem.is_empty()).then(|| format!("zapret_hosts_{stem}.txt"))
}

/// Ключи автоимпорта, чей файл исчез из каталога: их надо убрать из spec.
/// Файл, созданный hiawan, устаревшим не считается — он по-прежнему лежит
/// в каталоге, просто импортировать его как пользовательский не нужно.
pub fn stale_auto_keys<'a>(
    keys: impl IntoIterator<Item = &'a str>,
    present: &BTreeSet<String>,
) -> Vec<String> {
    let mut stale: Vec<String> = keys
        .into_iter()
        .filter(|key| match auto_import_file(key) {
            Some(file) => !present.contains(&file),
            None => key.starts_with(AUTO_PREFIX),
        })
        .map(str::to_string)
        .collect();
    stale.sort();
    stale
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Изолированный каталог на время одного теста.
    fn scratch(tag: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!(
            "hiawan-zapret-hostlist-{tag}-{}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        dir
    }

    #[test]
    fn filename_matches_zapret_ui_regex() {
        assert_eq!(hostlist_filename("discord"), "zapret_hosts_discord.txt");
        // Дефисы недопустимы в LuCI Zapret2 — заменяем на подчёркивание.
        assert_eq!(hostlist_filename("my-list"), "zapret_hosts_my_list.txt");
        for name in ["a", "my_list", "my-list", "youtube2"] {
            let file = hostlist_filename(name);
            let stem = file
                .strip_prefix("zapret_hosts_")
                .and_then(|s| s.strip_suffix(".txt"))
                .unwrap();
            assert!(!stem.is_empty());
            assert!(
                stem.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_'),
                "{file}"
            );
        }
    }

    #[test]
    fn native_paths_are_the_ipset_dir_only() {
        assert!(is_zapret_native(
            "/opt/zapret2/ipset/zapret_hosts_user_exclude.txt"
        ));
        assert!(!is_zapret_native("/etc/hiawan/lists/discord.txt"));
        assert!(!is_zapret_native("/opt/zapret2/ipset2/x.txt"));
    }

    #[test]
    fn write_and_remove_roundtrip_updates_manifest() {
        let dir = scratch("roundtrip");
        let manifest = dir.join("zapret-hostlists.json");
        let list_dir = dir.join("ipset");

        let path = write_hostlist_at(&list_dir, &manifest, "discord", "example.org\n").unwrap();
        assert_eq!(path, list_dir.join("zapret_hosts_discord.txt"));
        assert_eq!(fs::read_to_string(&path).unwrap(), "example.org\n");
        assert_eq!(
            manifest_filenames(&manifest),
            ["zapret_hosts_discord.txt".to_string()]
                .into_iter()
                .collect()
        );

        write_hostlist_at(&list_dir, &manifest, "my-list", "a.example\n").unwrap();
        assert!(list_dir.join("zapret_hosts_my_list.txt").is_file());
        assert_eq!(manifest_filenames(&manifest).len(), 2);

        assert!(remove_hostlist_at(&list_dir, &manifest, "discord").unwrap());
        assert!(!list_dir.join("zapret_hosts_discord.txt").exists());
        assert_eq!(
            manifest_filenames(&manifest),
            ["zapret_hosts_my_list.txt".to_string()]
                .into_iter()
                .collect()
        );

        // Последняя запись убирает и сам манифест.
        assert!(remove_hostlist_at(&list_dir, &manifest, "my-list").unwrap());
        assert!(!manifest.exists());
        // Повторное удаление ничего не находит и не падает.
        assert!(!remove_hostlist_at(&list_dir, &manifest, "my-list").unwrap());
        assert!(!remove_hostlist_at(&list_dir, &manifest, "stranger").unwrap());
    }

    #[test]
    fn write_rejects_bad_names_and_oversized_text() {
        let dir = scratch("rejects");
        let manifest = dir.join("zapret-hostlists.json");
        let list_dir = dir.join("ipset");
        assert!(write_hostlist_at(&list_dir, &manifest, "../evil", "x").is_err());
        assert!(write_hostlist_at(&list_dir, &manifest, "UPPER", "x").is_err());
        assert!(write_hostlist_at(&list_dir, &manifest, "", "x").is_err());
        let big = "a".repeat(MAX_ZAPRET_LIST_BYTES + 1);
        assert!(write_hostlist_at(&list_dir, &manifest, "big", &big).is_err());
        assert!(!manifest.exists());
        assert!(!list_dir.exists());
    }

    #[test]
    fn write_and_remove_report_filesystem_errors() {
        // create_dir_all падает, если на месте каталога лежит файл.
        let d = scratch("err-mkdir");
        let blocker = d.join("not-a-dir");
        fs::write(&blocker, "x").unwrap();
        assert!(write_hostlist_at(&blocker, &d.join("m.json"), "a", "x")
            .unwrap_err()
            .contains("mkdir"));

        // fs::write падает, если целевой файл — каталог. Манифест должен
        // уже знать это имя, иначе сработает защита от чужого файла.
        let d = scratch("err-write");
        let list_dir = d.join("ipset");
        let manifest = d.join("m.json");
        fs::create_dir_all(list_dir.join("zapret_hosts_a.txt")).unwrap();
        fs::write(&manifest, r#"{"a":"zapret_hosts_a.txt"}"#).unwrap();
        assert!(write_hostlist_at(&list_dir, &manifest, "a", "x")
            .unwrap_err()
            .contains("write"));

        // Tmp-файл манифеста занят каталогом — запись манифеста не удалась.
        let d = scratch("err-manifest");
        let manifest = d.join("m.json");
        fs::create_dir_all(manifest.with_extension("json.tmp")).unwrap();
        assert!(write_hostlist_at(&d.join("ipset"), &manifest, "a", "x")
            .unwrap_err()
            .contains("манифест"));

        // То же при удалении: манифест ещё не пустой, поэтому перезапись идёт.
        let d = scratch("err-manifest-remove");
        let list_dir = d.join("ipset");
        let manifest = d.join("m.json");
        write_hostlist_at(&list_dir, &manifest, "a", "x").unwrap();
        write_hostlist_at(&list_dir, &manifest, "b", "y").unwrap();
        fs::create_dir_all(manifest.with_extension("json.tmp")).unwrap();
        assert!(remove_hostlist_at(&list_dir, &manifest, "a")
            .unwrap_err()
            .contains("манифест"));
    }

    #[test]
    fn write_refuses_foreign_file_but_rewrites_own() {
        let dir = scratch("foreign");
        let manifest = dir.join("zapret-hostlists.json");
        let list_dir = dir.join("ipset");
        fs::create_dir_all(&list_dir).unwrap();
        fs::write(list_dir.join("zapret_hosts_mine.txt"), "user data\n").unwrap();

        // Файл не создан hiawan — содержимое пользователя не трогаем.
        assert!(write_hostlist_at(&list_dir, &manifest, "mine", "hiawan\n").is_err());
        assert_eq!(
            fs::read_to_string(list_dir.join("zapret_hosts_mine.txt")).unwrap(),
            "user data\n"
        );

        // Пользователь убрал чужой файл — hiawan создаёт свой и дальше правит его.
        fs::remove_file(list_dir.join("zapret_hosts_mine.txt")).unwrap();
        write_hostlist_at(&list_dir, &manifest, "mine", "hiawan\n").unwrap();
        write_hostlist_at(&list_dir, &manifest, "mine", "hiawan v2\n").unwrap();
        assert_eq!(
            fs::read_to_string(list_dir.join("zapret_hosts_mine.txt")).unwrap(),
            "hiawan v2\n"
        );
    }

    #[test]
    fn missing_or_broken_manifest_reads_as_empty() {
        let dir = scratch("manifest");
        assert!(manifest_filenames(&dir.join("absent.json")).is_empty());
        let broken = dir.join("broken.json");
        fs::write(&broken, "{not json").unwrap();
        assert!(manifest_filenames(&broken).is_empty());
        assert_eq!(
            auto_import_file("zapret_auto_x"),
            Some("zapret_hosts_x.txt".into())
        );
        assert_eq!(auto_import_file("zapret_auto_"), None);
        assert_eq!(auto_import_file("zapret_hosts_x.txt"), None);
    }

    #[test]
    fn stale_keys_ignore_present_and_foreign_files() {
        let present: BTreeSet<String> = [
            // Файл создан hiawan и лежит в каталоге: не импортируем, но и не удаляем.
            "zapret_hosts_discord.txt".to_string(),
            // Пользовательский файл: импортируется, ключ не устаревший.
            "zapret_hosts_youtube.txt".to_string(),
        ]
        .into_iter()
        .collect();
        let keys = [
            "zapret_auto_discord",
            "zapret_auto_youtube",
            "zapret_auto_gone",
            "zapret_auto_",
            "lists_from_elsewhere",
        ];
        assert_eq!(
            stale_auto_keys(keys, &present),
            ["zapret_auto_", "zapret_auto_gone"]
        );
        assert!(stale_auto_keys(["zapret_auto_youtube"], &present).is_empty());
    }
}
