//! Чтение/патч spec.json с атомарной записью.

use super::parse::UpstreamSpec;
use serde_json::{json, Value};
use std::fs;
use std::io::ErrorKind;
use std::path::Path;

pub fn load_spec(path: &Path) -> Result<Value, String> {
    let raw = fs::read_to_string(path)
        .map_err(|e| format!("не удалось прочитать {}: {e}", path.display()))?;
    serde_json::from_str(&raw).map_err(|e| format!("некорректный JSON в {}: {e}", path.display()))
}

fn default_spec() -> Value {
    json!({
        "version": 2,
        "lan": { "devices": ["br-lan"] },
        "outputs": { "direct": { "kind": "direct" } },
        "rules": [ { "name": "all", "out": "direct" } ],
        "dns": { "fakeip": "198.18.0.0/15", "servers": [], "cache": true }
    })
}

/// Читает spec; если файла нет — создаёт директорию и возвращает дефолтный spec.
/// Файл записывает вызывающий код (save_spec_atomic), чтобы не мутировать FS при ошибках.
pub fn load_or_init_spec(path: &Path) -> Result<Value, String> {
    match fs::read_to_string(path) {
        Ok(raw) => serde_json::from_str(&raw)
            .map_err(|e| format!("некорректный JSON в {}: {e}", path.display())),
        Err(e) if e.kind() == ErrorKind::NotFound => {
            if let Some(parent) = path.parent() {
                fs::create_dir_all(parent).map_err(|e| {
                    format!("не удалось создать директорию {}: {e}", parent.display())
                })?;
            }
            Ok(default_spec())
        }
        Err(e) => Err(format!("не удалось прочитать {}: {e}", path.display())),
    }
}

fn serialize_error(e: serde_json::Error) -> String {
    format!("ошибка сериализации spec.json: {e}")
}

pub fn save_spec_atomic(path: &Path, root: &Value) -> Result<(), String> {
    let out = serde_json::to_string_pretty(root).map_err(serialize_error)?;
    let tmp = path.with_extension("json.tmp");
    fs::write(&tmp, out + "\n")
        .map_err(|e| format!("не удалось записать {}: {e}", tmp.display()))?;
    fs::rename(&tmp, path).map_err(|e| {
        format!(
            "не удалось переименовать {} -> {}: {e}",
            tmp.display(),
            path.display()
        )
    })?;
    Ok(())
}

pub fn ensure_dns(root: &mut Value) -> Result<&mut serde_json::Map<String, Value>, String> {
    let obj = root
        .as_object_mut()
        .ok_or_else(|| "spec.json: корень должен быть объектом".to_string())?;
    let dns = obj
        .entry("dns")
        .or_insert_with(|| json!({"fakeip":"198.18.0.0/15","servers":[],"cache":true}));
    dns.as_object_mut()
        .ok_or_else(|| "spec.json: dns должен быть объектом".to_string())
}

pub fn append_servers(root: &mut Value, specs: &[UpstreamSpec]) -> Result<Vec<Value>, String> {
    let dns = ensure_dns(root)?;
    let servers = dns
        .entry("servers")
        .or_insert_with(|| Value::Array(Vec::new()));
    let arr = servers
        .as_array_mut()
        .ok_or_else(|| "spec.json: dns.servers должен быть массивом".to_string())?;
    let mut added = Vec::new();
    for s in specs {
        let v = s.to_json();
        arr.push(v.clone());
        added.push(v);
    }
    Ok(added)
}

pub fn replace_origin_servers(
    root: &mut Value,
    origin_url: &str,
    specs: &[UpstreamSpec],
) -> Result<bool, String> {
    let dns = ensure_dns(root)?;
    let servers = dns
        .entry("servers")
        .or_insert_with(|| Value::Array(Vec::new()));
    let arr = servers
        .as_array_mut()
        .ok_or_else(|| "spec.json: dns.servers должен быть массивом".to_string())?;
    let new_vals: Vec<Value> = specs.iter().map(|s| s.to_json()).collect();
    let old_group: Vec<Value> = arr
        .iter()
        .filter(|i| i.get("origin_url").and_then(|v| v.as_str()) == Some(origin_url))
        .cloned()
        .collect();
    let changed = old_group != new_vals;
    if !changed {
        return Ok(false);
    }
    let mut out = Vec::with_capacity(arr.len());
    let mut inserted = false;
    for item in arr.iter() {
        let is_origin = item.get("origin_url").and_then(|v| v.as_str()) == Some(origin_url);
        if is_origin {
            if !inserted {
                out.extend(new_vals.iter().cloned());
                inserted = true;
            }
        } else {
            out.push(item.clone());
        }
    }
    if !inserted {
        out.extend(new_vals);
    }
    *arr = out;
    Ok(true)
}

pub fn origin_urls(root: &Value) -> Vec<String> {
    let mut out = Vec::new();
    let Some(servers) = root
        .get("dns")
        .and_then(|d| d.get("servers"))
        .and_then(|s| s.as_array())
    else {
        return out;
    };
    for s in servers {
        if let Some(u) = s.get("origin_url").and_then(|v| v.as_str()) {
            if !out.iter().any(|x: &String| x == u) {
                out.push(u.to_string());
            }
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;
    use std::time::{SystemTime, UNIX_EPOCH};

    fn tmp(name: &str) -> std::path::PathBuf {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        std::env::temp_dir().join(format!("hiawan-spec-{name}-{nanos}.json"))
    }

    fn sample_spec() -> UpstreamSpec {
        UpstreamSpec {
            protocol: "doh".into(),
            address: "1.2.3.4".into(),
            port: 443,
            sni: Some("x.test".into()),
            path: Some("/dns-query".into()),
            detour: None,
            origin_url: Some("https://x.test/dns-query".into()),
        }
    }

    #[test]
    fn load_save_and_append() {
        let p = tmp("load");
        fs::write(&p, r#"{"version":2}"#).unwrap();
        let mut root = load_spec(&p).unwrap();
        let added = append_servers(&mut root, &[sample_spec()]).unwrap();
        assert_eq!(added.len(), 1);
        save_spec_atomic(&p, &root).unwrap();
        let root2 = load_spec(&p).unwrap();
        assert_eq!(root2["dns"]["servers"].as_array().unwrap().len(), 1);
        let _ = fs::remove_file(&p);
    }

    #[test]
    fn replace_origin_servers_changes_only_when_needed() {
        let mut root = json!({"version":2,"dns":{"servers":[{"protocol":"doh","address":"1.1.1.1","port":443,"sni":"x.test","path":"/dns-query","origin_url":"https://x.test/dns-query"}]}});
        let s = sample_spec();
        let changed = replace_origin_servers(
            &mut root,
            "https://x.test/dns-query",
            std::slice::from_ref(&s),
        )
        .unwrap();
        assert!(changed);
        let changed2 = replace_origin_servers(&mut root, "https://x.test/dns-query", &[s]).unwrap();
        assert!(!changed2);
    }

    #[test]
    fn origin_urls_dedup() {
        let root = json!({"dns":{"servers":[{"origin_url":"https://a"},{"origin_url":"https://a"},{"origin_url":"https://b"},{"address":"1.1.1.1"}]}});
        assert_eq!(
            origin_urls(&root),
            vec!["https://a".to_string(), "https://b".to_string()]
        );
    }

    #[test]
    fn ensure_dns_and_errors() {
        let mut root = json!({"version":2});
        let dns = ensure_dns(&mut root).unwrap();
        assert!(dns.contains_key("servers"));
        assert!(load_spec(Path::new("/no/such/spec.json")).is_err());
        let p = tmp("bad");
        fs::write(&p, "not json").unwrap();
        assert!(load_spec(&p).is_err());
        let _ = fs::remove_file(&p);
    }

    #[test]
    fn load_or_init_spec_creates_dir_and_default() {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let dir = std::env::temp_dir().join(format!("hiawan-spec-init-{nanos}"));
        let p = dir.join("nested/spec.json");
        let _ = fs::remove_dir_all(&dir);
        let root = load_or_init_spec(&p).unwrap();
        assert_eq!(root["version"], 2);
        assert_eq!(root["lan"]["devices"][0], "br-lan");
        assert_eq!(root["rules"][0]["out"], "direct");
        assert_eq!(root["dns"]["servers"].as_array().unwrap().len(), 0);
        assert!(dir.join("nested").is_dir());
        assert!(!p.exists(), "load_or_init_spec не должен записывать файл");
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn load_or_init_spec_reads_existing() {
        let p = tmp("init-existing");
        fs::write(&p, r#"{"version":2,"lan":{"devices":["br-lan"]},"outputs":{"direct":{"kind":"direct"}},"rules":[{"name":"all","out":"direct"}]}"#).unwrap();
        let root = load_or_init_spec(&p).unwrap();
        assert_eq!(root["version"], 2);
        let _ = fs::remove_file(&p);
    }

    #[test]
    fn load_or_init_spec_reports_bad_json_and_mkdir_failure() {
        let p = tmp("init-bad-json");
        fs::write(&p, "not json").unwrap();
        assert!(load_or_init_spec(&p)
            .unwrap_err()
            .contains("некорректный JSON"));
        let _ = fs::remove_file(&p);

        // /proc root rejects mkdir, while reading a missing path there is NotFound.
        let err = load_or_init_spec(Path::new("/proc/hiawan-ctl-coverage/spec.json")).unwrap_err();
        assert!(err.contains("не удалось создать директорию"), "{err}");
    }

    #[test]
    fn save_spec_atomic_reports_write_and_rename_errors() {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let dir = std::env::temp_dir().join(format!("hiawan-spec-atomic-{nanos}"));
        fs::create_dir_all(&dir).unwrap();

        let missing_dir = dir.join("absent/spec.json");
        assert!(save_spec_atomic(&missing_dir, &json!({"version": 2}))
            .unwrap_err()
            .contains("не удалось записать"));

        let target_dir = dir.join("spec.json");
        fs::create_dir(&target_dir).unwrap();
        assert!(save_spec_atomic(&target_dir, &json!({"version": 2}))
            .unwrap_err()
            .contains("не удалось переименовать"));
        let _ = fs::remove_file(target_dir.with_extension("json.tmp"));
        let _ = fs::remove_dir_all(&dir);

        let bad = serde_json::from_str::<Value>("{").unwrap_err();
        assert!(serialize_error(bad).contains("ошибка сериализации spec.json"));
    }

    #[test]
    fn dns_sections_are_created_and_type_errors_reported() {
        let mut root = json!(42);
        assert!(ensure_dns(&mut root).is_err());

        let mut root = json!({"dns": 5});
        assert!(ensure_dns(&mut root).is_err());

        let mut root = json!({"dns": {"servers": 5}});
        assert!(append_servers(&mut root, &[sample_spec()]).is_err());
        assert!(
            replace_origin_servers(&mut root, "https://x.test/dns-query", &[sample_spec()])
                .is_err()
        );

        // Missing dns/servers entries are created by both patch helpers.
        let mut root = json!({"dns": {}});
        assert_eq!(
            append_servers(&mut root, &[sample_spec()]).unwrap().len(),
            1
        );
        let mut root = json!({"dns": {}});
        assert!(
            replace_origin_servers(&mut root, "https://x.test/dns-query", &[sample_spec()])
                .unwrap()
        );
        assert_eq!(root["dns"]["servers"].as_array().unwrap().len(), 1);
    }
}
