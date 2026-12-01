//! Обработчики новых RPC в системной обвязке демона: `spec.explain`,
//! `awg.parse_conf/import` и защищённые файлы секретов. Чистая логика — в core.

use super::*;
use hiawan_core::awg_conf::{output_section, parse as parse_awg};
use hiawan_core::explain::{explain_with_hint, parse_list_text};
use hiawan_core::spec::valid_iface_name;
use serde_json::{json, Value};
use std::collections::BTreeMap;
use std::io::Read;

pub(crate) const FPTN_TOKEN_PATH: &str = "/etc/hiawan/fptn.token";
const SECRET_KEYS: &[&str] = &["private_key", "peer_public_key", "preshared_key"];

fn awg_key_path(name: &str) -> String {
    format!("/etc/hiawan/awg-{name}.key")
}

/// Атомарная запись секрета с режимом 0600 (тот же контракт, что у спеки).
pub(crate) fn write_secret_file(path: &str, value: &str) -> Result<(), String> {
    write_0600(path, value).map_err(|e| format!("секрет {path}: {e}"))
}

pub(crate) fn read_secret_file(path: &str) -> Option<String> {
    fs::read_to_string(path)
        .ok()
        .map(|s| s.trim_end().to_string())
}

/// Списки для `explain` читаются с диска, но не меняют состояние движка.
pub(crate) fn load_explain_lists(spec_path: &str) -> BTreeMap<String, Vec<String>> {
    let mut lists = BTreeMap::new();
    let text = fs::read_to_string(spec_path).unwrap_or_default();
    let Ok(spec) = hiawan_core::spec::parse_spec(&text) else {
        return lists;
    };
    let base = Path::new(spec_path)
        .parent()
        .unwrap_or_else(|| Path::new("/"));
    for (name, list) in spec.lists {
        let Some(file) = list.domains_file.as_ref().or(list.prefixes_file.as_ref()) else {
            continue;
        };
        if !control_ext::list_path_is_safe(file) {
            continue;
        }
        let Ok(f) = fs::File::open(base.join(file)) else {
            continue;
        };
        let mut buf = Vec::new();
        let _ = f.take(1024 * 1024).read_to_end(&mut buf);
        lists.insert(name, parse_list_text(&String::from_utf8_lossy(&buf)));
    }
    lists
}

/// `spec.explain`: rule → list → output → route/ctmark/table/desync.
pub(crate) fn spec_explain(ctx: &ExtContext<'_>, query: &str) -> String {
    let text = fs::read_to_string(&ctx.scfg.spec_path).unwrap_or_default();
    let lists = load_explain_lists(&ctx.scfg.spec_path);
    let hint = ctx.engine.route_hint(query);
    match explain_with_hint(&text, query, &lists, &hint) {
        Ok(e) => control_ext::render_explain_response(query, &e),
        Err(e) => control_ext::render_operation_response(false, &e.to_string()),
    }
}

fn parse_section(text: &str, name: &str) -> Result<Value, String> {
    let conf = parse_awg(text).map_err(|e| e.to_string())?;
    output_section(&conf, name).map_err(|e| e.to_string())
}

fn redact_section(section: &mut Value) {
    if let Some(map) = section.as_object_mut() {
        for key in SECRET_KEYS {
            if map.contains_key(*key) {
                map.insert((*key).into(), Value::String(control_ext::REDACTED.into()));
            }
        }
    }
}

/// `awg.parse_conf`: структурированный предпросмотр без приватных ключей.
pub(crate) fn awg_parse(text: &str, name: &str) -> String {
    match parse_section(text, name) {
        Ok(mut section) => {
            redact_section(&mut section);
            control_ext::render_awg_parse_response(&section)
        }
        Err(e) => control_ext::render_operation_response(false, &e),
    }
}

fn awg_import_at(spec_path: &str, name: &str, text: &str, key_path: &str) -> String {
    let result = (|| -> Result<Value, String> {
        let section = parse_section(text, name)?;
        let key = section
            .get("private_key")
            .and_then(Value::as_str)
            .ok_or_else(|| "awg: отсутствует PrivateKey".to_string())?
            .to_string();
        write_secret_file(key_path, &key)?;

        let current = fs::read_to_string(spec_path).unwrap_or_default();
        let mut spec: Value = serde_json::from_str(&current).map_err(|e| format!("spec: {e}"))?;
        let outputs = spec
            .as_object_mut()
            .ok_or_else(|| "spec: не объект".to_string())?
            .entry("outputs")
            .or_insert_with(|| json!({}))
            .as_object_mut()
            .ok_or_else(|| "spec: outputs не объект".to_string())?;
        for (existing, output) in outputs.iter() {
            let is_awg = output.get("plugin").and_then(Value::as_str) == Some("awg");
            if is_awg && existing != name {
                return Err(format!("awg-output '{existing}' уже существует"));
            }
        }
        outputs.insert(name.to_string(), section.clone());

        let merged = serde_json::to_string(&spec).map_err(|e| format!("spec: {e}"))?;
        validate_spec(&merged)?;
        snapshot_before_apply(&current);
        write_0600(spec_path, &merged).map_err(|e| format!("spec: запись: {e}"))?;
        Ok(section)
    })();
    match result {
        Ok(mut section) => {
            redact_section(&mut section);
            control_ext::render_awg_import_response(name, &section)
        }
        Err(e) => control_ext::render_operation_response(false, &e),
    }
}

/// `awg.import`: импорт `.conf` с ключом в отдельном файле 0600.
pub(crate) fn awg_import(ctx: &ExtContext<'_>, name: &str, text: &str) -> String {
    let key_dir = Path::new(&ctx.scfg.spec_path)
        .parent()
        .unwrap_or_else(|| Path::new("/etc/hiawan"));
    let key_path = key_dir.join(
        awg_key_path(name)
            .split('/')
            .next_back()
            .unwrap_or("awg.key"),
    );
    awg_import_at(&ctx.scfg.spec_path, name, text, &key_path.to_string_lossy())
}

/// Синхронизация секретов с защищёнными файлами: новый токен/ключ
/// сохраняется в файл 0600, маркер редактирования восстанавливается из
/// файла, если в прежней спеке значения не было.
pub(crate) fn sync_secret_files(old: &str, new: &str, fptn_path: &str) -> Result<String, String> {
    let mut nv: Value = serde_json::from_str(new).map_err(|e| format!("spec: {e}"))?;
    let old_token = serde_json::from_str::<Value>(old).ok().and_then(|v| {
        v["outputs"]["fptn"]["access_token"]
            .as_str()
            .map(str::to_string)
    });

    if let Some(token) = nv["outputs"]["fptn"]["access_token"]
        .as_str()
        .map(str::to_string)
    {
        let resolved = if control_ext::is_redacted(&token) {
            old_token.or_else(|| read_secret_file(fptn_path))
        } else {
            write_secret_file(fptn_path, &token)?;
            Some(token)
        };
        if let Some(value) = resolved {
            nv["outputs"]["fptn"]["access_token"] = Value::String(value);
        }
    }

    let outputs = nv.get_mut("outputs").and_then(Value::as_object_mut);
    if let Some(outputs) = outputs {
        for (name, output) in outputs.iter_mut() {
            let is_awg = output.get("plugin").and_then(Value::as_str) == Some("awg");
            if !is_awg || !valid_iface_name(name) {
                continue;
            }
            let redacted = output
                .get("private_key")
                .and_then(Value::as_str)
                .is_some_and(control_ext::is_redacted);
            if redacted {
                if let Some(key) = read_secret_file(&awg_key_path(name)) {
                    output["private_key"] = Value::String(key);
                }
            }
        }
    }
    serde_json::to_string(&nv).map_err(|e| format!("spec: {e}"))
}

#[cfg(test)]
#[path = "daemon_ops/tests.rs"]
mod tests;
