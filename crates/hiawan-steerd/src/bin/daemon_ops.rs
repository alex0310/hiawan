//! Обработчики новых RPC в системной обвязке демона: `spec.explain`,
//! `awg.parse_conf/import` и единое хранение секретов в файлах `0600`.
//! Чистая логика разбора — в `hiawan-core`, чтение `file:` — в `secrets`.

use super::*;
use hiawan_core::awg_conf::{output_section, parse as parse_awg};
use hiawan_core::explain::{explain_with_hint, parse_list_text};
use hiawan_core::secret::{self, FILE_PREFIX};
use serde_json::{json, Value};
use std::collections::BTreeMap;
use std::io::Read;

/// Имя файла с приватным ключом AWG: `/etc/hiawan/secrets/awg-<name>.key`.
pub(crate) fn awg_key_name(name: &str) -> String {
    format!("awg-{name}.key")
}

/// Имя файла с токеном FPTN: `/etc/hiawan/secrets/fptn-<name>.token`.
pub(crate) fn fptn_token_name(name: &str) -> String {
    format!("fptn-{name}.token")
}

/// Полный путь секрета с проверкой имени (без `..` и разделителей пути).
pub(crate) fn secret_file_path(base: &Path, name: &str) -> Result<String, String> {
    hiawan_steerd::secrets::path_in(base, name)
        .map(|p| p.to_string_lossy().into_owned())
        .ok_or_else(|| format!("недопустимое имя файла секрета: {name}"))
}

/// Каталог спеки — база для каталога `secrets`.
pub(crate) fn spec_base(spec_path: &str) -> &Path {
    Path::new(spec_path)
        .parent()
        .unwrap_or_else(|| Path::new("/"))
}

/// Ссылка на секрет в `spec.json` (`file:/etc/hiawan/secrets/...`).
pub(crate) fn secret_ref(path: &str) -> String {
    format!("{FILE_PREFIX}{path}")
}

/// Атомарная запись секрета: каталог `0700`, файл `0600`.
pub(crate) fn write_secret_file(path: &str, value: &str) -> Result<(), String> {
    if let Some(parent) = Path::new(path).parent() {
        fs::create_dir_all(parent).map_err(|e| format!("секреты: {e}"))?;
        fs::set_permissions(parent, fs::Permissions::from_mode(0o700))
            .map_err(|e| format!("секреты: chmod: {e}"))?;
    }
    write_0600(path, value).map_err(|e| format!("секрет {path}: {e}"))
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

/// `explain`: rule → list → output → route/ctmark/table/desync.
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
        for key in ["private_key", "peer_public_key"] {
            if map.contains_key(key) {
                map.insert(key.into(), Value::String(control_ext::REDACTED.into()));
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

/// Записать output в спеку, ключ — в отдельный файл `0600`.
fn write_awg_output(spec_path: &str, name: &str, text: &str) -> Result<Value, String> {
    let mut section = parse_section(text, name)?;
    let key = section
        .get("private_key")
        .and_then(Value::as_str)
        .ok_or_else(|| "awg: отсутствует PrivateKey".to_string())?
        .to_string();
    let path = secret_file_path(spec_base(spec_path), &awg_key_name(name))?;
    write_secret_file(&path, &key)?;
    section["private_key"] = Value::String(secret_ref(&path));

    let current = fs::read_to_string(spec_path).unwrap_or_default();
    let mut spec: Value = serde_json::from_str(&current).map_err(|e| format!("spec: {e}"))?;

    // WARP/MASQUE и AmneziaWG получают от Cloudflare один IPv4 (обычно
    // 172.16.0.2/32). Два интерфейса с одним адресом дают дублирующие
    // local-маршруты. При импорте берём соседний адрес из той же сети:
    // AWG-пир принимает трафик с любого адреса своего туннеля (проверено).
    let masque_ip = spec
        .get("masque")
        .and_then(|m| m.get("config"))
        .and_then(Value::as_str)
        .and_then(|p| fs::read_to_string(p).ok())
        .and_then(|t| serde_json::from_str::<Value>(&t).ok())
        .and_then(|profile| {
            profile
                .get("ipv4")
                .and_then(Value::as_str)
                .map(str::to_string)
        });
    if let Some(ip) = masque_ip.as_deref() {
        if let Some(addrs) = section.get_mut("address").and_then(Value::as_array_mut) {
            for addr in addrs.iter_mut() {
                if addr.as_str().and_then(|s| s.split('/').next()) == ip.split('/').next() {
                    if let Some(alt) = hiawan_steerd::awg_config::alternate_ipv4(ip) {
                        *addr = Value::String(alt);
                    }
                }
            }
        }
    }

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

    // plugin=awg обязан быть в plugins.allow, иначе validate_spec отвергнет.
    let allow = spec
        .as_object_mut()
        .and_then(|m| {
            m.entry("plugins")
                .or_insert_with(|| json!({}))
                .as_object_mut()
        })
        .and_then(|m| m.entry("allow").or_insert_with(|| json!([])).as_array_mut())
        .ok_or_else(|| "spec: plugins.allow не массив".to_string())?;
    let allowed = serde_json::Value::String("awg".into());
    if !allow.contains(&allowed) {
        allow.push(allowed);
    }

    let merged = serde_json::to_string(&spec).map_err(|e| format!("spec: {e}"))?;
    validate_spec(&merged)?;
    snapshot_before_apply(&current);
    write_0600(spec_path, &merged).map_err(|e| format!("spec: запись: {e}"))?;
    Ok(section)
}

/// Перенести инлайн-секрет в файл `0600` и вернуть `file:`-ссылку.
fn migrate_secret(value: &str, base: &Path, file_name: &str) -> Result<String, String> {
    let path = secret_file_path(base, file_name)?;
    write_secret_file(&path, value)?;
    Ok(secret_ref(&path))
}

/// `awg.import`: импорт `.conf`, при `apply` — немедленное применение спеки.
pub(crate) fn awg_import(
    ctx: &mut ExtContext<'_>,
    name: &str,
    text: &str,
    apply: bool,
    now: u64,
) -> String {
    let result = (|| -> Result<Value, String> {
        let section = write_awg_output(&ctx.scfg.spec_path, name, text)?;
        if apply {
            // Импорт — явное добавление конфига пользователем: даже если
            // такой же output уже был в памяти (например, туннель опущен
            // кнопкой Down), one-shot должен поднять интерфейс заново.
            ctx.supervisor.last_awg_config = None;
            let out = apply_spec(
                ctx.supervisor,
                ctx.scfg,
                ctx.ring,
                ctx.engine,
                now,
                Some(&ctx.scfg.spec_path),
            );
            refresh_warp(ctx.scfg, ctx.warp, now);
            if !out.ok {
                return Err(out.message);
            }
        }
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

/// При сохранении спеки новые секреты пишутся в файлы `0600`, а маркер
/// `***REDACTED***` сохраняет прежнее значение (в т.ч. `file:`-ссылку).
pub(crate) fn sync_secret_files(old: &str, new: &str, base: &Path) -> Result<String, String> {
    let mut nv: Value = serde_json::from_str(new).map_err(|e| format!("spec: {e}"))?;
    let ov: Value = serde_json::from_str(old).unwrap_or(Value::Null);
    let Some(outputs) = nv.get_mut("outputs").and_then(Value::as_object_mut) else {
        return serde_json::to_string(&nv).map_err(|e| format!("spec: {e}"));
    };
    for (name, output) in outputs.iter_mut() {
        let plugin = output.get("plugin").and_then(Value::as_str).unwrap_or("");
        let (key, file_name) = match plugin {
            "fptn" => ("access_token", fptn_token_name(name)),
            "awg" => ("private_key", awg_key_name(name)),
            _ => continue,
        };
        let Some(value) = output.get(key).and_then(Value::as_str).map(str::to_string) else {
            continue;
        };
        let resolved = if secret::is_secret_ref(&value) {
            Some(value)
        } else if control_ext::is_redacted(&value) {
            let previous = ov
                .get("outputs")
                .and_then(|o| o.get(name))
                .and_then(|o| o.get(key))
                .and_then(Value::as_str)
                .map(str::to_string);
            match previous {
                Some(old_value) if secret::is_secret_ref(&old_value) => Some(old_value),
                Some(old_value) => Some(migrate_secret(&old_value, base, &file_name)?),
                None => {
                    let path = secret_file_path(base, &file_name)?;
                    (Path::new(&path).exists()).then(|| secret_ref(&path))
                }
            }
        } else {
            Some(migrate_secret(&value, base, &file_name)?)
        };
        if let Some(resolved) = resolved {
            output[key] = Value::String(resolved);
        }
    }
    serde_json::to_string(&nv).map_err(|e| format!("spec: {e}"))
}

#[cfg(test)]
#[path = "daemon_ops/tests.rs"]
mod tests;

/// `awg.delete`: удалить AWG-output и его `file:`-секрет, затем применить спеку.
pub(crate) fn awg_delete(ctx: &mut ExtContext<'_>, name: &str, now: u64) -> String {
    let req_name = name.to_string();
    let result = (|| -> Result<Value, String> {
        if !hiawan_core::spec::valid_iface_name(&req_name) {
            return Err("некорректное имя output".to_string());
        }
        let current = fs::read_to_string(&ctx.scfg.spec_path).unwrap_or_default();
        let mut spec: Value = serde_json::from_str(&current).map_err(|e| format!("spec: {e}"))?;
        let outputs = spec
            .as_object_mut()
            .and_then(|m| m.get_mut("outputs"))
            .and_then(Value::as_object_mut)
            .ok_or_else(|| "spec: outputs не объект".to_string())?;
        let section = outputs
            .get(&req_name)
            .cloned()
            .ok_or_else(|| format!("output '{req_name}' не найден"))?;
        if section.get("plugin").and_then(Value::as_str) != Some("awg") {
            return Err(format!("output '{req_name}' не является awg"));
        }
        outputs.remove(&req_name);
        // Снимаем ip rule/route таблицы 103 до удаления интерфейса.
        if let Some(iface) = section.get("iface").and_then(Value::as_str) {
            if let Ok(mut rt) = hiawan_steerd::rtnetlink::Rtnetlink::open() {
                hiawan_steerd::rtnetlink::cleanup_tunnel_routing(
                    &mut rt,
                    hiawan_steerd::rtnetlink::TunnelRouteIds::new(
                        hiawan_core::dns_cache::ROUTE_ID_AWG,
                    ),
                    Some(iface),
                    false,
                );
            }
            hiawan_steerd::awg_config::sync_firewall_zone(iface, false, &mut |_| {});
        }
        let mut file_removed = false;
        if let Some(path) = section
            .get("private_key")
            .and_then(Value::as_str)
            .and_then(|s| s.strip_prefix(FILE_PREFIX))
        {
            let secret = Path::new(path);
            if secret.is_absolute() && secret.starts_with("/etc/hiawan/secrets/") {
                file_removed = fs::remove_file(secret).is_ok();
            }
        }
        let has_awg = outputs
            .values()
            .any(|o| o.get("plugin").and_then(Value::as_str) == Some("awg"));
        if !has_awg {
            if let Some(allow) = spec
                .as_object_mut()
                .and_then(|m| m.get_mut("plugins"))
                .and_then(Value::as_object_mut)
                .and_then(|m| m.get_mut("allow"))
                .and_then(Value::as_array_mut)
            {
                allow.retain(|v| v.as_str() != Some("awg"));
            }
        }
        let merged = serde_json::to_string(&spec).map_err(|e| format!("spec: {e}"))?;
        validate_spec(&merged)?;
        snapshot_before_apply(&current);
        write_0600(&ctx.scfg.spec_path, &merged).map_err(|e| format!("spec: запись: {e}"))?;
        let out = apply_spec(
            ctx.supervisor,
            ctx.scfg,
            ctx.ring,
            ctx.engine,
            now,
            Some(&ctx.scfg.spec_path),
        );
        if !out.ok {
            return Err(out.message);
        }
        Ok(
            json!({ "ok": true, "name": req_name, "file_removed": file_removed, "generation": out.generation }),
        )
    })();
    match result {
        Ok(v) => format!("{{\"jsonrpc\":\"2.0\",\"id\":1,\"result\":{v}}}"),
        Err(e) => control_ext::render_operation_response(false, &e),
    }
}
