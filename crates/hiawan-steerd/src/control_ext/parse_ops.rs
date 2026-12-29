//! Разбор параметров AWG-RPC: `conf` по ТЗ, `text`/`spec` для совместимости.

use super::{spec_param, str_param, text_param_key, ExtendedRequest, MAX_SPEC_TEXT};
use serde_json::Value;

/// `.conf` принимается в `conf`, `text` или через tmp-файл в `spec`.
pub fn awg_input(v: &Value) -> Option<(Option<String>, Option<String>)> {
    let conf = text_param_key(v, "conf")
        .or_else(|| text_param_key(v, "text"))
        .filter(|s| s.len() <= MAX_SPEC_TEXT);
    let path = spec_param(v);
    if conf.is_none() && path.is_none() {
        return None;
    }
    Some((conf, path))
}

/// FPTN-администрирование из LuCI: фиксированные методы, имя выхода
/// проверяется как имя списка (без `/` и `..`).
/// Работа с ring-журналом: без параметров от клиента (путь/имя файла задаёт демон).
pub fn parse_logs_request(method: &str) -> Option<ExtendedRequest> {
    match method {
        "logs.save" => Some(ExtendedRequest::LogsSave),
        "logs.clear" => Some(ExtendedRequest::LogsClear),
        _ => None,
    }
}

/// `route.test`: только домен/IP-limited Length, без произвольных URL/команд.
pub fn parse_route_test_request(method: &str, v: &Value) -> Option<ExtendedRequest> {
    if method != "route.test" {
        return None;
    }
    let query = str_param(v, "query")?;
    (!query.is_empty() && query.len() <= 253 && !query.contains(' ')).then(|| {
        ExtendedRequest::RouteTest {
            query: query.to_string(),
        }
    })
}

pub fn parse_fptn_request(method: &str, v: &Value) -> Option<ExtendedRequest> {
    match method {
        "fptn.up" => Some(ExtendedRequest::FptnUp),
        "fptn.down" => Some(ExtendedRequest::FptnDown),
        "fptn.install" => Some(ExtendedRequest::FptnInstall),
        "fptn.remove" => Some(ExtendedRequest::FptnRemove),
        "fptn.pkg_status" => Some(ExtendedRequest::FptnPkgStatus),
        "fptn.check_network" => {
            let params = v.get("params");
            let text = |key: &str| {
                params
                    .and_then(|p| p.get(key))
                    .and_then(|x| x.as_str())
                    .unwrap_or("")
                    .to_string()
            };
            let timeout_ms = params
                .and_then(|p| p.get("timeout_ms"))
                .and_then(|x| x.as_u64())
                .unwrap_or(8000);
            Some(ExtendedRequest::FptnCheckNet {
                sni: text("sni"),
                bypass_method: text("bypass_method"),
                preferred_server: text("preferred_server"),
                timeout_ms,
            })
        }
        "fptn.token_delete" => {
            let name = str_param(v, "name")?;
            hiawan_core::hostlist::valid_list_name(name).then(|| ExtendedRequest::FptnTokenDelete {
                name: name.to_string(),
            })
        }
        _ => None,
    }
}

/// Установка/удаление Zapret2 — только фиксированные методы, без параметров
/// от клиента (защита от произвольных команд).
pub fn parse_zapret2_request(method: &str, v: &Value) -> Option<ExtendedRequest> {
    match method {
        "zapret2.install" => Some(ExtendedRequest::Zapret2Install),
        "zapret2.remove" => Some(ExtendedRequest::Zapret2Remove),
        "zapret2.status" => Some(ExtendedRequest::Zapret2Status),
        "warp.profile_create" => Some(ExtendedRequest::WarpProfileCreate),
        "warp.profile_delete" => Some(ExtendedRequest::WarpProfileDelete),
        "warp.profile_status" => Some(ExtendedRequest::WarpProfileStatus),
        "zapret2.autolists_get" => Some(ExtendedRequest::ZapretAutoGet),
        "zapret2.autolists_set" => Some(ExtendedRequest::ZapretAutoSet {
            enabled: v.get("params")?.get("enabled")?.as_bool()?,
        }),
        "zapret2.autolists_remove" => Some(ExtendedRequest::ZapretAutoRemove {
            name: v.get("params")?.get("name")?.as_str()?.to_string(),
        }),
        "zapret2.list_files" => Some(ExtendedRequest::Zapret2ListFiles),
        "zapret2.list_get" => Some(ExtendedRequest::Zapret2ListGet {
            name: v.get("params")?.get("name")?.as_str()?.to_string(),
        }),
        "zapret2.list_save" => Some(ExtendedRequest::Zapret2ListSave {
            name: v.get("params")?.get("name")?.as_str()?.to_string(),
            text: v.get("params")?.get("text")?.as_str()?.to_string(),
        }),
        _ => None,
    }
}

/// Тест DNS-сервера по индексу из spec.dns.servers (без произвольных URL).
pub fn parse_dns_request(method: &str, v: &Value) -> Option<ExtendedRequest> {
    if method != "dns.test" {
        return None;
    }
    let params = v.get("params")?;
    let index = params.get("index")?.as_u64()? as usize;
    let address = params
        .get("address")
        .and_then(|a| a.as_str())
        .filter(|a| !a.is_empty() && a.len() <= 512)
        .map(|a| a.to_string());
    Some(ExtendedRequest::DnsTest { index, address })
}
