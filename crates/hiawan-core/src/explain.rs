//! Объяснение решения по спеке без сети и без обращения к плагинам (§4/§6 ТЗ).
//!
//! "First match wins": правила разбираются сверху вниз; первое правило, чьё
//! ограничение `to` совпадает с запросом (или отсутствует), и есть решение.
//! Содержимое списков передаётся вызывающим (системная обвязка читает файлы),
//! сам разбор остаётся чистым и офлайн.

use crate::dns_cache::parse_ip;
use crate::mark;
use crate::model::Family;
use crate::route_policy::Cidr;
use crate::spec;
use alloc::collections::BTreeMap;
use alloc::format;
use alloc::string::{String, ToString};
use alloc::vec::Vec;

/// Подсказка из живого состояния демона: маршрут и внешняя марка из
/// DNS-кэша/политики. `sans-I/O`: ядро получает уже готовые значения.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct RouteHint {
    pub route_id: u8,
    pub desync_mark: u32,
    pub cached_domain: Option<String>,
}

impl RouteHint {
    pub fn zapret2_desync(&self) -> bool {
        self.desync_mark & mark::ZAPRET2_DESYNC_BIT != 0
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Explanation {
    /// Имя победившего правила; `None` — ни одно правило не совпало.
    pub rule: Option<String>,
    /// Список доменов/CIDR, который дал совпадение.
    pub list: Option<String>,
    /// Выход из спеки (`out`) или `default`, если правил не было.
    pub output: String,
    /// Человекочитаемая причина на русском.
    pub reason: String,
    /// Итоговый route_id из политики/кэша.
    pub route_id: u8,
    /// Полная метка, которую увидит пакет (`0x%08x`).
    pub ctmark: String,
    /// Таблица маршрутизации: `None` для прямого выхода.
    pub table: Option<u32>,
    /// Внешняя марка desync (например, 0x40000000 zapret2).
    pub desync_mark: u32,
    /// Признак внешней desync zapret2 (бит 0x40000000).
    pub zapret2_desync: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ExplainError {
    BadSpec(String),
    EmptyQuery,
}

impl core::fmt::Display for ExplainError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            ExplainError::BadSpec(e) => write!(f, "спека: {e}"),
            ExplainError::EmptyQuery => write!(f, "пустой запрос"),
        }
    }
}

fn family_of(query: &str) -> Family {
    if query.contains(':') {
        Family::V6
    } else {
        Family::V4
    }
}

fn family_matches(rule: Option<&Family>, query: &Family) -> bool {
    match rule {
        None | Some(Family::Both) => true,
        Some(f) => f == query,
    }
}

fn to_matches(items: &[&str], query: &str) -> bool {
    items.iter().any(|item| {
        *item == query || (!query.contains(':') && item.starts_with('.') && query.ends_with(*item))
    })
}

/// Нормализация строк из внешнего списка: комментарии/пустоты отбрасываются,
/// регистр и завершающая точка снимаются; CIDR остаётся как есть.
pub fn parse_list_text(text: &str) -> Vec<String> {
    let mut out = Vec::new();
    for line in text.lines() {
        let raw = line.trim();
        if raw.is_empty() || raw.starts_with('#') {
            continue;
        }
        let value = raw.trim_end_matches('.').to_ascii_lowercase();
        if !value.is_empty() && !out.contains(&value) {
            out.push(value);
        }
    }
    out
}

fn parse_cidr_v4(text: &str) -> Option<Cidr> {
    let (net, prefix) = text.split_once('/')?;
    let prefix: u8 = prefix.parse().ok()?;
    if prefix > 32 {
        return None;
    }
    let mut octets = [0u8; 4];
    for (i, part) in net.split('.').enumerate() {
        if i >= 4 {
            return None;
        }
        octets[i] = part.parse().ok()?;
    }
    Some(Cidr::new_v4(octets, prefix))
}

fn entry_matches(entry: &str, query: &str) -> bool {
    if let Some(cidr) = parse_cidr_v4(entry) {
        return match parse_ip(query) {
            Some(ip) => cidr.contains(&ip),
            None => false,
        };
    }
    entry == query
        || (!query.contains(':') && query.to_ascii_lowercase().ends_with(&format!(".{entry}")))
}

/// Первое совпадение с учётом содержимого внешних списков (`lists`).
pub fn explain_with_lists(
    spec_text: &str,
    query: &str,
    lists: &BTreeMap<String, Vec<String>>,
) -> Result<Explanation, ExplainError> {
    explain_with_hint(spec_text, query, lists, &RouteHint::default())
}

/// То же, но с подсказкой из оперативного состояния (политика + DNS-кэш).
pub fn explain_with_hint(
    spec_text: &str,
    query: &str,
    lists: &BTreeMap<String, Vec<String>>,
    hint: &RouteHint,
) -> Result<Explanation, ExplainError> {
    let query = query.trim();
    if query.is_empty() {
        return Err(ExplainError::EmptyQuery);
    }
    let parsed = spec::parse_spec(spec_text).map_err(|e| ExplainError::BadSpec(e.to_string()))?;
    let family = family_of(query);
    let verdict = mark::route_verdict(hint.route_id, hint.desync_mark);
    for rule in &parsed.rules {
        if !family_matches(rule.family.as_ref(), &family) {
            continue;
        }
        let mut hit_list: Option<String> = None;
        let hit = match &rule.to {
            None => true,
            Some(to) => to.items().iter().any(|name| {
                if *name == query {
                    return true;
                }
                match lists.get(*name) {
                    Some(entries) => entries.iter().any(|e| {
                        let matched = entry_matches(e, query);
                        if matched {
                            hit_list = Some((*name).to_string());
                        }
                        matched
                    }),
                    None => to_matches(&[*name], query),
                }
            }),
        };
        if hit {
            return Ok(Explanation {
                rule: Some(rule.name.to_string()),
                list: hit_list,
                output: rule.out.to_string(),
                reason: format!("первое совпадение: правило {}", rule.name),
                route_id: verdict.route_id,
                ctmark: format!("0x{:08x}", verdict.ctmark),
                table: verdict.table,
                desync_mark: hint.desync_mark,
                zapret2_desync: verdict.zapret2_desync,
            });
        }
    }
    Ok(Explanation {
        rule: None,
        list: None,
        output: String::from("default"),
        reason: String::from("ни одно правило не совпало; действует выход по умолчанию"),
        route_id: verdict.route_id,
        ctmark: format!("0x{:08x}", verdict.ctmark),
        table: verdict.table,
        desync_mark: hint.desync_mark,
        zapret2_desync: verdict.zapret2_desync,
    })
}

/// Найти первое совпадение без внешних списков (для офлайн-вызовов).
pub fn explain(spec_text: &str, query: &str) -> Result<Explanation, ExplainError> {
    explain_with_lists(spec_text, query, &BTreeMap::new())
}

#[cfg(test)]
mod tests;
