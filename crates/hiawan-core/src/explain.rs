//! Объяснение решения по спеке без сети и без обращения к плагинам (§4/§6 ТЗ).
//!
//! "First match wins": правила разбираются сверху вниз; первое правило, чьё
//! ограничение `to` совпадает с запросом (или отсутствует), и есть решение.
//! Списки из файлов и DNS не читаются — `explain` полностью офлайн.

use crate::model::Family;
use crate::spec;
use alloc::format;
use alloc::string::{String, ToString};

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Explanation {
    /// Имя победившего правила; `None` — ни одно правило не совпало.
    pub rule: Option<String>,
    /// Выход из спеки (`out`) или `default`, если правил не было.
    pub output: String,
    /// Человекочитаемая причина на русском.
    pub reason: String,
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

/// Найти первое совпадающее правило. Возвращает отказ на некорректной спеке,
/// чтобы «ещё не поддерживается» не превращалось в молчаливое `direct`.
pub fn explain(spec_text: &str, query: &str) -> Result<Explanation, ExplainError> {
    let query = query.trim();
    if query.is_empty() {
        return Err(ExplainError::EmptyQuery);
    }
    let parsed = spec::parse_spec(spec_text).map_err(|e| ExplainError::BadSpec(e.to_string()))?;
    let family = family_of(query);
    for rule in &parsed.rules {
        if !family_matches(rule.family.as_ref(), &family) {
            continue;
        }
        let hit = match &rule.to {
            None => true,
            Some(to) => to_matches(&to.items(), query),
        };
        if hit {
            return Ok(Explanation {
                rule: Some(rule.name.to_string()),
                output: rule.out.to_string(),
                reason: format!("первое совпадение: правило {}", rule.name),
            });
        }
    }
    Ok(Explanation {
        rule: None,
        output: String::from("default"),
        reason: String::from("ни одно правило не совпало; действует выход по умолчанию"),
    })
}

#[cfg(test)]
mod tests;
