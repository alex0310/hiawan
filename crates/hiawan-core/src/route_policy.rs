//! Политика «домен → route_id» для passive DNS-классификации (§21/§25).
//! Sans-I/O: только нормализация доменов и поиск по suffix, без файлов и syscall.
//! Правила приходят из спеки через системную обвязку (steerd).

use alloc::collections::BTreeMap;
use alloc::string::{String, ToString};
use alloc::vec::Vec;

/// Детерминированная карта доменов в идентификаторы маршрута.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RoutePolicy {
    domains: BTreeMap<String, u8>,
    default_route_id: u8,
}

impl RoutePolicy {
    pub fn new(default_route_id: u8) -> RoutePolicy {
        RoutePolicy {
            domains: BTreeMap::new(),
            default_route_id,
        }
    }

    pub fn default_route_id(&self) -> u8 {
        self.default_route_id
    }

    pub fn len(&self) -> usize {
        self.domains.len()
    }

    pub fn is_empty(&self) -> bool {
        self.domains.is_empty()
    }

    /// Добавить домен (или суффикс вида `.example.com`) с заданным route_id.
    /// Повторная запись перезаписывает прежнюю — последнее правило побеждает.
    pub fn add_domain(&mut self, domain: &str, route_id: u8) {
        let key = normalize_domain(domain);
        if !key.is_empty() {
            self.domains.insert(key, route_id);
        }
    }

    /// Самый длинный совпавший суффикс побеждает; нет совпадения → default.
    pub fn route_id_for(&self, domain: &str) -> u8 {
        let host = normalize_domain(domain);
        if host.is_empty() {
            return self.default_route_id;
        }
        if let Some(id) = self.domains.get(&host) {
            return *id;
        }
        let bytes = host.as_bytes();
        let mut found = None;
        for (i, b) in bytes.iter().enumerate() {
            if *b == b'.' {
                // ключи в карте хранятся без ведущей точки — ищем суффикс после '.'
                if let Some(id) = self.domains.get(&host[i + 1..]) {
                    found = Some(*id);
                    break;
                }
                // но разрешаем и записи вида ".example.com"
                if let Some(id) = self.domains.get(&host[i..]) {
                    found = Some(*id);
                    break;
                }
            }
        }
        found.unwrap_or(self.default_route_id)
    }

    /// Список доменов в детерминированном порядке (для диагностики/тестов).
    pub fn domains(&self) -> Vec<(&str, u8)> {
        self.domains
            .iter()
            .map(|(d, id)| (d.as_str(), *id))
            .collect()
    }
}

/// Привести домен к нижнему регистру, убрать префикс `domain:` и завершающую точку.
pub fn normalize_domain(raw: &str) -> String {
    let mut s = raw.trim().to_ascii_lowercase();
    if let Some(rest) = s.strip_prefix("domain:") {
        s = rest.trim().to_string();
    }
    while s.ends_with('.') {
        s.pop();
    }
    s
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn normalize_domain_variants() {
        assert_eq!(normalize_domain("  EXAMPLE.COM. "), "example.com");
        assert_eq!(normalize_domain("domain:Sub.Example."), "sub.example");
        assert_eq!(normalize_domain(".."), "");
    }

    #[test]
    fn exact_and_longest_suffix_win() {
        let mut p = RoutePolicy::new(0);
        p.add_domain("example.com", 1);
        p.add_domain(".internal.example.com", 2);
        p.add_domain("exact.example.com", 3);
        assert_eq!(p.route_id_for("EXAMPLE.COM."), 1);
        assert_eq!(p.route_id_for("a.example.com"), 1);
        assert_eq!(p.route_id_for("host.internal.example.com"), 2);
        assert_eq!(p.route_id_for("exact.example.com"), 3);
        assert_eq!(p.route_id_for("unknown.net"), 0);
    }

    #[test]
    fn empty_policy_uses_default_and_ignores_empty_keys() {
        let p = RoutePolicy::new(1);
        assert!(p.is_empty());
        assert_eq!(p.len(), 0);
        assert_eq!(p.route_id_for(""), 1);
        assert_eq!(p.route_id_for("x.example"), 1);
        let mut p = RoutePolicy::new(0);
        p.add_domain("  . ", 5);
        assert!(p.is_empty());
        assert!(p.domains().is_empty());
    }

    #[test]
    fn later_rule_overwrites_earlier() {
        let mut p = RoutePolicy::new(0);
        p.add_domain("a.example", 1);
        p.add_domain("A.EXAMPLE.", 2);
        assert_eq!(p.len(), 1);
        assert_eq!(p.route_id_for("a.example"), 2);
        assert_eq!(p.default_route_id(), 0);
    }
}
