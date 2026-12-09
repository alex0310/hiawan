//! Построение аргументов `nft add element` для DNS fast-path (§21).
//! Чистая функция: никаких вызовов ядра, всё покрывается unit-тестами.

use hiawan_core::dns_cache::{parse_ip, IpAddr};
use std::vec::Vec;

/// Компактный IP из DNS-канала → (v6, текстовый адрес).
pub fn ip_text(ip: &IpAddr) -> (bool, String) {
    match ip {
        IpAddr::V4(a) => (false, format!("{}.{}.{}.{}", a[0], a[1], a[2], a[3])),
        IpAddr::V6(a) => (true, std::net::Ipv6Addr::from(*a).to_string()),
    }
}

/// `nft add element inet hiawan hiawan_v4_<route_id> { <ip> }`.
/// Адрес проверяется парсером и должен соответствовать семейству набора —
/// в команду не попадает ничего, кроме литерального IP.
pub fn element_args(v6: bool, route_id: u8, ip: &str) -> Option<Vec<String>> {
    let parsed = parse_ip(ip)?;
    if matches!(parsed, IpAddr::V6(_)) != v6 {
        return None;
    }
    let set = format!(
        "{}_{}",
        if v6 { "hiawan_v6" } else { "hiawan_v4" },
        route_id
    );
    Some(
        ["add", "element", "inet", "hiawan", &set, "{", ip, "}"]
            .iter()
            .map(|s| (*s).to_string())
            .collect(),
    )
}

/// Аргументы для временного исключения: `hiawan_direct_v4/v6`.
pub fn direct_element_args(v6: bool, ip: &str) -> Option<Vec<String>> {
    let parsed = parse_ip(ip)?;
    if matches!(parsed, IpAddr::V6(_)) != v6 {
        return None;
    }
    let set = if v6 {
        "hiawan_direct_v6"
    } else {
        "hiawan_direct_v4"
    };
    Some(
        ["add", "element", "inet", "hiawan", set, "{", ip, "}"]
            .iter()
            .map(|s| (*s).to_string())
            .collect(),
    )
}

/// Убрать временное исключение, если прямой доступ тоже не работает.
pub fn delete_direct_element_args(v6: bool, ip: &str) -> Option<Vec<String>> {
    let parsed = parse_ip(ip)?;
    if matches!(parsed, IpAddr::V6(_)) != v6 {
        return None;
    }
    let set = if v6 {
        "hiawan_direct_v6"
    } else {
        "hiawan_direct_v4"
    };
    Some(
        ["delete", "element", "inet", "hiawan", set, "{", ip, "}"]
            .iter()
            .map(|s| (*s).to_string())
            .collect(),
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn builds_v4_and_v6_elements() {
        assert_eq!(
            element_args(false, 2, "8.6.112.0"),
            Some(
                vec![
                    "add",
                    "element",
                    "inet",
                    "hiawan",
                    "hiawan_v4_2",
                    "{",
                    "8.6.112.0",
                    "}",
                ]
                .into_iter()
                .map(str::to_string)
                .collect()
            )
        );
        assert_eq!(
            element_args(true, 0, "2606:4700::1"),
            Some(
                vec![
                    "add",
                    "element",
                    "inet",
                    "hiawan",
                    "hiawan_v6_0",
                    "{",
                    "2606:4700::1",
                    "}",
                ]
                .into_iter()
                .map(str::to_string)
                .collect()
            )
        );
    }

    #[test]
    fn rejects_bad_ip_and_wrong_family() {
        assert_eq!(element_args(false, 2, "not-an-ip"), None);
        assert_eq!(element_args(false, 2, "8.6.112.0/24"), None);
        assert_eq!(element_args(false, 2, "2606:4700::1"), None);
        assert_eq!(element_args(true, 2, "8.6.112.0"), None);
    }
}

#[test]
fn renders_dns_cache_addresses() {
    assert_eq!(
        ip_text(&IpAddr::V4([8, 6, 112, 0])),
        (false, "8.6.112.0".to_string())
    );
    let (v6, text) = ip_text(&IpAddr::V6([
        0x26, 0x06, 0x47, 0, 0x11, 0, 0x88, 0x88, 0, 0, 0, 0, 0, 0, 0, 1,
    ]));
    assert!(v6);
    assert_eq!(text, "2606:4700:1100:8888::1");
}

#[test]
fn direct_element_is_validated() {
    assert_eq!(direct_element_args(false, "7tv.app"), None);
    let cmd = direct_element_args(false, "46.62.197.208").unwrap();
    assert_eq!(cmd[4], "hiawan_direct_v4");
    assert_eq!(cmd[6], "46.62.197.208");
    assert!(direct_element_args(true, "46.62.197.208").is_none());
}

#[test]
fn direct_element_can_be_deleted() {
    let cmd = delete_direct_element_args(false, "46.62.197.208").unwrap();
    assert_eq!(cmd[0], "delete");
    assert_eq!(cmd[4], "hiawan_direct_v4");
    assert_eq!(delete_direct_element_args(false, "bad"), None);
}
