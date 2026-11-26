//! Число или возрастающий диапазон `lower-upper` из AWG 3.x.
//!
//! В `.conf` и в `awg setconf` одно и то же поле может быть как одиночным
//! числом (`H1 = 1`), так и диапазоном (`H1 = 1-4`). В `spec.json` сохраняем
//! оба вида как строку, чтобы не потерять информацию и не ломать старые спеки
//! с числами: десериализатор приводит число к строке.

use alloc::string::{String, ToString};
use serde::{Deserialize, Deserializer};

#[derive(Deserialize)]
#[serde(untagged)]
enum NumOrStr {
    Num(u64),
    Str(String),
}

/// `Option<String>`, который принимает и число, и строку, и `null`.
pub fn de_opt<'de, D>(deserializer: D) -> Result<Option<String>, D::Error>
where
    D: Deserializer<'de>,
{
    Ok(
        Option::<NumOrStr>::deserialize(deserializer)?.map(|v| match v {
            NumOrStr::Num(n) => n.to_string(),
            NumOrStr::Str(s) => s,
        }),
    )
}

/// Разобрать `n` или `lo-hi`; старший предел обязательно не меньше младшего.
pub fn parse(s: &str) -> Option<(u64, u64)> {
    let (lo, hi) = match s.split_once('-') {
        Some((lo, hi)) => (lo, hi),
        None => (s, s),
    };
    if lo.is_empty()
        || hi.is_empty()
        || !lo.bytes().all(|b| b.is_ascii_digit())
        || !hi.bytes().all(|b| b.is_ascii_digit())
    {
        return None;
    }
    let lo = lo.parse::<u64>().ok()?;
    let hi = hi.parse::<u64>().ok()?;
    (lo <= hi).then_some((lo, hi))
}

/// Диапазон или число в границах `0..=max`.
pub fn valid(s: &str, max: u64) -> bool {
    parse(s).is_some_and(|(_, hi)| hi <= max)
}

/// `PersistentKeepalive`: AWG 3.x дополнительно принимает `off` (выключено).
pub fn valid_keepalive(s: &str, max: u64) -> bool {
    s.eq_ignore_ascii_case("off") || valid(s, max)
}

pub fn overlaps(a: &str, b: &str) -> bool {
    match (parse(a), parse(b)) {
        (Some((lo_a, hi_a)), Some((lo_b, hi_b))) => lo_a <= hi_b && lo_b <= hi_a,
        _ => false,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[derive(Debug, Deserialize, PartialEq, Eq)]
    struct Holder {
        #[serde(default, deserialize_with = "de_opt")]
        value: Option<String>,
    }

    #[test]
    fn deserializes_number_string_and_null() {
        let from = |json: &str| serde_json::from_str::<Holder>(json).unwrap().value;
        assert_eq!(from(r#"{"value":25}"#), Some("25".to_string()));
        assert_eq!(from(r#"{"value":"20-30"}"#), Some("20-30".to_string()));
        assert_eq!(from(r#"{"value":null}"#), None);
        assert_eq!(from("{}"), None);
        // Нечисло и не строка отклоняются.
        assert!(serde_json::from_str::<Holder>(r#"{"value":true}"#).is_err());
    }

    #[test]
    fn parses_and_validates_ranges() {
        assert_eq!(parse("25"), Some((25, 25)));
        assert_eq!(parse("20-30"), Some((20, 30)));
        for bad in ["", "-", "1-", "-1", "30-20", "1-2-3", "a-b", "1 - 2", "+1"] {
            assert_eq!(parse(bad), None, "{bad}");
        }
        assert!(valid("65535", 65535));
        assert!(!valid("65536", 65535));
        assert!(valid("1-4294967295", u64::from(u32::MAX)));
        assert!(!valid("1-4294967296", u64::from(u32::MAX)));
    }

    #[test]
    fn keepalive_accepts_off_and_bounded_ranges() {
        for good in ["off", "OFF", "0", "25", "20-30", "65535"] {
            assert!(valid_keepalive(good, 65535), "{good}");
        }
        for bad in ["", "maybe", "65536", "30-20", "1-65536", "-1"] {
            assert!(!valid_keepalive(bad, 65535), "{bad}");
        }
    }

    #[test]
    fn detects_overlaps() {
        assert!(overlaps("1-5", "4-9"));
        assert!(overlaps("2", "1-3"));
        assert!(!overlaps("1-2", "3-4"));
        assert!(!overlaps("bogus", "1-4"));
        assert!(!overlaps("1-4", "bogus"));
    }
}
