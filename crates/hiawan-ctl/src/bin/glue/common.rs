//! Общие мелочи системной обвязки CLI: диагностика и кавычки для `sh -c`.

/// Единый формат сообщения об ошибке для всех glue-команд.
pub(crate) fn fail(msg: &str) -> i32 {
    eprintln!("hiawan-ctl: {msg}");
    1
}

/// Одинарные кавычки для аргументов `sh -c`.
pub(crate) fn sh_quote(s: &str) -> String {
    format!("'{}'", s.replace('\'', "'\\''"))
}
