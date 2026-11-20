#![no_main]
//! Искажённые `.minisig`: битый base64, усечённые 4 строки, невалидный
//! trusted comment, legacy "ED". Парсер не должен паниковать.
//!
//! ВАЖНО (найдено smoke-прогоном): `String::from_utf8_lossy(data)` на каждом
//! прогоне аллоцирует новую строку, и ASAN-карантин раздувает RSS до
//! `-rss_limit_mb=256` → libFuzzer ложно сообщает OOM (код 71), хотя живых
//! чанков всего ~2800. Поэтому harness работает **без heap-аллокаций**:
//! валидный UTF-8 берётся как `&str` по ссылке, невалидный приводится к ASCII
//! в стековом буфере. Структура входа (длины строк, число token'ов) сохраняется.
//!
//! `MAX_INPUT` намеренно больше `MAX_MINISIG_SIZE` (2048): фаззер проверяет
//! обе стороны границы, а входы сверх лимита парсер отсекает до base64.
use libfuzzer_sys::fuzz_target;

const MAX_INPUT: usize = 4096;

fn check(text: &str) {
    let _ = hiawan_steerd::minisig::parse_signature_file(text);
    let _ = hiawan_steerd::minisig::parse_trusted_comment(text);
}

fuzz_target!(|data: &[u8]| {
    // Самый частый путь: вход уже валидный UTF-8 → заимствуем, ноль аллокаций.
    if let Ok(text) = std::str::from_utf8(data) {
        check(text);
        return;
    }
    // Невалидный UTF-8: маппим не-ASCII в '?' в стеке, строка гарантированно
    // валидна и тоже не аллоцируется. Парсер всё равно видит произвольный текст.
    let n = data.len().min(MAX_INPUT);
    let mut buf = [0u8; MAX_INPUT];
    for (dst, src) in buf[..n].iter_mut().zip(&data[..n]) {
        *dst = if src.is_ascii() { *src } else { b'?' };
    }
    if let Ok(text) = std::str::from_utf8(&buf[..n]) {
        check(text);
    }
});
