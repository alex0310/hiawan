//! Контракт метрик (§9 ТЗ). Одна ответственность: минимальный HTTP/1.1-ответ
//! для `GET /metrics` на TCP `127.0.0.1:9842` без полноценного парсера и без
//! криптографии. Сетевой `accept4`/`epoll` живёт в `hiawan-steerd` (итерация F).

use alloc::vec::Vec;

pub const METRICS_ADDR: &str = "127.0.0.1:9842";
pub const METRICS_PORT: u16 = 9842;
pub const METRICS_PATH: &str = "/metrics";

/// Жёстко зашитый заголовок. Никаких вычислений, форматирования и зависимостей.
pub const RESPONSE_HEAD: &[u8] =
    b"HTTP/1.1 200 OK\r\nContent-Type: text/plain; version=0.0.4\r\nConnection: close\r\n\r\n";

/// Проверка первых байт запроса. Полноценный HTTP-парсер запрещён: достаточно
/// убедиться, что это `GET /metrics`.
pub fn is_metrics_request(head: &[u8]) -> bool {
    head == b"GET /metrics"
        || head.starts_with(b"GET /metrics ")
        || head.starts_with(b"GET /metrics\r\n")
        || head.starts_with(b"GET /metrics?")
}

/// Позиция конца заголовка запроса (`\r\n\r\n`), если он уже прочитан.
/// Демон может не ждать её и ответить сразу по первым байтам.
pub fn head_end(head: &[u8]) -> Option<usize> {
    head.windows(4)
        .position(|w| w == b"\r\n\r\n")
        .map(|p| p + 4)
}

/// Заголовок + тело. После отдачи вызывающий обязан закрыть соединение.
pub fn render_response(body: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(RESPONSE_HEAD.len() + body.len());
    out.extend_from_slice(RESPONSE_HEAD);
    out.extend_from_slice(body);
    out
}

#[cfg(test)]
mod tests;
