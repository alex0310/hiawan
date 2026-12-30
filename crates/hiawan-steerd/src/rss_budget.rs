//! Общий бюджет памяти проекта (§1/§14 ТЗ): ≤ 15,9 МБ суммарного пика RSS.
//!
//! Чистая логика без syscalls: решение о запуске нового резидентного плагина.
//! Фактические значения `VmRSS` передаёт супервизор.

#[cfg(test)]
#[path = "rss_budget/tests.rs"]
mod tests;

/// Зафиксированный заказчиком предел: 15 900 000 байт (десятичные МБ).
pub const TOTAL_BUDGET_BYTES: u64 = 15_900_000;

/// Доля одного резидентного плагина по умолчанию: 5 000 000 байт.
pub const PLUGIN_SLOT_BYTES: u64 = 5_000_000;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RssBudgetError {
    pub current_bytes: u64,
    pub candidate_bytes: u64,
    pub limit_bytes: u64,
}

/// Сумма выборок без переполнения (увеличение `u64` не «откатывает» бюджет).
pub fn total_bytes(samples: &[u64]) -> u64 {
    samples.iter().fold(0u64, |acc, v| acc.saturating_add(*v))
}

/// Признак превышения уже накопленной суммы (без кандидата на запуск).
pub fn exceeded(total_bytes: u64) -> bool {
    total_bytes > TOTAL_BUDGET_BYTES
}

/// Эффективный потолок на малооперативной памяти: не выше доступной RAM,
/// но никогда выше фиксированного предела ТЗ. Кандидат на запуск уже
/// резервирует `PLUGIN_SLOT_BYTES`, поэтому допустимо использовать всю
/// `MemAvailable`, а не половину (на 58 МБ роутерах половина от ~9 МБ
/// блокировала запуск FPTN при реальном RSS плагина ~2 МБ).
/// `0` означает «MemAvailable неизвестна» → возвращается полный лимит.
pub fn effective_budget_bytes(available_bytes: u64) -> u64 {
    if available_bytes == 0 {
        return TOTAL_BUDGET_BYTES;
    }
    TOTAL_BUDGET_BYTES.min(available_bytes)
}

/// Уровень давления памяти для метрики `hiawan_pressure_level`:
/// 0 — норма, 1 — мало (< 8 МБ), 2 — критично (< 4 МБ).
pub fn pressure_level(available_bytes: u64) -> u64 {
    if available_bytes == 0 {
        0
    } else if available_bytes < 4 * 1024 * 1024 {
        2
    } else if available_bytes < 8 * 1024 * 1024 {
        1
    } else {
        0
    }
}

/// Разрешить запуск с учётом доступной памяти хоста.
pub fn admit_with_available(
    current_bytes: u64,
    candidate_bytes: u64,
    available_bytes: u64,
) -> Result<(), RssBudgetError> {
    let limit = effective_budget_bytes(available_bytes);
    let total = current_bytes.saturating_add(candidate_bytes);
    if total > limit {
        Err(RssBudgetError {
            current_bytes,
            candidate_bytes,
            limit_bytes: limit,
        })
    } else {
        Ok(())
    }
}

/// Разрешить запуск, только если сумма не превышает общий лимит.
pub fn admit(current_bytes: u64, candidate_bytes: u64) -> Result<(), RssBudgetError> {
    admit_with_available(current_bytes, candidate_bytes, 0)
}
