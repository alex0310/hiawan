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

/// Разрешить запуск, только если сумма не превышает общий лимит.
pub fn admit(current_bytes: u64, candidate_bytes: u64) -> Result<(), RssBudgetError> {
    let total = current_bytes.saturating_add(candidate_bytes);
    if total > TOTAL_BUDGET_BYTES {
        Err(RssBudgetError {
            current_bytes,
            candidate_bytes,
            limit_bytes: TOTAL_BUDGET_BYTES,
        })
    } else {
        Ok(())
    }
}
