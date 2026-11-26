//! Вердикт DPI и обновление `ctmark` в `steerd` (§19 ТЗ).
//! Одна ответственность: применить решение классификации к conntrack-записи
//! и корректно обработать ошибки. Системный бэкенд закрывается трейтом
//! `ConntrackMark`: в рабочем стеке метки приходят из `kmod-hiawan` через
//! `steerd::genl` (NETLINK_GENERIC), NFQUEUE — от `kmod-nft-queue`. Здесь —
//! чистая логика без вызовов ядра и мок для тестов; отдельного userspace-
//! бэкенда `libnetfilter_conntrack`/`dlopen` нет.

use crate::mark;
use core::fmt;

/// Решение, вынесенное `steerd` после DPI/SNI/DoQ-анализа соединения.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Verdict {
    pub route_id: u8,
    pub tag: u8,
    /// Анализ завершён: выставить `0x10000000`, дальше пакеты идут только в ядре.
    pub bypass: bool,
    /// Соединение заблокировано: выставить `0x80000000`.
    pub drop: bool,
}

impl Verdict {
    pub fn new(route_id: u8, tag: u8, bypass: bool, drop: bool) -> Self {
        Verdict {
            route_id,
            tag,
            bypass,
            drop,
        }
    }

    /// Успешная классификация: маршрут + тег, анализ завершён, не блокируем.
    pub fn classified(route_id: u8, tag: u8) -> Self {
        Verdict::new(route_id, tag, true, false)
    }

    /// Отклонено: блокируем в ядре, анализ тоже завершён (не queues'им снова).
    pub fn rejected() -> Self {
        Verdict::new(0, 0, true, true)
    }

    /// Промежуточное решение без Bypass (например, пакет отправлен на
    /// доанализ): последующие пакеты снова попадут в `steerd`.
    pub fn pending(route_id: u8, tag: u8) -> Self {
        Verdict::new(route_id, tag, false, false)
    }
}

/// Ошибки работы с conntrack. Два важных граничных случая из ТЗ —
/// `NoConntrackRecord` (пакет без conntrack-записи) и `ConnectionClosed`
/// (запись исчезла между чтением и записью).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MarkError {
    NoConntrackRecord,
    ConnectionClosed,
    ReadFailed,
    WriteFailed,
}

impl fmt::Display for MarkError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            MarkError::NoConntrackRecord => {
                write!(f, "пакет без conntrack-записи, вердикт не применён")
            }
            MarkError::ConnectionClosed => write!(f, "соединение уже закрыто в conntrack"),
            MarkError::ReadFailed => write!(f, "не удалось прочитать ctmark"),
            MarkError::WriteFailed => write!(f, "не удалось записать ctmark"),
        }
    }
}

/// Порт к conntrack. `read_mark` — текущий `ctmark` из NFQUEUE-пакета или
/// через Netlink; `write_mark` — установка нового значения. Трейт позволяет
/// покрыть логику unit-тестами без реального ядра и без CAP_NET_ADMIN.
pub trait ConntrackMark {
    fn read_mark(&self) -> Result<u32, MarkError>;
    fn write_mark(&mut self, mark: u32) -> Result<(), MarkError>;
}

/// Применить вердикт: прочитать текущую метку, пересчитать её с сохранением
/// младших 16 бит OpenWrt, записать и вернуть новое значение.
///
/// Инвариант: при любой ошибке чтения запись **не выполняется**. Если запись
/// не удалась (в т.ч. соединение закрылось) — ошибка возвращается вызывающему,
/// который решает fate пакета (например, `NF_REPEAT` или drop).
pub fn apply_verdict<C: ConntrackMark>(ct: &mut C, verdict: Verdict) -> Result<u32, MarkError> {
    let current = ct.read_mark()?;
    let next = mark::apply_mark(
        current,
        verdict.route_id,
        verdict.tag,
        verdict.bypass,
        verdict.drop,
    );
    ct.write_mark(next)?;
    Ok(next)
}

#[cfg(test)]
mod tests;
