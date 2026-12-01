//! Жёсткая битовая карта `ctmark` / `fwmark` (§19 ТЗ).
//! Одна ответственность: чистые побитовые операции, без ввода-вывода.
//! Единый источник истины для `steerd`, `hiawan-ctl`, генератора `nftables`
//! и C-заголовка `include/hiawan_mark.h` (для опциональных `kmod-*`).
//!
//! ```text
//! 31        30        29        28        27..24      23..16      15..0
//! Drop      reserved  reserved  Bypass    DPI Tag     Route ID    OpenWrt (НЕ ТРОГАТЬ)
//! 0x8000…   0x4000…   0x2000…   0x1000…   0x0F00…     0x00FF…     0x0000FFFF
//! ```
//!
//! Бит 30 (`0x40000000`) намеренно НЕ используется Hiawan: zapret/zapret2 по
//! умолчанию ставят `desync_mark=0x40000000` в `ct mark`/`meta mark`, поэтому
//! обход Hiawan вынесен в бит 28, чтобы исключить коллизию семантики.

/// Маска владения Hiawan: биты 16..31.
pub const HIAWAN_MARK_MASK: u32 = 0xFFFF_0000;
/// Биты 0..15 зарезервированы OpenWrt (`mwan3`, `qosify`, `banip`, …).
/// Никогда не читаем их как свои и никогда не перезаписываем.
pub const HIAWAN_OPENWRT_MASK: u32 = 0x0000_FFFF;
/// Routing Target ID: 0 = default/wan, 1 = WARP, 2..255 = прочие туннели.
pub const HIAWAN_ROUTE_MASK: u32 = 0x00FF_0000;
/// Service / DPI Tag: 4 бита, биты 24..27.
pub const HIAWAN_TAG_MASK: u32 = 0x0F00_0000;
/// Соединение классифицировано, больше не отправлять пакеты в `steerd`.
/// Вынесен из 0x40000000: этот бит используют zapret/zapret2 desync_mark.
pub const HIAWAN_BYPASS_BIT: u32 = 0x1000_0000;
/// Соединение заблокировано, сбрасывать пакеты в ядре.
pub const HIAWAN_DROP_BIT: u32 = 0x8000_0000;
/// `SO_MARK` сокетов WARP/WG и MASQUE: 0x0000_8000. Лежит в младших 16 битах,
/// которые Hiawan не владеет и не перезаписывает, но nft обязан явно
/// пропускать такой пакет мимо классификации — иначе собственный UDP
/// туннеля gets route_id=1 и уходит в table 101 обратно в TUN (петля).
pub const HIAWAN_TUNNEL_SOCKET_FWMARK: u32 = 0x0000_8000;
/// Значение `meta mark` для локально порождённых пакетов роутера: снимаем
/// route-биты и выставляем Bypass ДО шага 3. Без этого ответы на SSH/LuCI
/// получают route_id из ct mark и уходят в table 101/TUN — потеря управления.
pub const HIAWAN_LOCAL_OUTPUT_FWMARK: u32 = HIAWAN_FWMARK_KEEP_MASK | HIAWAN_BYPASS_BIT;
pub const HIAWAN_ROUTE_SHIFT: u32 = 16;
/// Бит 30 принадлежит zapret2 (`desync_mark`), Hiawan только переносит его.
pub const ZAPRET2_DESYNC_BIT: u32 = 0x4000_0000;
/// Таблица маршрутизации туннеля (route_id > 0 → lookup 101).
pub const TUNNEL_TABLE: u32 = 101;

/// Разбор марки из `external.desync_marks` (`0x40000000` или десятичное).
pub fn parse_mark(s: &str) -> Option<u32> {
    let t = s.trim();
    let (radix, digits) = if let Some(rest) = t.strip_prefix("0x").or_else(|| t.strip_prefix("0X"))
    {
        (16, rest)
    } else {
        (10, t)
    };
    u32::from_str_radix(digits, radix).ok()
}
pub const HIAWAN_TAG_SHIFT: u32 = 24;
/// Инверсия `HIAWAN_ROUTE_MASK` = `0xFF00FFFF`: что сохраняется в `fwmark`
/// при трансляции маршрутных битов (шаг 3 правил nftables).
pub const HIAWAN_FWMARK_KEEP_MASK: u32 = !HIAWAN_ROUTE_MASK;

/// Безопасная модификация метки: сохраняем младшие 16 бит, полностью
/// пересобираем принадлежащие Hiawan биты 16..31. Аналог C-функции
/// `hiawan_apply_mark` из `include/hiawan_mark.h`.
///
/// `tag` — 8 бит, но в поле помещается только 4 (биты 24..27); маскирование
/// `HIAWAN_TAG_MASK` гарантирует, что `tag = 0xFF` не затрёт Bypass/Drop.
pub fn apply_mark(current_ctmark: u32, route_id: u8, tag: u8, bypass: bool, drop: bool) -> u32 {
    let mut m = current_ctmark & HIAWAN_OPENWRT_MASK;
    m |= ((route_id as u32) << HIAWAN_ROUTE_SHIFT) & HIAWAN_ROUTE_MASK;
    m |= ((tag as u32) << HIAWAN_TAG_SHIFT) & HIAWAN_TAG_MASK;
    if bypass {
        m |= HIAWAN_BYPASS_BIT;
    }
    if drop {
        m |= HIAWAN_DROP_BIT;
    }
    m
}

/// Единый вердикт маршрутизации: `ctmark`, таблица и признак внешней desync.
///
/// Одна точка расчёта для `explain` (core) и построителя политик (steerd).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RouteVerdict {
    pub route_id: u8,
    pub ctmark: u32,
    pub table: Option<u32>,
    pub zapret2_desync: bool,
}

/// Таблица маршрутизации для `route_id`: `None` = прямой выход.
pub fn table_for_route(route_id: u8) -> Option<u32> {
    (route_id != 0).then_some(100 + route_id as u32)
}

/// Детерминированный расчёт метки для домена/IP из спеки.
/// `desync_mark` — внешняя марка (например, zapret2 `0x40000000`).
pub fn route_verdict(route_id: u8, desync_mark: u32) -> RouteVerdict {
    RouteVerdict {
        route_id,
        ctmark: apply_mark(0, route_id, 0, true, false) | desync_mark,
        table: table_for_route(route_id),
        zapret2_desync: desync_mark & ZAPRET2_DESYNC_BIT != 0,
    }
}

pub fn route_id(mark: u32) -> u8 {
    ((mark & HIAWAN_ROUTE_MASK) >> HIAWAN_ROUTE_SHIFT) as u8
}

pub fn tag(mark: u32) -> u8 {
    ((mark & HIAWAN_TAG_MASK) >> HIAWAN_TAG_SHIFT) as u8
}

pub fn is_bypass(mark: u32) -> bool {
    mark & HIAWAN_BYPASS_BIT != 0
}

pub fn is_drop(mark: u32) -> bool {
    mark & HIAWAN_DROP_BIT != 0
}

/// Младшие 16 бит «как есть» — для проверки, что чужие метки не пострадали.
pub fn openwrt_bits(mark: u32) -> u32 {
    mark & HIAWAN_OPENWRT_MASK
}

/// Старшие 16 бит — владение Hiawan.
pub fn hiawan_bits(mark: u32) -> u32 {
    mark & HIAWAN_MARK_MASK
}

/// Чистый эквивалент правила шага 3 (трансляция `ctmark -> fwmark`):
/// очищаются route-биты в `fwmark` с сохранением `0xFF00FFFF` (OpenWrt младшие
/// 16 бит + tag 0x0F000000), затем в `fwmark` вносятся только route-биты из
/// `ctmark` (`0x00FF0000`). В nftables это атомарные statement'ы без смешивания
/// `meta mark`/`ct mark` в одном RHS (совместимость с Linux 6.12/OpenWrt 25.12).
pub fn translate_fwmark(fwmark: u32, ctmark: u32) -> u32 {
    (fwmark & HIAWAN_FWMARK_KEEP_MASK) | (ctmark & HIAWAN_ROUTE_MASK)
}

/// Значение `fwmark` для `ip rule`: `<route_id << 16>`.
pub fn fwmark_for_route(route_id: u8) -> u32 {
    ((route_id as u32) << HIAWAN_ROUTE_SHIFT) & HIAWAN_ROUTE_MASK
}

#[cfg(test)]
mod tests;
