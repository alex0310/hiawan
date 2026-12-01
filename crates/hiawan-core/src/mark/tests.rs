//! Unit-тесты битовой карты. Главный сценарий: метки OpenWrt
//! (`mwan3`/`qosify`/`banip`) в младших 16 битах должны выжить при любых
//! операциях Hiawan.

use super::*;

#[test]
fn mask_partition_is_exact_and_disjoint() {
    // Биты 29-30 зарезервированы (30 — zapret/zapret2 desync_mark).
    assert_eq!(
        HIAWAN_ROUTE_MASK | HIAWAN_TAG_MASK | HIAWAN_BYPASS_BIT | HIAWAN_DROP_BIT,
        0x9FFF_0000
    );
    assert_eq!(HIAWAN_MARK_MASK, 0xFFFF_0000);
    assert_eq!(HIAWAN_MARK_MASK & HIAWAN_OPENWRT_MASK, 0);
    assert_eq!(HIAWAN_MARK_MASK | HIAWAN_OPENWRT_MASK, u32::MAX);
    assert_eq!(HIAWAN_FWMARK_KEEP_MASK, 0xFF00_FFFF);
    assert_eq!(HIAWAN_FWMARK_KEEP_MASK, !HIAWAN_ROUTE_MASK);
    assert_eq!(HIAWAN_ROUTE_SHIFT, 16);
    assert_eq!(HIAWAN_TAG_SHIFT, 24);
}

#[test]
fn preserves_mwan3_and_qosify_lower_bits() {
    // Реалистичные чужие метки в младших 16 битах.
    for foreign in [0x0000_ABCD, 0x0000_1234, 0x0000_FFFF, 0x0000_0001] {
        let m = apply_mark(foreign, 1, 0x2A, true, false);
        assert_eq!(openwrt_bits(m), foreign, "{foreign:#x}");
        assert_eq!(hiawan_bits(m) & HIAWAN_OPENWRT_MASK, 0);
    }
}

#[test]
fn apply_mark_clears_stale_hiawan_bits() {
    // Все биты Hiawan уже выставлены «старым» вердиктом — должны быть
    // полностью пересобраны, а чужие младшие биты сохранены.
    let stale = 0xFFFF_BEEF;
    let m = apply_mark(stale, 0, 0, false, false);
    assert_eq!(m, 0x0000_BEEF);
    assert_eq!(hiawan_bits(m), 0);
}

#[test]
fn route_id_encoding() {
    assert_eq!(apply_mark(0, 0, 0, false, false) & HIAWAN_ROUTE_MASK, 0);
    assert_eq!(
        apply_mark(0, 1, 0, false, false) & HIAWAN_ROUTE_MASK,
        0x0001_0000
    );
    assert_eq!(
        apply_mark(0, 255, 0, false, false) & HIAWAN_ROUTE_MASK,
        HIAWAN_ROUTE_MASK
    );
    assert_eq!(fwmark_for_route(1), 0x0001_0000);
    assert_eq!(fwmark_for_route(255), 0x00FF_0000);
    assert_eq!(fwmark_for_route(0), 0);
}

#[test]
fn tag_is_masked_to_four_bits_and_never_touches_flags() {
    // 0xFF не должен «переполниться» в биты 30/31.
    let m = apply_mark(0, 0, 0xFF, false, false);
    assert_eq!(tag(m), 0x0F);
    assert!(!is_bypass(m));
    assert!(!is_drop(m));
    assert_eq!(m & HIAWAN_TAG_MASK, HIAWAN_TAG_MASK);
    assert_eq!(hiawan_bits(m), HIAWAN_TAG_MASK);
}

#[test]
fn bypass_and_drop_flags() {
    let normal = apply_mark(0, 2, 3, false, false);
    assert!(!is_bypass(normal));
    assert!(!is_drop(normal));

    let analyzed = apply_mark(0, 2, 3, true, false);
    assert!(is_bypass(analyzed));
    assert!(!is_drop(analyzed));
    assert_eq!(analyzed & HIAWAN_BYPASS_BIT, HIAWAN_BYPASS_BIT);

    let blocked = apply_mark(0, 2, 3, true, true);
    assert!(is_bypass(blocked));
    assert!(is_drop(blocked));
    assert_eq!(blocked & HIAWAN_DROP_BIT, HIAWAN_DROP_BIT);
}

#[test]
fn extractors_round_trip() {
    for (route, tag_value, bypass, drop) in [
        (0u8, 0u8, false, false),
        (1, 0x2A, true, false),
        (255, 0x0F, true, true),
        (7, 0x01, false, true),
    ] {
        let m = apply_mark(0x0000_DEAD, route, tag_value, bypass, drop);
        assert_eq!(route_id(m), route);
        assert_eq!(tag(m), tag_value & 0x0F);
        assert_eq!(is_bypass(m), bypass);
        assert_eq!(is_drop(m), drop);
        assert_eq!(openwrt_bits(m), 0xDEAD);
    }
}

#[test]
fn translate_fwmark_copies_only_route_bits() {
    let fwmark_before = 0x1000_1234; // уже есть Bypass + чужие младшие биты
    let ctmark = 0x8000_0000 | 0x0F00_0000 | 0x0002_0000 | 0x0000_ABCD;
    let out = translate_fwmark(fwmark_before, ctmark);
    assert_eq!(openwrt_bits(out), 0x1234);
    assert_eq!(route_id(out), 2);
    assert_eq!(out & HIAWAN_BYPASS_BIT, HIAWAN_BYPASS_BIT);
    // Ни Tag, ни Drop из ctmark не попали в fwmark.
    assert_eq!(out & HIAWAN_TAG_MASK, 0);
    assert_eq!(out & HIAWAN_DROP_BIT, 0);
}

#[test]
fn translate_fwmark_is_idempotent_for_same_ctmark() {
    // 0x1000_0000 = HIAWAN_BYPASS_BIT, 0x0003_0000 = route bits.
    let ctmark = 0x1000_0000 | 0x0003_0000;
    let once = translate_fwmark(0x0000_00FF, ctmark);
    let twice = translate_fwmark(once, ctmark);
    assert_eq!(once, twice);
}

#[test]
fn openwrt_bits_and_hiawan_bits_partition_the_value() {
    let m = 0xC123_4567;
    assert_eq!(openwrt_bits(m) | hiawan_bits(m), m);
    assert_eq!(openwrt_bits(m) & hiawan_bits(m), 0);
    assert_eq!(openwrt_bits(m), 0x4567);
    assert_eq!(hiawan_bits(m), 0xC123_0000);
}

#[test]
fn parse_mark_accepts_hex_and_decimal() {
    assert_eq!(super::parse_mark("0x40000000"), Some(0x4000_0000));
    assert_eq!(super::parse_mark(" 0X10000 "), Some(0x1_0000));
    assert_eq!(super::parse_mark("65536"), Some(0x1_0000));
    assert_eq!(super::parse_mark("bad"), None);
}

#[test]
fn route_verdict_is_single_source_for_mark_and_table() {
    let direct = route_verdict(0, 0);
    assert_eq!(direct.ctmark, apply_mark(0, 0, 0, true, false));
    assert_eq!(direct.table, None);
    assert!(!direct.zapret2_desync);

    let warp = route_verdict(1, 0);
    assert_eq!(warp.table, Some(101));
    assert_eq!(table_for_route(2), Some(102));
    assert_eq!(route_id(warp.ctmark), 1);
    assert!(is_bypass(warp.ctmark));

    let zapret = route_verdict(2, ZAPRET2_DESYNC_BIT);
    assert_eq!(zapret.table, Some(102));
    assert!(zapret.zapret2_desync);
    assert_ne!(zapret.ctmark & ZAPRET2_DESYNC_BIT, 0);
}
