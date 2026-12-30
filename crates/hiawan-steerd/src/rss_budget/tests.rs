//! Тесты общей границы RSS без чтения `/proc`.

use super::{
    admit, admit_with_available, effective_budget_bytes, exceeded, pressure_level, total_bytes,
    RssBudgetError, PLUGIN_SLOT_BYTES, TOTAL_BUDGET_BYTES,
};

#[test]
fn budget_constant_is_fixed_by_customer() {
    assert_eq!(TOTAL_BUDGET_BYTES, 15_900_000);
    assert_eq!(PLUGIN_SLOT_BYTES, 5_000_000);
}

#[test]
fn exceeded_is_strictly_greater() {
    assert!(!exceeded(TOTAL_BUDGET_BYTES));
    assert!(exceeded(TOTAL_BUDGET_BYTES + 1));
}

#[test]
fn boundary_is_inclusive() {
    let current = TOTAL_BUDGET_BYTES - PLUGIN_SLOT_BYTES;
    assert_eq!(admit(current, PLUGIN_SLOT_BYTES), Ok(()));
}

#[test]
fn one_byte_over_budget_is_rejected_with_details() {
    let current = TOTAL_BUDGET_BYTES - PLUGIN_SLOT_BYTES + 1;
    assert_eq!(
        admit(current, PLUGIN_SLOT_BYTES),
        Err(RssBudgetError {
            current_bytes: current,
            candidate_bytes: PLUGIN_SLOT_BYTES,
            limit_bytes: TOTAL_BUDGET_BYTES,
        })
    );
}

#[test]
fn total_saturates_instead_of_wrapping() {
    assert_eq!(total_bytes(&[u64::MAX, 1]), u64::MAX);
    assert_eq!(
        admit(u64::MAX, 1),
        Err(RssBudgetError {
            current_bytes: u64::MAX,
            candidate_bytes: 1,
            limit_bytes: TOTAL_BUDGET_BYTES,
        })
    );
}

#[test]
fn three_resident_plugins_do_not_fit() {
    let core = 4_900_000u64;
    let other = 1_000_000u64;
    let two = total_bytes(&[core, other, PLUGIN_SLOT_BYTES, PLUGIN_SLOT_BYTES]);
    assert_eq!(two, TOTAL_BUDGET_BYTES);
    assert!(admit(two, PLUGIN_SLOT_BYTES).is_err());
}

#[test]
fn effective_budget_shrinks_on_low_memory() {
    assert_eq!(effective_budget_bytes(0), TOTAL_BUDGET_BYTES);
    assert_eq!(effective_budget_bytes(12 * 1024 * 1024), 12 * 1024 * 1024);
    assert_eq!(
        effective_budget_bytes(100 * 1024 * 1024),
        TOTAL_BUDGET_BYTES
    );
    assert_eq!(
        admit_with_available(1_000_000, PLUGIN_SLOT_BYTES, 12 * 1024 * 1024),
        Ok(())
    );
    assert_eq!(
        admit_with_available(2_000_000, PLUGIN_SLOT_BYTES, 8 * 1024 * 1024),
        Ok(())
    );
    assert_eq!(
        admit_with_available(2_000_000, PLUGIN_SLOT_BYTES, 6 * 1024 * 1024),
        Err(RssBudgetError {
            current_bytes: 2_000_000,
            candidate_bytes: PLUGIN_SLOT_BYTES,
            limit_bytes: 6 * 1024 * 1024,
        })
    );
}

#[test]
fn pressure_level_reflects_available_memory() {
    assert_eq!(pressure_level(0), 0);
    assert_eq!(pressure_level(10 * 1024 * 1024), 0);
    assert_eq!(pressure_level(6 * 1024 * 1024), 1);
    assert_eq!(pressure_level(3 * 1024 * 1024), 2);
}
