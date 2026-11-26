//! Тесты общей границы RSS без чтения `/proc`.

use super::{admit, exceeded, total_bytes, RssBudgetError, PLUGIN_SLOT_BYTES, TOTAL_BUDGET_BYTES};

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
