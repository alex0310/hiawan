//! Unit-тесты применения вердикта к conntrack-записи (§19).

use super::*;
use crate::mark;

struct MockConntrack {
    mark: u32,
    read_error: Option<MarkError>,
    write_error: Option<MarkError>,
    writes: usize,
}

impl MockConntrack {
    fn new(mark: u32) -> Self {
        MockConntrack {
            mark,
            read_error: None,
            write_error: None,
            writes: 0,
        }
    }
}

impl ConntrackMark for MockConntrack {
    fn read_mark(&self) -> Result<u32, MarkError> {
        match self.read_error {
            Some(e) => Err(e),
            None => Ok(self.mark),
        }
    }

    fn write_mark(&mut self, value: u32) -> Result<(), MarkError> {
        self.writes += 1;
        match self.write_error {
            Some(e) => Err(e),
            None => {
                self.mark = value;
                Ok(())
            }
        }
    }
}

#[test]
fn verdict_constructors() {
    assert_eq!(
        Verdict::new(3, 4, false, true),
        Verdict {
            route_id: 3,
            tag: 4,
            bypass: false,
            drop: true
        }
    );
    assert_eq!(Verdict::classified(2, 7), Verdict::new(2, 7, true, false));
    assert_eq!(Verdict::rejected(), Verdict::new(0, 0, true, true));
    assert_eq!(Verdict::pending(1, 0), Verdict::new(1, 0, false, false));
}

#[test]
fn error_display_for_every_variant() {
    let all = [
        MarkError::NoConntrackRecord,
        MarkError::ConnectionClosed,
        MarkError::ReadFailed,
        MarkError::WriteFailed,
    ];
    assert_eq!(all.len(), 4);
    assert!(all[0].to_string().contains("без conntrack-записи"));
    assert!(all[1].to_string().contains("закрыто"));
    assert!(all[2].to_string().contains("прочитать"));
    assert!(all[3].to_string().contains("записать"));
}

#[test]
fn classified_preserves_mwan3_qosify_bits_and_sets_bypass() {
    let mut ct = MockConntrack::new(0x0000_ABCD);
    let next = apply_verdict(&mut ct, Verdict::classified(1, 0x2A)).unwrap();
    assert_eq!(mark::openwrt_bits(next), 0x0000_ABCD);
    assert!(mark::is_bypass(next));
    assert!(!mark::is_drop(next));
    assert_eq!(mark::route_id(next), 1);
    assert_eq!(mark::tag(next), 0x2A);
    assert_eq!(ct.mark, next);
    assert_eq!(ct.writes, 1);
}

#[test]
fn rejected_sets_drop_and_bypass() {
    let mut ct = MockConntrack::new(0x0000_1234);
    let next = apply_verdict(&mut ct, Verdict::rejected()).unwrap();
    assert!(mark::is_drop(next));
    assert!(mark::is_bypass(next));
    assert_eq!(mark::route_id(next), 0);
    assert_eq!(mark::openwrt_bits(next), 0x1234);
}

#[test]
fn pending_does_not_set_bypass() {
    let mut ct = MockConntrack::new(0);
    let next = apply_verdict(&mut ct, Verdict::pending(5, 3)).unwrap();
    assert!(!mark::is_bypass(next));
    assert_eq!(mark::route_id(next), 5);
}

#[test]
fn stale_hiawan_bits_are_replaced_not_accumulated() {
    let mut ct = MockConntrack::new(0xFFFF_BEEF);
    let next = apply_verdict(&mut ct, Verdict::pending(0, 0)).unwrap();
    assert_eq!(next, 0x0000_BEEF);
    assert_eq!(mark::hiawan_bits(next), 0);
}

#[test]
fn no_conntrack_record_skips_write() {
    let mut ct = MockConntrack::new(0);
    ct.read_error = Some(MarkError::NoConntrackRecord);
    assert_eq!(
        apply_verdict(&mut ct, Verdict::classified(1, 0)),
        Err(MarkError::NoConntrackRecord)
    );
    assert_eq!(ct.writes, 0);
}

#[test]
fn connection_closed_on_read_skips_write() {
    let mut ct = MockConntrack::new(0);
    ct.read_error = Some(MarkError::ConnectionClosed);
    assert_eq!(
        apply_verdict(&mut ct, Verdict::classified(1, 0)),
        Err(MarkError::ConnectionClosed)
    );
    assert_eq!(ct.writes, 0);
}

#[test]
fn read_failed_is_propagated() {
    let mut ct = MockConntrack::new(0);
    ct.read_error = Some(MarkError::ReadFailed);
    assert_eq!(
        apply_verdict(&mut ct, Verdict::pending(0, 0)),
        Err(MarkError::ReadFailed)
    );
    assert_eq!(ct.writes, 0);
}

#[test]
fn write_failed_after_successful_read() {
    let mut ct = MockConntrack::new(0x0000_00FF);
    ct.write_error = Some(MarkError::WriteFailed);
    assert_eq!(
        apply_verdict(&mut ct, Verdict::classified(1, 0)),
        Err(MarkError::WriteFailed)
    );
    assert_eq!(ct.writes, 1);
    assert_eq!(
        ct.mark, 0x0000_00FF,
        "запись не должна применяться при ошибке"
    );
}

#[test]
fn connection_closed_between_read_and_write() {
    let mut ct = MockConntrack::new(0);
    ct.write_error = Some(MarkError::ConnectionClosed);
    assert_eq!(
        apply_verdict(&mut ct, Verdict::classified(2, 1)),
        Err(MarkError::ConnectionClosed)
    );
    assert_eq!(ct.writes, 1);
}

#[test]
fn repeated_verdict_is_idempotent() {
    let mut ct = MockConntrack::new(0x0000_DEAD);
    let first = apply_verdict(&mut ct, Verdict::classified(9, 0x0F)).unwrap();
    let second = apply_verdict(&mut ct, Verdict::classified(9, 0x0F)).unwrap();
    assert_eq!(first, second);
}
