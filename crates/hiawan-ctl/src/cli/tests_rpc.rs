//! Тесты `hiawan-ctl rpc` — адаптера для rpcd/LuCI.

use super::*;

fn argv(parts: &[&str]) -> Vec<String> {
    parts.iter().map(|s| s.to_string()).collect()
}

#[test]
fn rpc_command_for_rpcd_adapter() {
    assert_eq!(
        parse(&argv(&["rpc", "spec.get"])).unwrap(),
        Command::Rpc {
            method: "spec.get".into(),
            params: None,
        }
    );
    assert_eq!(
        parse(&argv(&[
            "rpc",
            "spec.set",
            "--params",
            r#"{"spec":"/run/hiawan/spec.luci.json"}"#,
        ]))
        .unwrap(),
        Command::Rpc {
            method: "spec.set".into(),
            params: Some(r#"{"spec":"/run/hiawan/spec.luci.json"}"#.into()),
        }
    );
    assert_eq!(
        parse(&argv(&["rpc", "apply.dryRun"])).unwrap(),
        Command::Rpc {
            method: "apply.dryRun".into(),
            params: None,
        }
    );
    assert!(parse(&argv(&["rpc", "Bad\"Method"])).is_err());
    assert!(parse(&argv(&["rpc"])).is_err());
}
