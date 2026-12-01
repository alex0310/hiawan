use super::*;

#[test]
fn plugin_configured_checks_outputs_and_allow_list() {
    let spec: serde_json::Value = serde_json::from_str(
        r#"{"plugins":{"allow":["dnsd","box"]},"outputs":{"f":{"plugin":"fptn","access_token":"tok"},"a":{"plugin":"awg","private_key":"file:/etc/hiawan/secrets/a.key"},"b":{"plugin":"box","box":{"credential":"c"}}}}"#,
    )
    .unwrap();
    assert!(plugin_configured(&spec, "dnsd"));
    assert!(plugin_configured(&spec, "fptn"));
    assert!(plugin_configured(&spec, "awg"));
    assert!(plugin_configured(&spec, "box"));
    assert!(!plugin_configured(&spec, "zapret2"));

    let empty: serde_json::Value = serde_json::from_str(
        r#"{"plugins":{"allow":[]},"outputs":{"f":{"plugin":"fptn","access_token":""},"a":{"plugin":"awg"}}}"#,
    )
    .unwrap();
    assert!(!plugin_configured(&empty, "dnsd"));
    assert!(!plugin_configured(&empty, "fptn"));
    assert!(!plugin_configured(&empty, "awg"));
}

#[test]
fn plugin_installed_uses_filesystem_convention() {
    assert!(!plugin_installed("definitely-not-a-hiawan-plugin"));
}
