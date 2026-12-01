//! Тесты резолва `file:` при подготовке спеки (вынесены по лимиту 500 строк).

use std::fs;
#[test]
fn prepare_spec_resolves_file_secret_and_fails_closed() {
    let d = std::env::temp_dir().join(format!("hiawan-file-secret-{}", std::process::id()));
    let _ = fs::remove_dir_all(&d);
    fs::create_dir_all(&d).unwrap();
    let key = d.join("fptn.token");
    {
        use std::io::Write;
        use std::os::unix::fs::OpenOptionsExt;
        let mut f = fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(&key)
            .unwrap();
        f.write_all(b"file-token\n").unwrap();
    }
    let spec = format!(
        r#"{{"version":2,"lan":{{"devices":["br-lan"]}},"plugins":{{"allow":["fptn"]}},"outputs":{{"d":{{"kind":"direct"}},"f":{{"kind":"plugin","plugin":"fptn","access_token":"file:{}"}}}},"rules":[]}}"#,
        key.display()
    );
    let prepared = super::prepare_spec_text(&spec).unwrap();
    assert_eq!(prepared.fptn_configs[0].access_token, "file-token");

    let bad = spec.replace("file:", "file:/no/such/");
    assert!(super::prepare_spec_text(&bad).is_err());
}
