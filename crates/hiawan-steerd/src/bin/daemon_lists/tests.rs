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

#[test]
fn unregister_list_removes_its_bound_rule() {
    let dir = std::env::temp_dir().join(format!("hiawan-unregister-{}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap();
    let path = dir.join("spec.json");
    let spec = r#"{"version":2,"lan":{"devices":["br-lan"]},"lists":{"testa":{"domains_file":"testa.txt"},"testb":{"domains_file":"testb.txt"}},"outputs":{"direct":{"kind":"direct"}},"rules":[{"name":"list-testa","to":"testa","out":"direct"},{"name":"list-testb","to":"testb","out":"direct"},{"name":"all","out":"direct"}]}"#;
    fs::write(&path, spec).unwrap();
    let scfg = hiawan_steerd::supervisor::SupervisorConfig {
        spec_path: path.to_string_lossy().into_owned(),
        ctl_socket: String::new(),
        dns_socket: String::new(),
        allow_unsigned_plugins: false,
        require_manifests: false,
        require_manifest_signatures: false,
        require_index_signatures: false,
        index_path: "/etc/hiawan/index.json".into(),
        index_sig_path: "/etc/hiawan/index.json.sig".into(),
        plugin_base_dir: "/usr/libexec/hiawan".into(),
        isolation: hiawan_steerd::plugin_isolation::IsolationConfig::default(),
    };
    assert!(unregister_list(&scfg, "testa").unwrap());
    let text = fs::read_to_string(&path).unwrap();
    let v: serde_json::Value = serde_json::from_str(&text).unwrap();
    assert!(v["lists"].get("testa").is_none());
    assert!(v["lists"].get("testb").is_some());
    let names: Vec<&str> = v["rules"]
        .as_array()
        .unwrap()
        .iter()
        .map(|r| r["name"].as_str().unwrap())
        .collect();
    assert!(!names.contains(&"list-testa"));
    assert!(names.contains(&"list-testb"));
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn bind_target_accepts_warp_without_private_profile() {
    let dir = std::env::temp_dir().join(format!("hiawan-bind-warp-{}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap();
    let path = dir.join("spec.json");
    let spec = r#"{"version":2,"lan":{"devices":["br-lan"]},"lists":{"domains":{"domains_file":"domains.txt"}},"masque":{"enabled":false,"config":"/etc/hiawan/warp-masque.json"},"outputs":{"direct":{"kind":"direct"}},"rules":[{"name":"all","out":"direct"}]}"#;
    fs::write(&path, spec).unwrap();
    let scfg = hiawan_steerd::supervisor::SupervisorConfig {
        spec_path: path.to_string_lossy().into_owned(),
        ctl_socket: String::new(),
        dns_socket: String::new(),
        allow_unsigned_plugins: false,
        require_manifests: false,
        require_manifest_signatures: false,
        require_index_signatures: false,
        index_path: "/etc/hiawan/index.json".into(),
        index_sig_path: "/etc/hiawan/index.json.sig".into(),
        plugin_base_dir: "/usr/libexec/hiawan".into(),
        isolation: hiawan_steerd::plugin_isolation::IsolationConfig::default(),
    };
    assert!(bind_target(&scfg, "domains", "warp").is_ok());
    let v: serde_json::Value = serde_json::from_str(&fs::read_to_string(&path).unwrap()).unwrap();
    assert_eq!(v["masque"]["enabled"], true);
    assert_eq!(v["outputs"]["masque"]["kind"], "interface");
    let rules = v["rules"].as_array().unwrap();
    let rule = rules
        .iter()
        .find(|r| r["name"] == "list-domains")
        .expect("list rule");
    assert_eq!(rule["out"], "masque");
    assert_eq!(rule["to"], "domains");
    assert_eq!(rules.last().unwrap()["name"], "all");
    let _ = fs::remove_dir_all(dir);
}

#[test]
fn resolve_list_file_uses_spec_domains_file() {
    let dir = std::env::temp_dir().join(format!("hiawan-resolve-list-{}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap();
    let path = dir.join("spec.json");
    fs::write(
        &path,
        r#"{"version":2,"lists":{"ext":{"domains_file":"/opt/zapret2/ipset/zapret_hosts_youtube.txt"},"local":{"domains_file":"local.txt"}}}"#,
    ).unwrap();
    let scfg = hiawan_steerd::supervisor::SupervisorConfig {
        spec_path: path.to_string_lossy().into_owned(),
        ctl_socket: String::new(),
        dns_socket: String::new(),
        allow_unsigned_plugins: false,
        require_manifests: false,
        require_manifest_signatures: false,
        require_index_signatures: false,
        index_path: "/etc/hiawan/index.json".into(),
        index_sig_path: "/etc/hiawan/index.json.sig".into(),
        plugin_base_dir: "/usr/libexec/hiawan".into(),
        isolation: hiawan_steerd::plugin_isolation::IsolationConfig::default(),
    };
    assert_eq!(
        resolve_list_file(&scfg, "ext"),
        "/opt/zapret2/ipset/zapret_hosts_youtube.txt"
    );
    assert_eq!(
        resolve_list_file(&scfg, "local"),
        "/etc/hiawan/lists/local.txt"
    );
    let _ = fs::remove_dir_all(dir);
}

#[test]
fn bind_target_maps_awg_to_configured_output_name() {
    let dir = std::env::temp_dir().join(format!("hiawan-bind-awg-{}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap();
    let path = dir.join("spec.json");
    let spec = r#"{"version":2,"lan":{"devices":["br-lan"]},
      "lists":{"domains":{"domains_file":"domains.txt"}},
      "outputs":{
        "direct":{"kind":"direct"},
        "awg0":{"kind":"plugin","plugin":"awg","driver":"amneziawg","iface":"awg0",
          "private_key":"AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=",
          "peer_public_key":"bmXOC+F1FxEMF9dyiK2H5/1SUtzH0JuVo51h2wPfgyo=",
          "endpoint":"1.2.3.4:51820","address":["172.16.0.2/32"],
          "allowed_ips":["0.0.0.0/0"],"dns":["1.1.1.1"],"mtu":1280}
      },
      "rules":[{"name":"all","out":"direct"}]}"#;
    fs::write(&path, spec).unwrap();
    let scfg = hiawan_steerd::supervisor::SupervisorConfig {
        spec_path: path.to_string_lossy().into_owned(),
        ctl_socket: String::new(),
        dns_socket: String::new(),
        allow_unsigned_plugins: false,
        require_manifests: false,
        require_manifest_signatures: false,
        require_index_signatures: false,
        index_path: "/etc/hiawan/index.json".into(),
        index_sig_path: "/etc/hiawan/index.json.sig".into(),
        plugin_base_dir: "/usr/libexec/hiawan".into(),
        isolation: hiawan_steerd::plugin_isolation::IsolationConfig::default(),
    };
    assert!(bind_target(&scfg, "domains", "awg").is_ok());
    let v: serde_json::Value = serde_json::from_str(&fs::read_to_string(&path).unwrap()).unwrap();
    let rules = v["rules"].as_array().unwrap();
    let rule = rules.iter().find(|r| r["name"] == "list-domains").unwrap();
    assert_eq!(rule["out"], "awg0");
    assert_eq!(rule["to"], "domains");
    let _ = fs::remove_dir_all(dir);
}
