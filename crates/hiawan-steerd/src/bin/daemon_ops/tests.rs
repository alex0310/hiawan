use super::*;
use hiawan_core::logbuf::LogRing;
use hiawan_core::route_policy::RoutePolicy;
use hiawan_steerd::supervisor::{PluginSupervisor, SupervisorConfig};
use hiawan_steerd::warp_runtime::WarpRuntime;

const AWG_CONF: &str = "[Interface]\nPrivateKey = yAnz5TF+lXXJte14tji3zlMNq+hd2rYUIgJBgB3fBmk=\nAddress = 10.7.0.2/32\nDNS = 1.1.1.1\nMTU = 1280\nJc = 4\n[Peer]\nPublicKey = gI6EdUSYvn8ugXOt8QQD6Yc+JyiZxIhp3GInSWRfWGE=\nEndpoint = 162.159.192.1:500\nAllowedIPs = 0.0.0.0/0\n";

fn dir(name: &str) -> std::path::PathBuf {
    let d = std::env::temp_dir().join(format!("hiawan-ops-{name}-{}", std::process::id()));
    let _ = fs::remove_dir_all(&d);
    fs::create_dir_all(&d).unwrap();
    d
}

fn scfg(spec: &str) -> (SupervisorConfig, std::path::PathBuf) {
    let d = dir("spec");
    let path = d.join("spec.json");
    fs::write(&path, spec).unwrap();
    let cfg = SupervisorConfig {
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
    (cfg, d)
}

fn context<'a>(
    scfg: &'a SupervisorConfig,
    ring: &'a mut LogRing,
    engine: &'a mut hiawan_core::engine::SteerEngine,
    sup: &'a mut PluginSupervisor,
    warp: &'a mut WarpRuntime,
) -> ExtContext<'a> {
    ExtContext {
        ring,
        engine,
        supervisor: sup,
        scfg,
        warp,
        genl_ready: false,
        ctl_denied: 0,
    }
}

#[test]
fn secret_file_roundtrip_is_private() {
    let d = dir("secret");
    let path = d.join("nested/fptn.token");
    let p = path.to_string_lossy();
    write_secret_file(&p, "secret-token\n").unwrap();
    assert_eq!(fs::read_to_string(&path).unwrap().trim(), "secret-token");
    assert_eq!(
        fs::metadata(&path).unwrap().permissions().mode() & 0o777,
        0o600
    );
    assert_eq!(
        fs::metadata(path.parent().unwrap())
            .unwrap()
            .permissions()
            .mode()
            & 0o777,
        0o700
    );
}

#[test]
fn explain_lists_and_runtime_hint_are_combined() {
    let d = dir("lists");
    let spec = r#"{"version":2,"lan":{"devices":["br-lan"]},"lists":{"yt":{"domains_file":"yt.txt"}},"outputs":{"d":{"kind":"direct"}},"rules":[{"name":"yt","to":"yt","out":"d"}]}"#;
    let path = d.join("spec.json");
    fs::write(&path, spec).unwrap();
    fs::write(d.join("yt.txt"), "youtube.com\n").unwrap();
    let lists = load_explain_lists(&path.to_string_lossy());
    assert_eq!(lists["yt"], vec!["youtube.com".to_string()]);

    let cfg = SupervisorConfig {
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
    let mut ring = LogRing::new(4 * hiawan_core::logbuf::LOG_SLOT_SIZE).unwrap();
    let mut engine = hiawan_core::engine::SteerEngine::new();
    let mut policy = RoutePolicy::new(1);
    policy.add_desync_domain("youtube.com", 0x4000_0000);
    engine.set_policy(policy);
    let mut sup = PluginSupervisor::new();
    let mut warp = WarpRuntime::default();
    let ctx = context(&cfg, &mut ring, &mut engine, &mut sup, &mut warp);
    let out: Value = serde_json::from_str(&spec_explain(&ctx, "www.youtube.com")).unwrap();
    assert_eq!(out["result"]["matched_rule"], "yt");
    assert_eq!(out["result"]["matched_list"], "yt");
    assert_eq!(out["result"]["target_out"], "d");
    assert_eq!(out["result"]["zapret2_desync"], true);
    let bad: Value = serde_json::from_str(&spec_explain(&ctx, "  ")).unwrap();
    assert_eq!(bad["result"]["ok"], false);
}

#[test]
fn awg_parse_hides_private_key_and_rejects_bad_conf() {
    let out: Value = serde_json::from_str(&awg_parse(AWG_CONF, "awg0")).unwrap();
    assert_eq!(out["result"]["ok"], true);
    assert_eq!(out["result"]["config"]["plugin"], "awg");
    assert_eq!(out["result"]["config"]["driver"], "amneziawg");
    assert_eq!(
        out["result"]["config"]["private_key"],
        control_ext::REDACTED
    );
    let bad: Value = serde_json::from_str(&awg_parse("nonsense", "awg0")).unwrap();
    assert_eq!(bad["result"]["ok"], false);
}

#[test]
fn awg_import_writes_key_0600_and_registers_output() {
    let spec = r#"{"version":2,"lan":{"devices":["br-lan"]},"outputs":{"d":{"kind":"direct"}},"rules":[]}"#;
    let (cfg, d) = scfg(spec);
    let mut ring = LogRing::new(4 * hiawan_core::logbuf::LOG_SLOT_SIZE).unwrap();
    let mut engine = hiawan_core::engine::SteerEngine::new();
    let mut sup = PluginSupervisor::new();
    let mut warp = WarpRuntime::default();
    let mut ctx = context(&cfg, &mut ring, &mut engine, &mut sup, &mut warp);
    let out: Value =
        serde_json::from_str(&awg_import(&mut ctx, "awg0", AWG_CONF, false, 0)).unwrap();
    assert_eq!(out["result"]["ok"], true, "{out}");
    assert_eq!(
        out["result"]["output"]["private_key"],
        control_ext::REDACTED
    );
    let key = d.join("secrets/awg-awg0.key");
    assert_eq!(
        fs::metadata(&key).unwrap().permissions().mode() & 0o777,
        0o600
    );
    let spec_text = fs::read_to_string(&cfg.spec_path).unwrap();
    assert!(spec_text.contains(&format!("file:{}", key.display())));
    assert!(!spec_text.contains("yAnz5TF"));
    assert!(spec_text.contains("\"awg\""));

    // Повторный импорт под другим именем запрещён: только один awg-output.
    let (cfg2, d2) = scfg(&spec_text);
    let mut ring2 = LogRing::new(4 * hiawan_core::logbuf::LOG_SLOT_SIZE).unwrap();
    let mut engine2 = hiawan_core::engine::SteerEngine::new();
    let mut sup2 = PluginSupervisor::new();
    let mut warp2 = WarpRuntime::default();
    let mut ctx2 = context(&cfg2, &mut ring2, &mut engine2, &mut sup2, &mut warp2);
    let dup: Value =
        serde_json::from_str(&awg_import(&mut ctx2, "awg1", AWG_CONF, false, 0)).unwrap();
    assert_eq!(dup["result"]["ok"], false);
    assert!(!d2.join("secrets/awg-awg1.key").exists());
}

#[test]
fn secret_sync_migrates_inline_and_preserves_file_refs() {
    let d = dir("sync");
    let old = r#"{"outputs":{"fptn":{"plugin":"fptn","access_token":"OLD"}}}"#;
    let new = r#"{"outputs":{"fptn":{"plugin":"fptn","access_token":"NEW"}}}"#;
    let merged = sync_secret_files(old, new, &d).unwrap();
    let path = d.join("secrets/fptn-fptn.token");
    assert!(merged.contains(&format!("file:{}", path.display())));
    assert_eq!(fs::read_to_string(&path).unwrap(), "NEW");

    // Маркер migration: прежний инлайн-токен переносится в файл.
    let new2 = format!(
        r#"{{"outputs":{{"fptn":{{"plugin":"fptn","access_token":"{}"}}}}}}"#,
        control_ext::REDACTED
    );
    let merged2 = sync_secret_files(old, &new2, &d).unwrap();
    assert!(merged2.contains(&format!("file:{}", path.display())));
    assert_eq!(fs::read_to_string(&path).unwrap(), "OLD");

    // Уже ссылка file: сохраняется без перезаписи файла.
    let old_ref = format!(
        r#"{{"outputs":{{"fptn":{{"plugin":"fptn","access_token":"file:{}"}}}}}}"#,
        path.display()
    );
    let merged3 = sync_secret_files(&old_ref, &new2, &d).unwrap();
    assert_eq!(merged3, old_ref);

    // Маркер без прежнего значения и без файла остаётся маркером.
    let merged4 = sync_secret_files("{}", &new2, &d.join("empty")).unwrap();
    assert!(merged4.contains(control_ext::REDACTED));

    // AWG-ключ по маркеру берётся из файла.
    let key = d.join("secrets/awg-awg0.key");
    write_secret_file(&key.to_string_lossy(), "PRIVATEKEY").unwrap();
    let awg_new = format!(
        r#"{{"outputs":{{"awg0":{{"plugin":"awg","private_key":"{}"}}}}}}"#,
        control_ext::REDACTED
    );
    let merged5 = sync_secret_files("{}", &awg_new, &d).unwrap();
    assert!(merged5.contains(&format!("file:{}", key.display())));

    // Инлайн-ключ AWG мигрирует в файл.
    let awg_inline = r#"{"outputs":{"awg0":{"plugin":"awg","private_key":"INLINEKEY"}}}"#;
    let merged6 = sync_secret_files("{}", awg_inline, &d).unwrap();
    assert!(merged6.contains(&format!("file:{}", key.display())));
    assert_eq!(fs::read_to_string(&key).unwrap(), "INLINEKEY");

    // Некорректное имя файла секрета отклоняется.
    assert!(secret_file_path(&d, "../bad").is_err());
}
