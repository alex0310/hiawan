//! Тесты проверки подписанного каталога при apply, install и load (§8 ТЗ).

use super::*;
use crate::catalog::{
    expected_exec_path, expected_manifest_path, render_index, sha256_hex, Artifact, IndexFile,
    PluginRecord,
};
use crate::keys::KEY_ID_PRIMARY;
use crate::minisig::ArtifactType;
use crate::signer::sign_bytes;
use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

const TEST_PRIMARY_SEED: [u8; 32] = [
    0x24, 0x6e, 0x58, 0x49, 0xf0, 0xb9, 0xdd, 0xa3, 0x67, 0xb9, 0xf4, 0x90, 0x88, 0x76, 0x1c, 0x8c,
    0x2e, 0xe3, 0xd1, 0xc2, 0xdb, 0xc1, 0xaa, 0x1d, 0x5b, 0x64, 0xce, 0x3b, 0xf2, 0x48, 0xc8, 0xe9,
];

/// Подписанный каталог для одного плагина; seed — вшитый тестовый PRIMARY,
/// поэтому проверка production-пулом проходит без внешних ключей.
fn signed_index_for(dir: &Path, base: &Path, name: &str) -> (PathBuf, PathBuf) {
    let exec = b"executable-bytes";
    let manifest = b"manifest-bytes";
    fs::write(base.join(expected_exec_path(name)), exec).unwrap();
    fs::write(base.join(expected_manifest_path(name)), manifest).unwrap();
    let mut index = IndexFile {
        schema: 1,
        plugins: BTreeMap::new(),
    };
    index.plugins.insert(
        name.to_string(),
        PluginRecord {
            version: "0.1.0".to_string(),
            arch: vec![crate::manifests::host_arch().to_string()],
            exec: Artifact {
                path: expected_exec_path(name),
                sha256: sha256_hex(exec),
                sig: None,
            },
            manifest: Artifact {
                path: expected_manifest_path(name),
                sha256: sha256_hex(manifest),
                sig: None,
            },
            bundle: None,
        },
    );
    let bytes = render_index(&index).unwrap().into_bytes();
    let index_path = dir.join("index.json");
    let sig_path = dir.join("index.json.sig");
    fs::write(&index_path, &bytes).unwrap();
    fs::write(
        &sig_path,
        sign_bytes(
            &TEST_PRIMARY_SEED,
            &KEY_ID_PRIMARY,
            &bytes,
            ArtifactType::Index,
            1_700_000_000,
            Some("0.1.0"),
        )
        .unwrap(),
    )
    .unwrap();
    (index_path, sig_path)
}

fn index_cfg(spec_path: &str, dir: &Path, base: &Path) -> SupervisorConfig {
    let mut c = cfg(spec_path, false);
    c.require_index_signatures = true;
    c.index_path = dir.join("index.json").to_string_lossy().into_owned();
    c.index_sig_path = dir.join("index.json.sig").to_string_lossy().into_owned();
    c.plugin_base_dir = base.to_string_lossy().into_owned();
    c
}

#[test]
fn apply_and_load_verify_signed_index() {
    let dir = tmpdir("index-apply");
    let base = dir.join("plugins");
    fs::create_dir_all(&base).unwrap();
    signed_index_for(&dir, &base, "dnsd");
    let spec_path = dir.join("spec.json");
    fs::write(&spec_path, plugin_spec()).unwrap();
    let c = index_cfg(spec_path.to_str().unwrap(), &dir, &base);

    let mut s = PluginSupervisor::new();
    let _ = take_log();
    let out = s.apply_spec_path(&c, 1000, &mut log);
    assert!(out.ok, "{}", out.message);
    assert!(s.signed_index.is_some());
    assert_eq!(s.signature_failures, 0);
    assert!(s.check_index_at_load("dnsd", &c).is_ok());

    fs::write(base.join("plugin-dnsd"), b"tampered").unwrap();
    assert!(s.check_index_at_load("dnsd", &c).is_err());
    assert!(s.signature_failures > 0);
    s.try_start("dnsd", &c, None, 2000, &mut log);
    let p = s.plugins.get("dnsd").unwrap();
    assert!(p.failures > 0);
    let logs = take_log();
    assert!(logs.iter().any(|m| m.contains("index.json")));
    let _ = fs::remove_dir_all(dir);
}

#[test]
fn apply_without_signed_index_is_rejected() {
    let dir = tmpdir("index-missing");
    let base = dir.join("plugins");
    fs::create_dir_all(&base).unwrap();
    let spec_path = dir.join("spec.json");
    fs::write(&spec_path, plugin_spec()).unwrap();
    let c = index_cfg(spec_path.to_str().unwrap(), &dir, &base);
    let mut s = PluginSupervisor::new();
    let _ = take_log();
    let out = s.apply_spec_path(&c, 1000, &mut log);
    assert!(!out.ok);
    assert!(out.message.contains("index.json"));
    assert!(s.signed_index.is_none());
    assert_eq!(s.signature_failures, 1);
    assert!(s.check_index_at_load("dnsd", &c).is_err());
    assert_eq!(s.signature_failures, 2);
    let _ = fs::remove_dir_all(dir);
}

#[test]
fn verify_plugin_install_is_fail_closed_when_index_required() {
    let dir = tmpdir("index-install");
    let base = dir.join("plugins");
    fs::create_dir_all(&base).unwrap();
    signed_index_for(&dir, &base, "dnsd");
    let spec_path = dir.join("spec.json");
    fs::write(&spec_path, plugin_spec()).unwrap();
    let mut s = PluginSupervisor::new();
    let disabled = cfg("no-spec", false);
    assert!(s
        .verify_plugin_install("dnsd", &disabled)
        .unwrap()
        .contains("выключена"));
    assert_eq!(s.signature_failures, 0);

    let c = index_cfg(spec_path.to_str().unwrap(), &dir, &base);
    let _ = take_log();
    let out = s.apply_spec_path(&c, 1000, &mut log);
    assert!(out.ok, "{}", out.message);
    assert!(s
        .verify_plugin_install("dnsd", &c)
        .unwrap()
        .contains("подтверждены"));
    assert_eq!(s.signature_failures, 0);

    fs::write(base.join("plugin-dnsd"), b"tampered").unwrap();
    assert!(s.verify_plugin_install("dnsd", &c).is_err());
    assert_eq!(s.signature_failures, 1);
    let _ = fs::remove_dir_all(dir);
}
