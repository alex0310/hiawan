//! Тесты проверки `plugin.json`: реальные манифесты репозитория и отказы.

use super::*;
use hiawan_plugin_sdk::manifest::{parse_manifest, SUPPORTED_ARCH};
use std::fs;
use std::path::PathBuf;

fn repo() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../..")
}

fn temp_dir(tag: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!("hiawan-{tag}-{}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap();
    dir
}

fn text(id: &str, kind: &str, class: &str, api: &str, arch: &str, prog: &str) -> String {
    format!(
        r#"{{
  "id":"{id}","version":"0.1.0","compat":{{"hiawan-api":"{api}"}},
  "provides":{{"kinds":["{kind}"]}},"caps":["dns"],"class":"{class}",
  "helper":{{"prog":"{prog}"}},"health":{{"mode":"none"}},
  "limits":{{"max_rss_mb":5}},"license":"GPL-3.0-only","arch":["{arch}"]
}}"#
    )
}

fn base() -> Manifest {
    parse_manifest(&text(
        "dnsd",
        "dnsd",
        "resident",
        "^1.0",
        "x86_64",
        "/usr/libexec/hiawan/plugin-dnsd",
    ))
    .unwrap()
}

#[test]
fn repo_manifests_validate_for_host_arch() {
    let cases = [
        (
            "awg",
            "awg",
            PluginClass::Configurator,
            "plugins/awg/plugin.json",
        ),
        (
            "dnsd",
            "dnsd",
            PluginClass::Resident,
            "plugins/plugin-dnsd/plugin.json",
        ),
        (
            "fptn",
            "fptn",
            PluginClass::Resident,
            "plugins/plugin-fptn/plugin.json",
        ),
    ];
    for (name, kind, class, rel) in cases {
        let path = repo().join(rel);
        check_plugin_in(name, kind, class, &path, host_arch())
            .unwrap_or_else(|e| panic!("{name}: {e}"));
        check_plugin_in(name, kind, class, &path, "mipsel_24kc").unwrap();
    }
}

#[test]
fn validate_rejects_every_mismatch() {
    let m = base();
    let ok = Expected {
        name: "dnsd",
        kind: "dnsd",
        class: PluginClass::Resident,
    };
    assert!(validate(&m, &ok, "x86_64").is_ok());

    let mut other = m.clone();
    other.id = "fptn".to_string();
    assert!(validate(&other, &ok, "x86_64")
        .unwrap_err()
        .contains("manifest id"));

    let mut other = m.clone();
    other.kinds = vec!["fptn".to_string()];
    assert!(validate(&other, &ok, "x86_64")
        .unwrap_err()
        .contains("kind"));

    let mut other = m.clone();
    other.class = PluginClass::Configurator;
    assert!(validate(&other, &ok, "x86_64")
        .unwrap_err()
        .contains("class"));

    let mut other = m.clone();
    other.hiawan_api = "^2.0".to_string();
    assert!(validate(&other, &ok, "x86_64")
        .unwrap_err()
        .contains("hiawan-api"));

    let mut other = m.clone();
    other.helper_prog = "/usr/bin/dnsd".to_string();
    assert!(validate(&other, &ok, "x86_64")
        .unwrap_err()
        .contains("helper.prog"));

    let err = validate(&m, &ok, "mipsel_24kc").unwrap_err();
    assert!(err.contains("arch"), "{err}");
}

#[test]
fn api_compatible_accepts_only_v1_caret() {
    assert!(api_compatible("^1.0"));
    assert!(api_compatible("^1.99.3"));
    assert!(!api_compatible("^2.0"));
    assert!(!api_compatible("1.0"));
    assert!(!api_compatible("^1."));
}

#[test]
fn load_manifest_in_reports_io_and_parse_errors() {
    let dir = std::env::temp_dir().join(format!("hiawan-manifest-test-{}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap();
    let missing = dir.join("missing.json");
    assert!(load_manifest_in(&missing).unwrap_err().contains("manifest"));
    let bad = dir.join("bad.json");
    fs::write(&bad, "not json").unwrap();
    assert!(load_manifest_in(&bad).unwrap_err().contains("manifest"));
    let good = dir.join("good.json");
    fs::write(
        &good,
        text(
            "dnsd",
            "dnsd",
            "resident",
            "^1.0",
            "x86_64",
            "/usr/libexec/hiawan/plugin-dnsd",
        ),
    )
    .unwrap();
    assert!(load_manifest_in(&good).is_ok());
    let _ = fs::remove_dir_all(dir);
}

#[test]
fn manifest_signature_checks_are_strict_when_present() {
    let dir = std::env::temp_dir().join(format!("hiawan-mansig-test-{}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap();
    let path = dir.join("plugin-dnsd.json");
    let sig = dir.join("plugin-dnsd.json.minisig");
    fs::write(
        &path,
        text(
            "dnsd",
            "dnsd",
            "resident",
            "^1.0",
            "x86_64",
            "/usr/libexec/hiawan/plugin-dnsd",
        ),
    )
    .unwrap();

    // Без подписи: мягкий режим разрешён, жёсткий — отказ.
    assert!(verify_manifest_signature_in(&path, &sig, false).is_ok());
    assert!(verify_manifest_signature_in(&path, &sig, true)
        .unwrap_err()
        .contains(".minisig"));

    // Присутствующая подпись всегда проверяется, даже в мягком режиме.
    fs::write(&sig, "not a minisign file").unwrap();
    assert!(verify_manifest_signature_in(&path, &sig, false)
        .unwrap_err()
        .contains("подпись"));
    assert!(
        verify_manifest_signature_in(&dir.join("missing.json"), &sig, false)
            .unwrap_err()
            .contains("open")
    );

    let repo_path = repo().join("plugins/plugin-dnsd/plugin.json");
    let repo_sig = repo().join("plugins/plugin-dnsd/plugin.json.minisig");
    assert!(verify_manifest_signature_in(&repo_path, &repo_sig, false).is_ok());
    assert!(verify_manifest_signature_in(&repo_path, &repo_sig, true).is_err());
    let _ = fs::remove_dir_all(dir);
}

#[test]
fn signed_checks_extend_plain_manifest_validation() {
    let names = vec!["dnsd".to_string()];
    assert!(check_spec_plugins_signed(&names, true, false, true, "x86_64").is_ok());
    // Штатный путь манифестов в тестовой среде отсутствует: отказ ожидаем.
    assert!(check_spec_plugins_signed(&names, false, true, true, "x86_64").is_err());
    assert!(check_spec_plugins_signed(&names, false, true, false, "mips_24kc").is_err());
    let path = repo().join("plugins/plugin-dnsd/plugin.json");
    let sig = repo().join("plugins/plugin-dnsd/plugin.json.minisig");
    assert!(verify_manifest_signature_in(&path, &sig, false).is_ok());
    let dir = temp_dir("mansig-at");
    fs::write(manifest_path_in(&dir, "dnsd"), fs::read(&path).unwrap()).unwrap();
    assert!(
        check_plugin_signed_at(&dir, "dnsd", "dnsd", PluginClass::Resident, "x86_64", false)
            .is_ok()
    );
    assert!(
        check_plugin_signed_at(&dir, "dnsd", "dnsd", PluginClass::Resident, "x86_64", true)
            .unwrap_err()
            .contains(".minisig")
    );
    assert!(manifest_sig_path("dnsd").ends_with("plugin-dnsd.json.minisig"));
    // Штатный путь в тестовой среде отсутствует: функция обязана вернуть
    // ошибку, не паникуя.
    assert!(check_plugin_signed("dnsd", "dnsd", PluginClass::Resident, "x86_64", false).is_err());
}

#[test]
fn signed_spec_checks_load_manifests_from_given_dir() {
    let dir = temp_dir("spec-mansig-at");
    for (name, rel) in [
        ("dnsd", "plugins/plugin-dnsd/plugin.json"),
        ("fptn", "plugins/plugin-fptn/plugin.json"),
        ("awg", "plugins/awg/plugin.json"),
    ] {
        fs::write(
            manifest_path_in(&dir, name),
            fs::read(repo().join(rel)).unwrap(),
        )
        .unwrap();
    }
    let resident = vec!["dnsd".to_string(), "fptn".to_string()];
    assert!(
        check_spec_plugins_signed_at(&dir, &resident, false, false, false, host_arch()).is_ok()
    );
    assert!(check_spec_plugins_signed_at(&dir, &resident, false, true, false, host_arch()).is_ok());
    assert!(check_spec_plugins_signed_at(&dir, &resident, true, true, false, host_arch()).is_ok());
    assert!(
        check_spec_plugins_signed_at(&dir, &resident, true, true, true, host_arch())
            .unwrap_err()
            .contains(".minisig")
    );
    let _ = fs::remove_dir_all(dir);
}

#[test]
fn signed_spec_checks_verify_every_required_plugin() {
    let names = vec!["dnsd".to_string(), "fptn".to_string()];
    let loader = |name: &str| -> Result<Manifest, String> {
        let class = if name == "awg" {
            "configurator"
        } else {
            "resident"
        };
        parse_manifest(&text(
            name,
            name,
            class,
            "^1.0",
            "x86_64",
            &format!("/usr/libexec/hiawan/plugin-{name}"),
        ))
        .map_err(|e| e.to_string())
    };
    let seen = std::cell::RefCell::new(Vec::new());
    let verify = |name: &str| -> Result<(), String> {
        seen.borrow_mut().push(name.to_string());
        if name == "fptn" {
            Err("подпись fptn недействительна".to_string())
        } else {
            Ok(())
        }
    };
    assert!(
        check_spec_plugins_signed_with(&names, true, true, "x86_64", loader, |name| verify(name))
            .unwrap_err()
            .contains("fptn")
    );
    assert_eq!(seen.borrow().as_slice(), ["dnsd", "fptn"]);

    seen.borrow_mut().clear();
    assert!(
        check_spec_plugins_signed_with(&names, true, false, "x86_64", loader, |name| verify(name))
            .is_ok()
    );
    assert!(seen.borrow().is_empty());

    seen.borrow_mut().clear();
    let verify_ok = |name: &str| -> Result<(), String> {
        seen.borrow_mut().push(name.to_string());
        Ok(())
    };
    assert!(
        check_spec_plugins_signed_with(&names, true, true, "x86_64", loader, verify_ok).is_ok()
    );
    assert_eq!(seen.borrow().as_slice(), ["dnsd", "fptn", "awg"]);
}

#[test]
fn spec_plugin_checks_respect_kind_class_and_switch() {
    let names = vec!["dnsd".to_string(), "fptn".to_string()];
    let loader = |name: &str| -> Result<Manifest, String> {
        let class = if name == "awg" {
            "configurator"
        } else {
            "resident"
        };
        parse_manifest(&text(
            name,
            name,
            class,
            "^1.0",
            "x86_64",
            &format!("/usr/libexec/hiawan/plugin-{name}"),
        ))
        .map_err(|e| e.to_string())
    };
    assert!(check_spec_plugins_with(&names, true, true, "x86_64", loader).is_ok());
    assert!(
        check_spec_plugins_with(&names, true, false, "x86_64", |_| Err(
            "нет файла".to_string()
        ))
        .is_ok()
    );

    let wrong_kind = |name: &str| -> Result<Manifest, String> {
        parse_manifest(&text(
            name,
            "other",
            "resident",
            "^1.0",
            "x86_64",
            &format!("/usr/libexec/hiawan/plugin-{name}"),
        ))
        .map_err(|e| e.to_string())
    };
    let err = check_spec_plugins_with(&names, false, true, "x86_64", wrong_kind).unwrap_err();
    assert!(err.contains("kind"), "{err}");

    let no_awg = |name: &str| -> Result<Manifest, String> {
        if name == "awg" {
            Err("нет awg".to_string())
        } else {
            loader(name)
        }
    };
    assert!(
        check_spec_plugins_with(&names, true, true, "x86_64", no_awg)
            .unwrap_err()
            .contains("awg")
    );

    let wrong_class = |name: &str| -> Result<Manifest, String> {
        parse_manifest(&text(
            name,
            name,
            "resident",
            "^1.0",
            "x86_64",
            &format!("/usr/libexec/hiawan/plugin-{name}"),
        ))
        .map_err(|e| e.to_string())
    };
    assert!(
        check_spec_plugins_with(&[], true, true, "x86_64", wrong_class)
            .unwrap_err()
            .contains("class")
    );
    assert!(check_spec_plugins_with(&[], false, true, "x86_64", loader).is_ok());
}

#[test]
fn host_arch_maps_to_supported_name() {
    let arch = host_arch();
    assert!(
        SUPPORTED_ARCH.contains(&arch),
        "host arch {arch} вне SUPPORTED_ARCH"
    );
    let manifest = plugin_manifest_path("dnsd");
    assert!(manifest.ends_with("/usr/libexec/hiawan/plugin-dnsd.json"));
}
