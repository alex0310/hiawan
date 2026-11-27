use super::*;

const DNSD: &str = include_str!("../../../../plugins/plugin-dnsd/plugin.json");
const FPTN: &str = include_str!("../../../../plugins/plugin-fptn/plugin.json");
const AWG: &str = include_str!("../../../../plugins/awg/plugin.json");
const BOX: &str = include_str!("../../../../plugins/plugin-box/plugin.json");

// Компактная копия для точечных мутаций: в include_str! пробелы мешают
// точному совпадению фрагментов в тестах.
const COMPACT_DNSD: &str = r#"{"id":"dnsd","version":"0.1.0","compat":{"hiawan-api":"^1.0"},"provides":{"kinds":["dnsd"]},"caps":["dns","ipv6"],"class":"resident","helper":{"prog":"/usr/libexec/hiawan/plugin-dnsd"},"health":{"mode":"udp","timeout_ms":2000},"limits":{"max_rss_mb":5},"license":"GPL-3.0-only","arch":["aarch64_cortex-a53","mipsel_24kc"]}"#;
const COMPACT_FPTN: &str = r#"{"id":"fptn","version":"0.1.0","compat":{"hiawan-api":"^1.0"},"provides":{"kinds":["fptn"]},"caps":["tun","dns"],"class":"resident","helper":{"prog":"/usr/libexec/hiawan/plugin-fptn"},"health":{"mode":"tcp","probe":"fptn-tcp-probe","timeout_ms":2000},"limits":{"max_rss_mb":5},"license":"GPL-3.0-only","arch":["mipsel_24kc"]}"#;
const COMPACT_AWG: &str = r#"{"id":"awg","version":"0.1.0","compat":{"hiawan-api":"^1.0"},"provides":{"kinds":["awg"]},"caps":["device"],"class":"configurator","helper":{"prog":"/usr/libexec/hiawan/plugin-awg"},"health":{"mode":"one-shot","timeout_ms":2000},"limits":{"max_rss_mb":5},"license":"GPL-3.0-only","arch":["mipsel_24kc"]}"#;

fn base() -> &'static str {
    COMPACT_DNSD
}

fn mutate(from: &str, old: &str, new: &str) -> String {
    assert!(from.contains(old), "не найдено {old:?} в манифесте");
    from.replace(old, new)
}

#[test]
fn bundled_manifests_are_valid() {
    for text in [DNSD, FPTN, AWG, BOX] {
        let m = parse_manifest(text).unwrap();
        assert_eq!(m.hiawan_api, "^1.0");
        assert_eq!(m.max_rss_mb, 5);
        assert_eq!(m.license, "GPL-3.0-only");
        assert!(m.helper_prog.starts_with("/usr/libexec/hiawan/plugin-"));
    }
    assert_eq!(
        parse_manifest(AWG).unwrap().class,
        PluginClass::Configurator
    );
    assert_eq!(parse_manifest(DNSD).unwrap().class, PluginClass::Resident);
    assert_eq!(
        parse_manifest(FPTN).unwrap().health_probe.as_deref(),
        Some("fptn-tcp-probe")
    );
}

#[test]
fn rejects_unknown_keys_with_path() {
    let bad = mutate(base(), "\"id\":", "\"oops\":1,\"id\":");
    let err = parse_manifest(&bad).unwrap_err();
    assert!(matches!(&err, ManifestError::UnknownKey(p) if p == "root.oops"));
    assert!(err.to_string().contains("root.oops"));

    let bad = mutate(base(), "\"hiawan-api\"", "\"oops\":1,\"hiawan-api\"");
    assert!(matches!(
        parse_manifest(&bad).unwrap_err(),
        ManifestError::UnknownKey(p) if p == "root.compat.oops"
    ));
    let bad = mutate(base(), "\"kinds\"", "\"oops\":1,\"kinds\"");
    assert!(matches!(
        parse_manifest(&bad).unwrap_err(),
        ManifestError::UnknownKey(p) if p == "root.provides.oops"
    ));
    let bad = mutate(base(), "\"prog\"", "\"oops\":1,\"prog\"");
    assert!(matches!(
        parse_manifest(&bad).unwrap_err(),
        ManifestError::UnknownKey(p) if p == "root.helper.oops"
    ));
    let bad = mutate(base(), "\"mode\"", "\"oops\":1,\"mode\"");
    assert!(matches!(
        parse_manifest(&bad).unwrap_err(),
        ManifestError::UnknownKey(p) if p == "root.health.oops"
    ));
    let bad = mutate(base(), "\"max_rss_mb\"", "\"oops\":1,\"max_rss_mb\"");
    assert!(matches!(
        parse_manifest(&bad).unwrap_err(),
        ManifestError::UnknownKey(p) if p == "root.limits.oops"
    ));
}

#[test]
fn rejects_bad_values_and_types() {
    assert!(matches!(
        parse_manifest("{").unwrap_err(),
        ManifestError::Json(_)
    ));
    assert!(matches!(
        parse_manifest("[]").unwrap_err(),
        ManifestError::Type(p) if p == "root"
    ));
    assert!(matches!(
        parse_manifest(&mutate(base(), "\"id\":\"dnsd\"", "\"id\":\"AWG\"")).unwrap_err(),
        ManifestError::BadValue(p) if p == "root.id"
    ));
    assert!(matches!(
        parse_manifest(&mutate(base(), "\"id\":\"dnsd\"", "\"id\":\"a\"")).unwrap_err(),
        ManifestError::BadValue(p) if p == "root.id"
    ));
    assert!(matches!(
        parse_manifest(&mutate(base(), "\"id\":\"dnsd\"", "\"id\":\"\"")).unwrap_err(),
        ManifestError::BadValue(p) if p == "root.id"
    ));
    assert!(matches!(
        parse_manifest(&mutate(base(), "\"version\":\"0.1.0\"", "\"version\":\"\"")).unwrap_err(),
        ManifestError::BadValue(p) if p == "root.version"
    ));
    assert!(matches!(
        parse_manifest(&mutate(base(), "\"GPL-3.0-only\"", "\"MIT\"")).unwrap_err(),
        ManifestError::BadValue(p) if p == "root.license"
    ));
    assert!(matches!(
        parse_manifest(&mutate(base(), "\"^1.0\"", "\"^2.0\"")).unwrap_err(),
        ManifestError::BadValue(p) if p == "root.compat.hiawan-api"
    ));
    assert!(matches!(
        parse_manifest(&mutate(base(), "\"^1.0\"", "\"1.0\"")).unwrap_err(),
        ManifestError::BadValue(p) if p == "root.compat.hiawan-api"
    ));
    assert!(matches!(
        parse_manifest(&mutate(base(), "\"kinds\":[\"dnsd\"]", "\"kinds\":[]")).unwrap_err(),
        ManifestError::BadValue(p) if p == "root.provides.kinds"
    ));
    assert!(matches!(
        parse_manifest(&mutate(base(), "\"kinds\":[\"dnsd\"]", "\"kinds\":[1]")).unwrap_err(),
        ManifestError::Type(p) if p == "root.provides.kinds[]"
    ));
    assert!(matches!(
        parse_manifest(&mutate(base(), "\"caps\":[\"dns\",\"ipv6\"]", "\"caps\":[\"bad\"]")).unwrap_err(),
        ManifestError::BadValue(p) if p == "root.caps"
    ));
    assert!(matches!(
        parse_manifest(&mutate(base(), "\"caps\":[\"dns\",\"ipv6\"]", "\"caps\":[\"dns\",2]")).unwrap_err(),
        ManifestError::Type(p) if p == "root.caps[]"
    ));
    assert!(matches!(
        parse_manifest(&mutate(base(), "\"class\":\"resident\"", "\"class\":\"bad\"")).unwrap_err(),
        ManifestError::BadValue(p) if p == "class"
    ));
    assert!(matches!(
        parse_manifest(&mutate(base(), "\"/usr/libexec/hiawan/plugin-dnsd\"", "\"plugin-dnsd\"")).unwrap_err(),
        ManifestError::BadValue(p) if p == "root.helper.prog"
    ));
    assert!(matches!(
        parse_manifest(&mutate(base(), "\"mode\":\"udp\"", "\"mode\":\"bad\"")).unwrap_err(),
        ManifestError::BadValue(p) if p == "root.health.mode"
    ));
    assert!(matches!(
        parse_manifest(&mutate(base(), "\"max_rss_mb\":5", "\"max_rss_mb\":6")).unwrap_err(),
        ManifestError::BadValue(p) if p == "root.limits.max_rss_mb"
    ));
    assert!(matches!(
        parse_manifest(&mutate(base(), "\"max_rss_mb\":5", "\"max_rss_mb\":0")).unwrap_err(),
        ManifestError::BadValue(p) if p == "root.limits.max_rss_mb"
    ));
    assert!(matches!(
        parse_manifest(&mutate(base(), "\"max_rss_mb\":5", "\"max_rss_mb\":\"5\"")).unwrap_err(),
        ManifestError::Missing(p) if p == "root.limits.max_rss_mb"
    ));
    assert!(matches!(
        parse_manifest(&mutate(base(), "\"mipsel_24kc\"", "\"bad-arch\"")).unwrap_err(),
        ManifestError::BadValue(p) if p == "root.arch"
    ));
    assert!(matches!(
        parse_manifest(&mutate(base(), "\"mipsel_24kc\"", "7")).unwrap_err(),
        ManifestError::Type(p) if p == "root.arch[]"
    ));
}

#[test]
fn rejects_missing_sections_and_bad_optional_fields() {
    assert!(matches!(
        parse_manifest(&mutate(base(), "\"compat\":", "\"xcompat\":")).unwrap_err(),
        ManifestError::UnknownKey(p) if p == "root.xcompat"
    ));
    assert!(matches!(
        parse_manifest(&mutate(base(), "\"provides\":", "\"xprovides\":")).unwrap_err(),
        ManifestError::UnknownKey(p) if p == "root.xprovides"
    ));
    assert!(matches!(
        parse_manifest(&mutate(base(), "\"helper\":", "\"xhelper\":")).unwrap_err(),
        ManifestError::UnknownKey(p) if p == "root.xhelper"
    ));
    assert!(matches!(
        parse_manifest(&mutate(base(), "\"health\":", "\"xhealth\":")).unwrap_err(),
        ManifestError::UnknownKey(p) if p == "root.xhealth"
    ));
    assert!(matches!(
        parse_manifest(&mutate(base(), "\"limits\":", "\"xlimits\":")).unwrap_err(),
        ManifestError::UnknownKey(p) if p == "root.xlimits"
    ));
    // Удаление секции без переименования: валидный JSON без обязательного поля.
    assert!(matches!(
        parse_manifest(&COMPACT_DNSD.replace("\"compat\":{\"hiawan-api\":\"^1.0\"},", "")).unwrap_err(),
        ManifestError::Missing(p) if p == "root.compat"
    ));
    assert!(matches!(
        parse_manifest(&COMPACT_DNSD.replace("\"provides\":{\"kinds\":[\"dnsd\"]},", "")).unwrap_err(),
        ManifestError::Missing(p) if p == "root.provides"
    ));
    assert!(matches!(
        parse_manifest(&COMPACT_DNSD.replace("\"helper\":{\"prog\":\"/usr/libexec/hiawan/plugin-dnsd\"},", "")).unwrap_err(),
        ManifestError::Missing(p) if p == "root.helper"
    ));
    assert!(matches!(
        parse_manifest(&COMPACT_DNSD.replace("\"health\":{\"mode\":\"udp\",\"timeout_ms\":2000},", "")).unwrap_err(),
        ManifestError::Missing(p) if p == "root.health"
    ));
    assert!(matches!(
        parse_manifest(&COMPACT_DNSD.replace("\"limits\":{\"max_rss_mb\":5},", "")).unwrap_err(),
        ManifestError::Missing(p) if p == "root.limits"
    ));
    assert!(matches!(
        parse_manifest(&mutate(base(), "\"id\":\"dnsd\",", "")).unwrap_err(),
        ManifestError::Missing(p) if p == "root.id"
    ));
    assert!(matches!(
        parse_manifest(&mutate(base(), "\"version\":\"0.1.0\",", "")).unwrap_err(),
        ManifestError::Missing(p) if p == "root.version"
    ));
    assert!(matches!(
        parse_manifest(&mutate(base(), "\"license\":\"GPL-3.0-only\",", "")).unwrap_err(),
        ManifestError::Missing(p) if p == "root.license"
    ));
    assert!(matches!(
        parse_manifest(&mutate(base(), "\"caps\":", "\"xcaps\":")).unwrap_err(),
        ManifestError::UnknownKey(p) if p == "root.xcaps"
    ));
    assert!(matches!(
        parse_manifest(&mutate(base(), "\"class\":", "\"xclass\":")).unwrap_err(),
        ManifestError::UnknownKey(p) if p == "root.xclass"
    ));
    assert!(matches!(
        parse_manifest(&mutate(base(), "\"arch\":", "\"xarch\":")).unwrap_err(),
        ManifestError::UnknownKey(p) if p == "root.xarch"
    ));
    assert!(matches!(
        parse_manifest(&COMPACT_DNSD.replace("\"caps\":[\"dns\",\"ipv6\"],", "")).unwrap_err(),
        ManifestError::Type(p) if p == "root.caps"
    ));
    assert!(matches!(
        parse_manifest(&COMPACT_DNSD.replace("\"class\":\"resident\",", "")).unwrap_err(),
        ManifestError::Missing(p) if p == "root.class"
    ));
    assert!(matches!(
        parse_manifest(&COMPACT_DNSD.replace(",\"arch\":[\"aarch64_cortex-a53\",\"mipsel_24kc\"]", "")).unwrap_err(),
        ManifestError::Type(p) if p == "root.arch"
    ));
    assert!(matches!(
        parse_manifest(&mutate(base(), "\"mode\":\"udp\"", "\"mode\":7")).unwrap_err(),
        ManifestError::Missing(p) if p == "root.health.mode"
    ));
    assert!(matches!(
        parse_manifest(&COMPACT_FPTN.replace("\"probe\":\"fptn-tcp-probe\"", "\"probe\":7")).unwrap_err(),
        ManifestError::Type(p) if p == "root.health.probe"
    ));
    assert!(matches!(
        parse_manifest(&COMPACT_FPTN.replace("\"timeout_ms\":2000", "\"timeout_ms\":\"2000\"")).unwrap_err(),
        ManifestError::Missing(p) if p == "root.health.timeout_ms"
    ));
    assert!(matches!(
        parse_manifest(&COMPACT_AWG.replace("\"timeout_ms\":2000", "\"timeout_ms\":2000,\"probe\":7")).unwrap_err(),
        ManifestError::Type(p) if p == "root.health.probe"
    ));
}

#[test]
fn error_display_and_traits() {
    let e = ManifestError::Type("x".into());
    assert_eq!(e.to_string(), "manifest type: x");
    assert_eq!(
        ManifestError::Missing("x".into()).to_string(),
        "manifest missing: x"
    );
    assert_eq!(
        ManifestError::UnknownKey("x".into()).to_string(),
        "manifest unknown key: x"
    );
    assert_eq!(
        ManifestError::BadValue("x".into()).to_string(),
        "manifest bad value: x"
    );
    assert_eq!(
        ManifestError::Json("x".into()).to_string(),
        "manifest json: x"
    );
    let boxed: Box<dyn std::error::Error> = Box::new(e);
    assert!(boxed.to_string().contains("manifest type"));
    let _ = ManifestError::Type("x".into()).clone();
}

#[test]
fn supported_lists_are_nonempty() {
    assert!(!SUPPORTED_CAPS.is_empty());
    assert!(!SUPPORTED_ARCH.is_empty());
    assert_eq!(MAX_RSS_MB, 5);
    let _ = PluginClass::Resident;
}
