use super::*;
use std::collections::BTreeMap;
use std::sync::Mutex;

struct FakeProbe {
    paths: Vec<String>,
    tables: Result<String, String>,
    uci: BTreeMap<String, Result<String, String>>,
    nfqws: bool,
}

impl FakeProbe {
    fn new() -> Self {
        Self {
            paths: Vec::new(),
            tables: Ok(String::new()),
            uci: BTreeMap::new(),
            nfqws: false,
        }
    }
    fn with_path(mut self, p: &str) -> Self {
        self.paths.push(p.to_string());
        self
    }
    fn with_tables(mut self, t: &str) -> Self {
        self.tables = Ok(t.to_string());
        self
    }
    fn with_uci(mut self, k: &str, v: &str) -> Self {
        self.uci.insert(k.to_string(), Ok(v.to_string()));
        self
    }
}

impl Probe for FakeProbe {
    fn path_exists(&self, path: &str) -> bool {
        self.paths.iter().any(|p| p == path)
    }
    fn nft_tables(&self) -> Result<String, String> {
        self.tables.clone()
    }
    fn uci_get(&self, key: &str) -> Result<String, String> {
        self.uci
            .get(key)
            .cloned()
            .unwrap_or_else(|| Err("missing".into()))
    }
    fn var_run_has_nfqws(&self) -> bool {
        self.nfqws
    }
}

#[test]
fn parse_u32_mark_hex_and_dec() {
    assert_eq!(parse_u32_mark("0x40000000"), Some(0x4000_0000));
    assert_eq!(parse_u32_mark("0X10000000"), Some(0x1000_0000));
    assert_eq!(parse_u32_mark("1"), Some(1));
    assert_eq!(parse_u32_mark(" bad"), None);
}

#[test]
fn no_conflict_when_nothing_detected() {
    let r = detect_with_probe(&FakeProbe::new(), 0x1000_0000);
    assert!(!r.zapret_detected);
    assert!(!r.zapret2_detected);
    assert!(!r.conflict);
}

#[test]
fn zapret2_default_desync_mark_conflicts_with_old_hiawan_bit() {
    let p = FakeProbe::new()
        .with_tables("table inet zapret2\n")
        .with_uci("zapret2.main.desync_mark", "0x40000000")
        .with_uci("zapret2.main.desync_mark_postnat", "0x20000000");
    let r = detect_with_probe(&p, 0x4000_0000);
    assert!(r.zapret2_detected);
    assert!(r.conflict);
}

#[test]
fn zapret2_no_conflict_with_new_hiawan_bypass_bit() {
    let p = FakeProbe::new()
        .with_tables("table inet zapret2\n")
        .with_uci("zapret2.main.desync_mark", "0x40000000")
        .with_uci("zapret2.main.desync_mark_postnat", "0x20000000");
    let r = detect_with_probe(&p, 0x1000_0000);
    assert!(r.zapret2_detected);
    assert!(!r.conflict);
    assert!(!r.reasons.is_empty());
}

#[test]
fn zapret2_conflicts_when_user_sets_desync_to_hiawan_bit() {
    let p = FakeProbe::new()
        .with_path(ZAPRET2_INIT)
        .with_uci("zapret2.main.desync_mark", "0x10000000");
    let r = detect_with_probe(&p, 0x1000_0000);
    assert!(r.conflict);
    assert!(r.reasons[0].contains("desync_mark"));
}

#[test]
fn zapret_v1_detected_via_nfqws_runtime() {
    let mut p = FakeProbe::new().with_uci("zapret.config.desync_mark", "0x10000000");
    p.nfqws = true;
    let r = detect_with_probe(&p, 0x1000_0000);
    assert!(r.zapret_detected);
    assert!(r.conflict);
}

#[test]
fn zapret_v1_uppercase_uci_keys_are_detected() {
    let p = FakeProbe::new()
        .with_tables("table inet zapret\n")
        .with_uci("zapret.config.DESYNC_MARK", "0x10000000")
        .with_uci("zapret.config.DESYNC_MARK_POSTNAT", "0x20000000");
    let r = detect_with_probe(&p, 0x1000_0000);
    assert!(r.zapret_detected);
    assert!(r.conflict);
    assert_eq!(r.desync_mark, Some(0x1000_0000));
    assert_eq!(r.desync_mark_postnat, Some(0x2000_0000));
}

#[test]
fn postnat_marks_conflict_for_both_zapret_generations() {
    let p = FakeProbe::new()
        .with_tables("table inet zapret2\n")
        .with_uci("zapret2.main.desync_mark_postnat", "0x10000001");
    let r = detect_with_probe(&p, 0x1000_0000);
    assert!(r.conflict);
    assert!(r.reasons.iter().any(|m| m.contains("desync_mark_postnat")));

    let p = FakeProbe::new()
        .with_path(ZAPRET_INIT)
        .with_uci("zapret.config.desync_mark_postnat", "0x10000002");
    let r = detect_with_probe(&p, 0x1000_0000);
    assert!(r.conflict);
    assert!(r.reasons.iter().any(|m| m.contains("desync_mark_postnat")));
}

#[test]
fn marks_conflict_masks_bits() {
    assert!(marks_conflict(0x1000_0000, Some(0x1000_0001)));
    assert!(!marks_conflict(0x1000_0000, Some(0x4000_0000)));
    assert!(!marks_conflict(0x1000_0000, None));
}

#[test]
fn report_clear_is_safe_default() {
    let r = CoexistenceReport::clear();
    assert!(!r.conflict);
    assert!(r.reasons.is_empty());
}

/// `SystemProbe` — тонкая обёртка над `nft`/`uci`/ФС. На хосте сборки эти
/// утилиты могут отсутствовать, поэтому проверяем контракт (формат ошибки,
/// отсутствие паники), а не конкретный вывод системы.
#[test]
fn system_probe_contract() {
    let _guard = PATH_LOCK.lock().unwrap();
    let p = SystemProbe;
    assert!(p.path_exists("/"));
    assert!(!p.path_exists("/hiawan/definitely/absent/path"));
    let _has_nfqws: bool = p.var_run_has_nfqws();
    if let Err(e) = p.nft_tables() {
        assert!(e.starts_with("nft list tables"), "{e}");
    }
    if let Err(e) = p.uci_get("zapret2.main.desync_mark") {
        assert!(e.starts_with("uci get"), "{e}");
    }
}

/// `detect()` — тонкая обёртка над `detect_with_probe(SystemProbe)`; между
/// двумя вызовами окружение не меняется, отчёты обязаны совпадать.
#[test]
fn detect_matches_explicit_system_probe() {
    let _guard = PATH_LOCK.lock().unwrap();
    assert_eq!(
        detect(0x1000_0000),
        detect_with_probe(&SystemProbe, 0x1000_0000)
    );
}

static PATH_LOCK: Mutex<()> = Mutex::new(());

#[test]
fn system_probe_success_paths_with_fake_tools() {
    let _guard = PATH_LOCK.lock().unwrap();
    let dir = std::env::temp_dir().join(format!("hiawan-coex-probe-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    for (name, body) in [
        ("nft", "#!/bin/sh\necho 'table inet zapret2'\n"),
        ("uci", "#!/bin/sh\necho 0x10000000\n"),
    ] {
        let path = dir.join(name);
        std::fs::write(&path, body).unwrap();
        std::fs::set_permissions(&path, std::os::unix::fs::PermissionsExt::from_mode(0o755))
            .unwrap();
    }
    let old = std::env::var("PATH").unwrap_or_default();
    std::env::set_var("PATH", format!("{}:{}", dir.display(), old));

    let probe = SystemProbe;
    assert!(probe.nft_tables().unwrap().contains("zapret2"));
    assert_eq!(
        probe.uci_get("zapret2.main.desync_mark").unwrap(),
        "0x10000000"
    );
    let report = detect(0x1000_0000);
    assert!(report.zapret2_detected);
    assert!(report.conflict);

    std::env::set_var("PATH", old);
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn system_probe_nft_tables_reports_spawn_error() {
    let _guard = PATH_LOCK.lock().unwrap();
    let old = std::env::var("PATH").unwrap_or_default();
    std::env::set_var("PATH", "/nonexistent-hiawan-probe");
    let err = SystemProbe.nft_tables().unwrap_err();
    std::env::set_var("PATH", old);
    assert!(err.contains("nft list tables"), "{err}");
}
