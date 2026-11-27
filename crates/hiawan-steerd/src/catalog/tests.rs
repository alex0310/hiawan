//! Тесты подписанного каталога плагинов: разбор, подпись, хэши и отказы.

use super::*;
use crate::keys::{KeyPool, PubKey};
use crate::minisig::ArtifactType;
use crate::signer::sign_bytes;
use ed25519_dalek::SigningKey;
use std::fs;
use std::os::unix::fs::symlink;
use std::path::PathBuf;
use std::time::{SystemTime, UNIX_EPOCH};

const DEV_SEED: [u8; 32] = [0x55; 32];
const DEV_KEY_ID: [u8; 8] = [0xAB; 8];
const ARCH: &str = "aarch64_generic";

fn pool() -> KeyPool {
    let pk = SigningKey::from_bytes(&DEV_SEED).verifying_key().to_bytes();
    KeyPool::with_extra_key(PubKey {
        algorithm: *b"Ed",
        key_id: DEV_KEY_ID,
        pk,
    })
}

fn tmpdir(tag: &str) -> PathBuf {
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    let dir = std::env::temp_dir().join(format!("hiawan-catalog-{tag}-{nanos}"));
    fs::create_dir_all(&dir).unwrap();
    dir
}

fn record(exec: &[u8], manifest: &[u8]) -> PluginRecord {
    PluginRecord {
        version: "0.1.0".to_string(),
        arch: vec![ARCH.to_string()],
        exec: Artifact {
            path: expected_exec_path("dnsd"),
            sha256: sha256_hex(exec),
            sig: None,
        },
        manifest: Artifact {
            path: expected_manifest_path("dnsd"),
            sha256: sha256_hex(manifest),
            sig: None,
        },
        bundle: None,
    }
}

fn sample(exec: &[u8], manifest: &[u8]) -> IndexFile {
    let mut index = IndexFile {
        schema: INDEX_SCHEMA,
        plugins: BTreeMap::new(),
    };
    index
        .plugins
        .insert("dnsd".to_string(), record(exec, manifest));
    index
}

fn gzip(payload: &[u8]) -> Vec<u8> {
    let mut out = vec![0x1f, 0x8b, 8, 0, 0, 0, 0, 0, 0, 255];
    out.extend_from_slice(&miniz_oxide::deflate::compress_to_vec(payload, 6));
    out.extend_from_slice(&crate::hplugin::crc32(payload).to_le_bytes());
    out.extend_from_slice(&(payload.len() as u32).to_le_bytes());
    out
}

fn signed_index(dir: &Path, index: &IndexFile) -> (PathBuf, PathBuf) {
    let bytes = render_index(index).unwrap().into_bytes();
    let index_path = dir.join("index.json");
    let sig_path = dir.join("index.json.sig");
    fs::write(&index_path, &bytes).unwrap();
    fs::write(
        &sig_path,
        sign_bytes(
            &DEV_SEED,
            &DEV_KEY_ID,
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

#[test]
fn sha256_hex_matches_known_vector() {
    assert_eq!(
        sha256_hex(b"abc"),
        "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
    );
    assert_ne!(sha256_hex(b"abc"), sha256_hex(b"abd"));
}

#[test]
fn parse_index_accepts_canonical_json() {
    let json = render_index(&sample(b"exe", b"man")).unwrap();
    let parsed = parse_index(&json).unwrap();
    assert_eq!(parsed.schema, INDEX_SCHEMA);
    assert_eq!(parsed.plugins.len(), 1);
    assert_eq!(parse_index(&json).unwrap(), parsed);
}

#[test]
fn parse_index_rejects_bad_structure() {
    let good = render_index(&sample(b"exe", b"man")).unwrap();
    let cases = [
        good.replace("\"schema\":1", "\"schema\":2"),
        good.replace("\"dnsd\"", "\"evil\""),
        good.replace("\"arch\":[\"aarch64_generic\"]", "\"arch\":[]"),
        good.replace("\"aarch64_generic\"", "\"unknown_arch\""),
        good.replace("\"version\":\"0.1.0\"", "\"version\":\"\""),
        good.replace("\"path\":\"plugin-dnsd\"", "\"path\":\"/etc/passwd\""),
        good.replace("\"path\":\"plugin-dnsd\"", "\"path\":\"../plugin-dnsd\""),
        good.replace("\"path\":\"plugin-dnsd.json\"", "\"path\":\"other.json\""),
        good.replace("\"sha256\":\"", "\"sha256\":\"ABCD"),
        good.replace("\"}", "\"oops\":1}"),
        "x".repeat(MAX_INDEX_BYTES + 1),
    ];
    for case in cases {
        assert!(parse_index(&case).is_err(), "должен отклоняться: {case}");
    }
    let mut bad_sig = sample(b"exe", b"man");
    bad_sig.plugins.get_mut("dnsd").unwrap().exec.sig = Some("../outside".to_string());
    assert!(validate_index(&bad_sig).is_err());
    let mut short_hash = sample(b"exe", b"man");
    short_hash.plugins.get_mut("dnsd").unwrap().exec.sha256 = "abc".to_string();
    assert!(validate_index(&short_hash).is_err());
}

#[test]
fn validate_relative_path_covers_safe_and_unsafe_inputs() {
    assert!(validate_relative_path("plugin-dnsd").is_ok());
    for bad in [
        "",
        "/abs",
        "../up",
        "a/../b",
        "./x",
        "a\\b",
        "a\0b",
        &"x".repeat(257),
    ] {
        assert!(validate_relative_path(bad).is_err(), "{bad:?}");
    }
    assert_eq!(expected_exec_path("awg"), "plugin-awg");
    assert_eq!(expected_manifest_path("awg"), "plugin-awg.json");
}

#[test]
fn resolve_sig_path_falls_back_to_minisig() {
    let dir = tmpdir("sigpath");
    let sig = dir.join("index.json.sig");
    assert_eq!(resolve_sig_path(&sig), sig);
    let alt = dir.join("index.json.minisig");
    fs::write(&alt, "sig").unwrap();
    assert_eq!(resolve_sig_path(&sig), alt);
    fs::write(&sig, "sig2").unwrap();
    assert_eq!(resolve_sig_path(&sig), sig);
    let _ = fs::remove_dir_all(dir);
}

#[test]
fn load_signed_index_in_accepts_valid_and_rejects_tampering() {
    let dir = tmpdir("load");
    let index = sample(b"exe", b"man");
    let (path, sig) = signed_index(&dir, &index);
    assert_eq!(
        load_signed_index_in(&path, &sig, 0, &pool()).unwrap(),
        index
    );

    let bytes = fs::read(&path).unwrap();
    fs::write(&path, [bytes, b" ".to_vec()].concat()).unwrap();
    assert_eq!(
        load_signed_index_in(&path, &sig, 0, &pool()).unwrap_err(),
        IndexError::Verify(VerifyError::BadSignature)
    );

    let orig = render_index(&index).unwrap().into_bytes();
    fs::write(&path, &orig).unwrap();
    let wrong_type = sign_bytes(
        &DEV_SEED,
        &DEV_KEY_ID,
        &orig,
        ArtifactType::Plugin,
        1_700_000_000,
        None,
    )
    .unwrap();
    fs::write(&sig, wrong_type).unwrap();
    assert!(matches!(
        load_signed_index_in(&path, &sig, 0, &pool()),
        Err(IndexError::Verify(VerifyError::TypeMismatch { .. }))
    ));

    let good_sig = sign_bytes(
        &DEV_SEED,
        &DEV_KEY_ID,
        &orig,
        ArtifactType::Index,
        1_700_000_000,
        None,
    )
    .unwrap();
    fs::write(&sig, good_sig).unwrap();
    assert!(matches!(
        load_signed_index_in(&path, &sig, 1_800_000_000, &pool()),
        Err(IndexError::Verify(VerifyError::Rollback { .. }))
    ));
    assert!(load_signed_index_in(&dir.join("missing.json"), &sig, 0, &pool()).is_err());
    let _ = fs::remove_dir_all(dir);
}

#[test]
fn load_signed_index_in_rejects_signed_non_utf8_bytes() {
    let dir = tmpdir("nonutf8");
    let bytes = [0xff, 0xfe, 0x00];
    let index_path = dir.join("index.json");
    let sig_path = dir.join("index.json.sig");
    fs::write(&index_path, bytes).unwrap();
    fs::write(
        &sig_path,
        sign_bytes(
            &DEV_SEED,
            &DEV_KEY_ID,
            &bytes,
            ArtifactType::Index,
            1_700_000_000,
            None,
        )
        .unwrap(),
    )
    .unwrap();
    assert!(matches!(
        load_signed_index_in(&index_path, &sig_path, 0, &pool()),
        Err(IndexError::Json(_))
    ));
    let _ = fs::remove_dir_all(dir);
}

#[test]
fn check_artifact_in_compares_hash_and_optional_signature() {
    let dir = tmpdir("artifact");
    let exec = b"executable-bytes";
    let artifact = Artifact {
        path: expected_exec_path("dnsd"),
        sha256: sha256_hex(exec),
        sig: None,
    };
    fs::write(dir.join(&artifact.path), exec).unwrap();
    assert!(check_artifact_in(&dir, &artifact, ArtifactType::Plugin, &pool()).is_ok());

    let mut bad = artifact.clone();
    bad.sha256 = sha256_hex(b"other");
    assert!(matches!(
        check_artifact_in(&dir, &bad, ArtifactType::Plugin, &pool()),
        Err(IndexError::HashMismatch { .. })
    ));

    let mut with_sig = artifact.clone();
    with_sig.sig = Some("plugin-dnsd.minisig".to_string());
    fs::write(
        dir.join(with_sig.sig.as_ref().unwrap()),
        sign_bytes(&DEV_SEED, &DEV_KEY_ID, exec, ArtifactType::Plugin, 1, None).unwrap(),
    )
    .unwrap();
    assert!(check_artifact_in(&dir, &with_sig, ArtifactType::Plugin, &pool()).is_ok());
    fs::write(dir.join("plugin-dnsd.minisig"), "bad").unwrap();
    assert!(matches!(
        check_artifact_in(&dir, &with_sig, ArtifactType::Plugin, &pool()),
        Err(IndexError::Verify(VerifyError::MalformedSignatureFile))
    ));

    let mut dir_artifact = artifact.clone();
    dir_artifact.path = "adir".to_string();
    fs::create_dir(dir.join("adir")).unwrap();
    assert!(matches!(
        check_artifact_in(&dir, &dir_artifact, ArtifactType::Plugin, &pool()),
        Err(IndexError::NotRegular(_))
    ));
    let link = dir.join("plugin-dnsd-link");
    symlink(dir.join(&artifact.path), &link).unwrap();
    let mut link_artifact = artifact.clone();
    link_artifact.path = "plugin-dnsd-link".to_string();
    assert!(check_artifact_in(&dir, &link_artifact, ArtifactType::Plugin, &pool()).is_err());
    let _ = fs::remove_dir_all(dir);
}

#[test]
fn optional_hplugin_bundle_is_verified_with_its_own_type() {
    let dir = tmpdir("bundle");
    let mut index = sample(b"exe", b"man");
    let bundle = gzip(b"plugin-binary-inside-hplugin");
    fs::write(dir.join("plugin-dnsd"), b"exe").unwrap();
    fs::write(dir.join("plugin-dnsd.json"), b"man").unwrap();
    fs::write(dir.join("plugin-dnsd.hplugin"), &bundle).unwrap();
    fs::write(
        dir.join("plugin-dnsd.hplugin.minisig"),
        sign_bytes(
            &DEV_SEED,
            &DEV_KEY_ID,
            &bundle,
            ArtifactType::Hplugin,
            1_700_000_000,
            None,
        )
        .unwrap(),
    )
    .unwrap();
    index.plugins.get_mut("dnsd").unwrap().bundle = Some(Artifact {
        path: "plugin-dnsd.hplugin".into(),
        sha256: sha256_hex(&bundle),
        sig: Some("plugin-dnsd.hplugin.minisig".into()),
    });
    assert!(check_plugin_in(&index, &dir, "dnsd", ARCH, true, &pool()).is_ok());
    // Подмена бандла ломает SHA256 даже при корректной подписи старого байта.
    fs::write(dir.join("plugin-dnsd.hplugin"), b"tampered").unwrap();
    assert!(matches!(
        check_plugin_in(&index, &dir, "dnsd", ARCH, true, &pool()),
        Err(IndexError::HashMismatch { .. })
    ));

    // Подписанный, но распакованный не-community бандл отклоняется.
    let mut bad = bundle;
    bad[0] = 0;
    fs::write(dir.join("plugin-dnsd.hplugin"), &bad).unwrap();
    fs::write(
        dir.join("plugin-dnsd.hplugin.minisig"),
        sign_bytes(
            &DEV_SEED,
            &DEV_KEY_ID,
            &bad,
            ArtifactType::Hplugin,
            1_700_000_000,
            None,
        )
        .unwrap(),
    )
    .unwrap();
    index
        .plugins
        .get_mut("dnsd")
        .unwrap()
        .bundle
        .as_mut()
        .unwrap()
        .sha256 = sha256_hex(&bad);
    assert!(matches!(
        check_plugin_in(&index, &dir, "dnsd", ARCH, true, &pool()),
        Err(IndexError::Hplugin(_))
    ));
}

#[test]
fn check_plugin_in_checks_arch_and_both_files() {
    let dir = tmpdir("plugin");
    let index = sample(b"exe", b"man");
    fs::write(dir.join("plugin-dnsd"), b"exe").unwrap();
    fs::write(dir.join("plugin-dnsd.json"), b"man").unwrap();
    assert!(check_plugin_in(&index, &dir, "dnsd", ARCH, true, &pool()).is_ok());
    assert!(check_plugin_in(&index, &dir, "dnsd", ARCH, false, &pool()).is_ok());
    assert!(matches!(
        check_plugin_in(&index, &dir, "dnsd", "x86_64", true, &pool()),
        Err(IndexError::BadArch(_))
    ));
    assert!(matches!(
        check_plugin_in(&index, &dir, "fptn", ARCH, true, &pool()),
        Err(IndexError::MissingPlugin(_))
    ));
    fs::write(dir.join("plugin-dnsd.json"), b"changed").unwrap();
    assert!(check_plugin_in(&index, &dir, "dnsd", ARCH, true, &pool()).is_err());
    assert!(check_plugin_in(&index, &dir, "dnsd", ARCH, false, &pool()).is_ok());
    let _ = fs::remove_dir_all(dir);
}

#[test]
fn index_errors_have_readable_messages() {
    let all = [
        IndexError::TooLarge(7),
        IndexError::Json("x".into()),
        IndexError::Schema(2),
        IndexError::BadName("x".into()),
        IndexError::BadPath("p".into()),
        IndexError::BadSha256("h".into()),
        IndexError::BadVersion("v".into()),
        IndexError::BadArch("a".into()),
        IndexError::MissingPlugin("n".into()),
        IndexError::Read("e".into()),
        IndexError::NotRegular("p".into()),
        IndexError::Verify(VerifyError::BadSignature),
        IndexError::HashMismatch {
            name: "n".into(),
            what: "h".into(),
        },
    ];
    assert_eq!(all.len(), 13);
    for e in &all {
        assert!(!e.to_string().is_empty());
    }
    let trait_object: Box<dyn std::error::Error> = Box::new(IndexError::Schema(9));
    assert!(trait_object.to_string().contains("9"));
}
