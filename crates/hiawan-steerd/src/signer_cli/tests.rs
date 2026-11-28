//! Тесты офлайн-подписчика: ключ создаётся в temp, в git не попадает ничего.

use super::*;
use crate::catalog::{expected_exec_path, expected_manifest_path, PLUGIN_NAMES};
use crate::keys::parse_pubkey_file;
use crate::minisig::parse_signature_file;
use crate::signer::public_key_file;
use std::os::unix::fs::PermissionsExt;

const SEED: [u8; 32] = [0x42; 32];
const ARCH: &str = "aarch64_cortex-a53";

fn argv(items: &[&str]) -> Vec<String> {
    items.iter().map(|s| (*s).to_string()).collect()
}

fn tmpdir(tag: &str) -> PathBuf {
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    let dir = std::env::temp_dir().join(format!("hiawan-sign-cli-{tag}-{nanos}"));
    fs::create_dir_all(&dir).unwrap();
    dir
}

fn seed_file(dir: &Path) -> PathBuf {
    let path = dir.join("release.seed");
    let hex = (0..32)
        .map(|i| std::format!("{:02x}", SEED[i]))
        .collect::<String>();
    fs::write(&path, hex).unwrap();
    fs::set_permissions(&path, fs::Permissions::from_mode(0o600)).unwrap();
    path
}

fn pub_file(dir: &Path) -> PathBuf {
    let path = dir.join(PUB_FILE);
    fs::write(
        &path,
        public_key_file(&SEED, &signer::key_id_from_seed(&SEED)),
    )
    .unwrap();
    path
}

fn gzip(payload: &[u8]) -> Vec<u8> {
    let mut out = vec![0x1f, 0x8b, 8, 0, 0, 0, 0, 0, 0, 255];
    out.extend_from_slice(&miniz_oxide::deflate::compress_to_vec(payload, 6));
    out.extend_from_slice(&crate::hplugin::crc32(payload).to_le_bytes());
    out.extend_from_slice(&(payload.len() as u32).to_le_bytes());
    out
}

fn plugin_dir(dir: &Path) -> PathBuf {
    let plugins = dir.join("plugins");
    fs::create_dir_all(&plugins).unwrap();
    for name in PLUGIN_NAMES {
        fs::write(
            plugins.join(expected_exec_path(name)),
            format!("exe-{name}"),
        )
        .unwrap();
        fs::write(
            plugins.join(expected_manifest_path(name)),
            format!("json-{name}"),
        )
        .unwrap();
    }
    plugins
}

fn index_args(dir: &Path, seed: &Path, plugins: &Path, sign_files: bool) -> Vec<String> {
    let index_path = dir.join("index.json");
    let mut items = vec![
        "index".to_string(),
        "--seed".to_string(),
        seed.to_string_lossy().into_owned(),
        "--plugin-dir".to_string(),
        plugins.to_string_lossy().into_owned(),
        "--arch".to_string(),
        ARCH.to_string(),
        "--index".to_string(),
        index_path.to_string_lossy().into_owned(),
        "--timestamp".to_string(),
        "1700000000".to_string(),
        "--min-ver".to_string(),
        "0.1.0".to_string(),
    ];
    if sign_files {
        items.push("--sign-files".to_string());
    }
    items
}

#[test]
fn parse_args_covers_commands_and_defaults() {
    let keygen = parse_args(&argv(&["keygen", "--out-dir", "/tmp/opencode/keys"])).unwrap();
    assert_eq!(
        keygen,
        Command::Keygen {
            out_dir: PathBuf::from("/tmp/opencode/keys")
        }
    );

    let Command::Index(opts) = parse_args(&argv(&[
        "index",
        "--seed",
        "/keys/seed",
        "--plugin-dir",
        "/plugins",
        "--arch",
        ARCH,
        "--index",
        "/etc/hiawan/index.json",
    ]))
    .unwrap() else {
        panic!("ожидалась команда index");
    };
    assert_eq!(opts.seed, PathBuf::from("/keys/seed"));
    assert_eq!(opts.sig, PathBuf::from("/etc/hiawan/index.json.sig"));
    assert_eq!(opts.arch, ARCH);
    assert!(opts.timestamp.is_none());
    assert!(opts.min_ver.is_none());
    assert!(!opts.sign_files);
    assert!(opts.bundle_dir.is_none());

    let Command::Verify(opts) = parse_args(&argv(&[
        "verify",
        "--index",
        "/index.json",
        "--plugin-dir",
        "/plugins",
        "--arch",
        ARCH,
    ]))
    .unwrap() else {
        panic!("ожидалась команда verify");
    };
    assert_eq!(opts.sig, PathBuf::from("/index.json.sig"));
    assert_eq!(opts.arch, ARCH);
    assert!(opts.pubkey.is_none());
}

#[test]
fn parse_args_rejects_bad_flags_and_missing_values() {
    let cases: Vec<Vec<String>> = vec![
        argv(&[]),
        argv(&["nope"]),
        argv(&["pubkey", "--out", "/o"]),
        argv(&["keygen"]),
        argv(&["keygen", "--bad"]),
        argv(&["keygen", "--out-dir"]),
        argv(&["index"]),
        argv(&[
            "index",
            "--index",
            "/i",
            "--plugin-dir",
            "/p",
            "--arch",
            ARCH,
        ]),
        argv(&["index", "--seed", "/s"]),
        argv(&["index", "--seed", "/s", "--index", "/i", "--arch", ARCH]),
        argv(&[
            "index",
            "--seed",
            "/s",
            "--index",
            "/i",
            "--plugin-dir",
            "/p",
        ]),
        argv(&["index", "--seed", "/s", "--plugin-dir", "/p"]),
        argv(&[
            "index",
            "--seed",
            "/s",
            "--plugin-dir",
            "/p",
            "--arch",
            ARCH,
        ]),
        argv(&[
            "index",
            "--seed",
            "/s",
            "--plugin-dir",
            "/p",
            "--arch",
            ARCH,
            "--index",
            "/i",
            "--timestamp",
            "x",
        ]),
        argv(&[
            "index",
            "--seed",
            "/s",
            "--plugin-dir",
            "/p",
            "--arch",
            ARCH,
            "--index",
            "/i",
            "--oops",
        ]),
        argv(&[
            "index",
            "--seed",
            "/s",
            "--plugin-dir",
            "/p",
            "--arch",
            ARCH,
            "--index",
            "/i",
            "--sig",
        ]),
        argv(&["verify"]),
        argv(&["verify", "--index", "/i"]),
        argv(&["verify", "--index", "/i", "--plugin-dir", "/p"]),
        argv(&[
            "verify",
            "--index",
            "/i",
            "--plugin-dir",
            "/p",
            "--arch",
            ARCH,
            "--what",
        ]),
    ];
    for case in cases {
        let err = parse_args(&case).unwrap_err();
        assert!(err.to_string().contains("hiawan-sign"), "{err}");
    }
    assert!(parse_args(&argv(&["index", "--seed"])).is_err());
}

#[test]
fn helpers_generate_and_load_seed_safely() {
    let dir = tmpdir("seed");
    let seed = random_seed().unwrap();
    assert_ne!(seed, [0u8; 32]);
    assert!(default_timestamp() > 0);

    let path = seed_file(&dir);
    assert_eq!(load_seed(&path).unwrap(), SEED);
    let loose = dir.join("loose.seed");
    fs::write(&loose, "42".repeat(32)).unwrap();
    fs::set_permissions(&loose, fs::Permissions::from_mode(0o644)).unwrap();
    assert!(load_seed(&loose).is_err());
    fs::create_dir(dir.join("a-dir")).unwrap();
    assert!(load_seed(&dir.join("a-dir")).is_err());
    assert!(load_seed(&dir.join("missing")).is_err());
    fs::write(&loose, "wrong").unwrap();
    fs::set_permissions(&loose, fs::Permissions::from_mode(0o600)).unwrap();
    assert!(load_seed(&loose).is_err());
    fs::write(&loose, "42".repeat(31)).unwrap();
    assert_eq!(load_seed(&loose), Err(CliError::Sign(SignError::BadLength)));
    fs::write(&loose, [0xffu8; 64]).unwrap();
    fs::set_permissions(&loose, fs::Permissions::from_mode(0o600)).unwrap();
    assert!(matches!(load_seed(&loose), Err(CliError::Io(_))));
    let _ = fs::remove_dir_all(dir);
}

#[test]
fn keygen_never_prints_the_seed() {
    let dir = tmpdir("keygen");
    let out = dir.join("keys");
    let summary = run(&argv(&["keygen", "--out-dir", out.to_str().unwrap()])).unwrap();
    let seed_hex = fs::read_to_string(out.join(SEED_FILE)).unwrap();
    assert_eq!(seed_hex.len(), 64);
    assert!(!summary.contains(&seed_hex));
    assert!(summary.contains("KEY_ID="));
    assert!(summary.contains(PUB_FILE));
    let mode = fs::metadata(out.join(SEED_FILE))
        .unwrap()
        .permissions()
        .mode();
    assert_eq!(mode & 0o777, 0o600);
    assert!(!parse_args(&argv(&["keygen", "--out-dir", "/x", "--extra"])).is_ok());
    let blocker = dir.join("not-a-dir");
    fs::write(&blocker, "x").unwrap();
    assert!(matches!(
        run(&argv(&["keygen", "--out-dir", blocker.to_str().unwrap()])),
        Err(CliError::Io(_))
    ));
    let _ = fs::remove_dir_all(dir);
}

#[test]
fn pubkey_command_derives_public_key_without_printing_seed() {
    let dir = tmpdir("pubkey");
    let seed = seed_file(&dir);
    let out = dir.join("derived.pub");
    let summary = run(&argv(&[
        "pubkey",
        "--seed",
        seed.to_str().unwrap(),
        "--out",
        out.to_str().unwrap(),
    ]))
    .unwrap();
    let text = fs::read_to_string(&out).unwrap();
    let key = parse_pubkey_file(&text).unwrap();
    assert_eq!(key.key_id, signer::key_id_from_seed(&SEED));
    assert_eq!(text, fs::read_to_string(pub_file(&dir)).unwrap());
    assert!(!summary.contains(text.lines().nth(1).unwrap()));
    assert!(summary.contains("KEY_ID="));
    assert!(parse_args(&argv(&["pubkey", "--seed", "/s"])).is_err());
    let _ = fs::remove_dir_all(dir);
}

#[test]
fn index_is_signed_and_verification_accepts_only_untouched_files() {
    let dir = tmpdir("roundtrip");
    let seed = seed_file(&dir);
    let pubkey = pub_file(&dir);
    let plugins = plugin_dir(&dir);
    let summary = run(&index_args(&dir, &seed, &plugins, true)).unwrap();
    assert!(summary.contains("plugins=4"));
    assert!(summary.contains("signed_files=8"));
    let index_text = fs::read_to_string(dir.join("index.json")).unwrap();
    assert!(index_text.contains("plugin-awg.json"));
    let sig_text = fs::read_to_string(dir.join("index.json.sig")).unwrap();
    assert_eq!(
        parse_signature_file(&sig_text).unwrap().trusted_comment,
        "timestamp:1700000000 type:index min_ver:0.1.0 hashed"
    );
    assert!(fs::metadata(plugins.join("plugin-dnsd.minisig")).is_ok());

    let verify_args = || {
        argv(&[
            "verify",
            "--index",
            dir.join("index.json").to_str().unwrap(),
            "--plugin-dir",
            plugins.to_str().unwrap(),
            "--arch",
            ARCH,
            "--pubkey",
            pubkey.to_str().unwrap(),
        ])
    };
    assert!(run(&verify_args()).unwrap().contains("OK"));
    // Без внешнего pubkey подпись dev-ключа не доверена: отказ до загрузки.
    let without_pub = argv(&[
        "verify",
        "--index",
        dir.join("index.json").to_str().unwrap(),
        "--plugin-dir",
        plugins.to_str().unwrap(),
        "--arch",
        ARCH,
    ]);
    assert!(run(&without_pub).is_err());

    fs::write(plugins.join("plugin-dnsd"), "tampered").unwrap();
    assert!(run(&verify_args()).is_err());
    fs::write(plugins.join("plugin-dnsd"), "exe-dnsd").unwrap();
    fs::write(dir.join("index.json"), format!("{index_text} ")).unwrap();
    assert!(run(&verify_args()).is_err());
    let _ = fs::remove_dir_all(dir);
}

#[test]
fn index_emits_and_verifies_signed_hplugin_bundle() {
    let dir = tmpdir("bundle");
    let seed = seed_file(&dir);
    let pubkey = pub_file(&dir);
    let plugins = plugin_dir(&dir);
    let bundles = dir.join("bundles");
    fs::create_dir_all(&bundles).unwrap();
    fs::write(bundles.join("plugin-dnsd.hplugin"), gzip(b"packed plugin")).unwrap();

    let mut args = index_args(&dir, &seed, &plugins, true);
    args.push("--bundle-dir".to_string());
    args.push(bundles.to_string_lossy().into_owned());
    let summary = run(&args).unwrap();
    assert!(summary.contains("bundles=1"), "{summary}");
    assert!(summary.contains("signed_files=9"), "{summary}");
    assert!(plugins.join("plugin-dnsd.hplugin").is_file());
    assert!(plugins.join("plugin-dnsd.hplugin.minisig").is_file());

    let text = fs::read_to_string(dir.join("index.json")).unwrap();
    let index = crate::catalog::parse_index(&text).unwrap();
    let bundle = index.plugins["dnsd"].bundle.as_ref().unwrap();
    assert_eq!(bundle.path, "plugin-dnsd.hplugin");
    assert_eq!(bundle.sig.as_deref(), Some("plugin-dnsd.hplugin.minisig"));
    assert_eq!(
        bundle.sha256,
        crate::catalog::sha256_hex(&gzip(b"packed plugin"))
    );

    let verify_args = || {
        argv(&[
            "verify",
            "--index",
            dir.join("index.json").to_str().unwrap(),
            "--plugin-dir",
            plugins.to_str().unwrap(),
            "--arch",
            ARCH,
            "--pubkey",
            pubkey.to_str().unwrap(),
        ])
    };
    assert!(run(&verify_args()).unwrap().contains("OK"));
    fs::write(plugins.join("plugin-dnsd.hplugin"), gzip(b"tampered")).unwrap();
    assert!(run(&verify_args()).is_err());
    let _ = fs::remove_dir_all(dir);
}

#[test]
fn index_rejects_unknown_arch_and_missing_files() {
    let dir = tmpdir("bad-arch");
    let seed = seed_file(&dir);
    let plugins = plugin_dir(&dir);
    let mut args = index_args(&dir, &seed, &plugins, false);
    let pos = args.iter().position(|s| s == ARCH).unwrap();
    args[pos] = "unknown_arch".to_string();
    assert_eq!(
        run(&args),
        Err(CliError::BadArch("unknown_arch".to_string()))
    );

    fs::remove_file(plugins.join("plugin-fptn")).unwrap();
    assert!(matches!(
        run(&index_args(&dir, &seed, &plugins, false)),
        Err(CliError::Io(_))
    ));
    let _ = fs::remove_dir_all(dir);
}

#[test]
fn index_without_min_ver_uses_default_version() {
    let dir = tmpdir("default-version");
    let seed = seed_file(&dir);
    let plugins = plugin_dir(&dir);
    let mut args = index_args(&dir, &seed, &plugins, false);
    let pos = args.iter().position(|s| s == "--min-ver").unwrap();
    args.drain(pos..pos + 2);
    run(&args).unwrap();
    let text = fs::read_to_string(dir.join("index.json")).unwrap();
    assert!(text.contains(&format!("\"version\":\"{DEFAULT_VERSION}\"")));
    let _ = fs::remove_dir_all(dir);
}

#[test]
fn cli_errors_are_readable() {
    let errors = [
        CliError::Usage("тест".to_string()),
        CliError::Io("файл".to_string()),
        CliError::Sign(SignError::BadHex),
        CliError::Index(IndexError::Schema(9)),
        CliError::Verify(VerifyError::BadSignature),
        CliError::BadArch("x".to_string()),
    ];
    for e in errors {
        assert!(!e.to_string().is_empty());
        let boxed: Box<dyn std::error::Error> = Box::new(e);
        assert!(!boxed.to_string().is_empty());
    }
    let from_sign: CliError = SignError::BadHex.into();
    assert_eq!(from_sign, CliError::Sign(SignError::BadHex));
    let from_verify: CliError = VerifyError::BadSignature.into();
    assert_eq!(from_verify, CliError::Verify(VerifyError::BadSignature));
    assert!(usage().contains("keygen"));
}
