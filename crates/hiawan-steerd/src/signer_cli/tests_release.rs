//! Тесты подписи SHA256SUMS ключом релиза (вынесены по лимиту 500 строк).

use super::*;
use crate::keys::parse_pubkey_file;
use crate::minisig::parse_signature_file;
use crate::signer::public_key_file;
use std::os::unix::fs::PermissionsExt;

const SEED: [u8; 32] = [0x42; 32];

fn argv(items: &[&str]) -> Vec<String> {
    items.iter().map(|s| (*s).to_string()).collect()
}

fn tmpdir(tag: &str) -> PathBuf {
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    let dir = std::env::temp_dir().join(format!("hiawan-sign-release-{tag}-{nanos}"));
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

#[test]
fn release_command_signs_sha256sums() {
    let dir = tmpdir("release");
    let seed = seed_file(&dir);
    let a = dir.join("a.apk");
    let b = dir.join("b.ipk");
    fs::write(&a, b"apk-bytes").unwrap();
    fs::write(&b, b"ipk-bytes").unwrap();
    let sums = dir.join("SHA256SUMS");
    let pubkey = dir.join("release.pub");
    let args = argv(&[
        "release",
        "--seed",
        seed.to_str().unwrap(),
        "--sums",
        sums.to_str().unwrap(),
        "--file",
        a.to_str().unwrap(),
        "--file",
        b.to_str().unwrap(),
        "--timestamp",
        "1700000000",
        "--pubkey",
        pubkey.to_str().unwrap(),
    ]);
    let Command::Release(opts) = super::release::parse(&args).unwrap().unwrap() else {
        panic!("expected release command")
    };
    let out = super::release::build_release(&opts).unwrap();
    assert!(out.contains("SHA256SUMS"));
    let body = fs::read_to_string(&sums).unwrap();
    assert_eq!(body.lines().count(), 2);
    assert!(body.contains("  a.apk"));
    let sig = fs::read_to_string(dir.join("SHA256SUMS.minisig")).unwrap();
    let parsed = parse_signature_file(&sig).unwrap();
    assert!(parsed.trusted_comment.contains("type:release"));
    assert_eq!(
        parse_pubkey_file(&fs::read_to_string(&pubkey).unwrap())
            .unwrap()
            .algorithm,
        *b"Ed"
    );
    let verify_args = argv(&[
        "verify-release",
        "--sums",
        sums.to_str().unwrap(),
        "--pubkey",
        pubkey.to_str().unwrap(),
    ]);
    let Command::VerifyRelease(vopts) = super::release::parse(&verify_args).unwrap().unwrap()
    else {
        panic!("expected verify-release")
    };
    assert!(super::release::verify_release(&vopts)
        .unwrap()
        .contains("OK"));
    // Ошибки парсера тоже покрыты.
    assert!(parse_args(&argv(&["release", "--seed", "x", "--sums", "y"])).is_err());
    assert!(parse_args(&argv(&[
        "release", "--seed", "x", "--sums", "y", "--file", "z", "--oops"
    ]))
    .is_err());
    assert!(parse_args(&argv(&[
        "release",
        "--seed",
        "x",
        "--sums",
        "y",
        "--file",
        "z",
        "--timestamp",
        "bad"
    ]))
    .is_err());
    let mut bad = argv(&["release", "--seed", "x", "--sums", "y", "--file", "z"]);
    bad.push("--pubkey".into());
    assert!(parse_args(&bad).is_err());
    assert!(parse_args(&argv(&["verify-release", "--sums", "x"])).is_err());
    assert!(parse_args(&argv(&["verify-release", "--pubkey", "y"])).is_err());
    assert!(parse_args(&argv(&["release", "--sums", "y", "--file", "z"])).is_err());
    assert!(parse_args(&argv(&["release", "--seed", "x", "--file", "z"])).is_err());
    assert!(parse_args(&argv(&[
        "verify-release",
        "--sums",
        "x",
        "--pubkey",
        "y",
        "--oops"
    ]))
    .is_err());
    let _ = fs::remove_dir_all(dir);
}

#[test]
fn release_error_paths_are_covered() {
    let dir = tmpdir("release-errors");
    let seed = seed_file(&dir);
    let payload = dir.join("payload");
    fs::write(&payload, b"x").unwrap();
    let sums = dir.join("S");
    let bad_file = ReleaseOptions {
        seed: seed.clone(),
        sums: sums.clone(),
        files: vec![PathBuf::from("/")],
        timestamp: Some(1),
        pubkey: None,
    };
    assert!(super::release::build_release(&bad_file).is_err());
    let missing_seed = ReleaseOptions {
        seed: dir.join("no-seed"),
        sums,
        files: vec![payload],
        timestamp: None,
        pubkey: None,
    };
    assert!(super::release::build_release(&missing_seed).is_err());
    let valid_pub = dir.join("valid.pub");
    fs::write(
        &valid_pub,
        public_key_file(&SEED, &signer::key_id_from_seed(&SEED)),
    )
    .unwrap();
    let no_sums = VerifyReleaseOptions {
        sums: dir.join("no-such-sums"),
        sig: dir.join("no-such.sig"),
        pubkey: valid_pub,
    };
    assert!(super::release::verify_release(&no_sums).is_err());
    let _ = fs::remove_dir_all(dir);
}
