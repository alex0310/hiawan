//! Тесты офлайн-подписчика (без секретов репозитория: ключ создаётся в тесте).

use super::*;
use crate::keys::{parse_pubkey_file, KeyPool, PubKey};
use crate::minisig::parse_signature_file;
use crate::verifier::verify_artifact;
use ed25519_dalek::SigningKey;
use std::fs;
use std::os::fd::AsRawFd;
use std::path::PathBuf;
use std::time::{SystemTime, UNIX_EPOCH};

const SEED: [u8; 32] = [0x31; 32];
const KEY_ID: [u8; 8] = [0x77; 8];

fn tmpdir(tag: &str) -> PathBuf {
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    let dir = std::env::temp_dir().join(format!("hiawan-signer-{tag}-{nanos}"));
    fs::create_dir_all(&dir).unwrap();
    dir
}

#[test]
fn decode_seed_and_key_id_are_strict() {
    let seed_hex = "31".repeat(32);
    assert_eq!(decode_seed(&seed_hex).unwrap(), SEED);
    assert_eq!(decode_seed(&format!(" {seed_hex}\n")).unwrap(), SEED);
    assert_eq!(decode_key_id(&"77".repeat(8)).unwrap(), KEY_ID);
    assert_eq!(decode_seed(&"31".repeat(31)), Err(SignError::BadLength));
    assert_eq!(decode_key_id(&"xx".repeat(8)), Err(SignError::BadHex));
    assert_eq!(decode_key_id(&"77".repeat(7)), Err(SignError::BadLength));
    assert_eq!(SEED_HEX_LEN, 64);
    assert_eq!(KEY_ID_HEX_LEN, 16);
}

#[test]
fn public_key_file_is_parseable_as_minisign_pub() {
    let text = public_key_file(&SEED, &KEY_ID);
    let key = parse_pubkey_file(&text).unwrap();
    assert_eq!(key.key_id, KEY_ID);
    assert_eq!(
        key.pk,
        SigningKey::from_bytes(&SEED).verifying_key().to_bytes()
    );
}

#[test]
fn sign_bytes_is_deterministic_and_verifies_as_index() {
    let payload = b"{\"schema\":1,\"plugins\":{}}";
    let a = sign_bytes(
        &SEED,
        &KEY_ID,
        payload,
        ArtifactType::Index,
        1_700_000_000,
        Some("0.1.0"),
    )
    .unwrap();
    let b = sign_bytes(
        &SEED,
        &KEY_ID,
        payload,
        ArtifactType::Index,
        1_700_000_000,
        Some("0.1.0"),
    )
    .unwrap();
    assert_eq!(a, b);

    let parsed = parse_signature_file(&a).unwrap();
    assert_eq!(parsed.key_id, KEY_ID);
    assert!(parsed.trusted_comment.contains("type:index"));
    assert!(parsed.trusted_comment.contains("min_ver:0.1.0"));

    let dir = tmpdir("verify");
    let artifact = dir.join("index.json");
    let sig = dir.join("index.json.sig");
    fs::write(&artifact, payload).unwrap();
    fs::write(&sig, &a).unwrap();
    let file = fs::File::open(&artifact).unwrap();
    let pk = SigningKey::from_bytes(&SEED).verifying_key().to_bytes();
    let pool = KeyPool::with_extra_key(PubKey {
        algorithm: *b"Ed",
        key_id: KEY_ID,
        pk,
    });
    let meta = pool
        .verify_artifact(
            file.as_raw_fd(),
            &sig.to_string_lossy(),
            ArtifactType::Index,
            0,
        )
        .unwrap();
    assert_eq!(meta.timestamp, 1_700_000_000);
    assert_eq!(meta.bytes, payload);
    assert_eq!(
        pool.verify_artifact(
            file.as_raw_fd(),
            &sig.to_string_lossy(),
            ArtifactType::Plugin,
            0
        ),
        Err(crate::error::VerifyError::TypeMismatch {
            expected: "plugin",
            found: "index"
        })
    );
    let _ = verify_artifact(
        file.as_raw_fd(),
        &sig.to_string_lossy(),
        ArtifactType::Index,
        0,
    );
    let _ = fs::remove_dir_all(dir);
}

#[test]
fn sign_bytes_rejects_invalid_min_ver() {
    assert_eq!(
        sign_bytes(&SEED, &KEY_ID, b"x", ArtifactType::Index, 1, Some("1.0")),
        Err(SignError::BadVersion)
    );
    assert!(sign_bytes(&SEED, &KEY_ID, b"x", ArtifactType::Index, 1, None).is_ok());
}

#[test]
fn sign_error_messages_are_readable() {
    for e in [
        SignError::BadHex,
        SignError::BadLength,
        SignError::BadVersion,
    ] {
        assert!(!e.to_string().is_empty());
    }
    let object: Box<dyn std::error::Error> = Box::new(SignError::BadHex);
    assert!(object.to_string().contains("hex"));
}
