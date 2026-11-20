//! Гибридная верификация артефактов (§20 ТЗ), TOCTOU-safe.
//! Артефакт открывается **один раз**; все байты читаются в память из этого fd,
//! хеш и подпись проверяются по этому же буферу, и именно он возвращается
//! загрузчику. Ссылка на путь между проверкой и загрузкой не используется.
//! Для сторонних `.so` (вне основного пути §7) — хелпер `/proc/self/fd/<fd>`.

use crate::error::VerifyError;
use crate::keys::KeyPool;
use crate::minisig::{
    global_signature_message, parse_signature_file, parse_trusted_comment, ArtifactType,
    TrustedMeta, MAX_MINISIG_SIZE,
};
use blake2::{Blake2b512, Digest};
use ed25519_dalek::{Signature, Verifier, VerifyingKey};
use std::io::Read;
use std::string::String;
use std::vec::Vec;

pub const DAEMON_VERSION: &str = "0.1.0";

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VerifiedMetadata {
    pub bytes: Vec<u8>,
    pub key_id: [u8; 8],
    pub timestamp: u64,
    pub artifact_type: ArtifactType,
    pub min_ver: Option<String>,
    pub trusted_comment: String,
}

/// Blake2b-512 — ровно тот prehash, который использует minisign `"Ed"`.
pub fn blake2b_512(data: &[u8]) -> [u8; 64] {
    let mut h = Blake2b512::new();
    h.update(data);
    let out = h.finalize();
    let mut digest = [0u8; 64];
    digest.copy_from_slice(&out);
    digest
}

/// Читает весь артефакт из уже открытого fd (с позиции 0).
pub fn read_all_fd(fd: i32) -> Result<Vec<u8>, VerifyError> {
    if fd < 0 {
        return Err(VerifyError::BadFd);
    }
    if unsafe { libc::lseek(fd, 0, libc::SEEK_SET) } < 0 {
        return Err(VerifyError::Io("lseek artifact"));
    }
    let mut out = Vec::new();
    let mut chunk = [0u8; 8192];
    loop {
        let n = unsafe { libc::read(fd, chunk.as_mut_ptr() as *mut libc::c_void, chunk.len()) };
        if n < 0 {
            return Err(VerifyError::Io("read artifact"));
        }
        if n == 0 {
            break;
        }
        out.extend_from_slice(&chunk[..n as usize]);
    }
    if out.is_empty() {
        return Err(VerifyError::EmptyArtifact);
    }
    Ok(out)
}

/// Путь для `dlopen` через уже проверенный fd (не переоткрываем файл).
pub fn proc_fd_path(fd: i32) -> String {
    std::format!("/proc/self/fd/{}", fd)
}

fn semver_le(required: &str, current: &str) -> bool {
    let parse = |s: &str| -> Option<[u32; 3]> {
        let parts: Vec<&str> = s.split('.').collect();
        if parts.len() != 3 {
            return None;
        }
        Some([
            parts[0].parse().ok()?,
            parts[1].parse().ok()?,
            parts[2].parse().ok()?,
        ])
    };
    match (parse(required), parse(current)) {
        (Some(a), Some(b)) => a <= b,
        _ => false,
    }
}

impl KeyPool {
    /// Чистый API из ТЗ: `verify_artifact(fd, sig_path, expected_type, min_ts)`.
    pub fn verify_artifact(
        &self,
        artifact_fd: i32,
        sig_path: &str,
        expected_type: ArtifactType,
        min_timestamp: u64,
    ) -> Result<VerifiedMetadata, VerifyError> {
        let bytes = read_all_fd(artifact_fd)?;
        // §20: лимит проверяется по размеру файла ДО чтения в память и ДО
        // разбора строк/base64. Один fd на открытие+fstat+чтение: путь не
        // переоткрывается, сравнение в u64 безопасно и на 32-битных целях.
        let mut sig_file =
            std::fs::File::open(sig_path).map_err(|_| VerifyError::Io("read .minisig"))?;
        let sig_len = sig_file
            .metadata()
            .map_err(|_| VerifyError::Io("read .minisig"))?
            .len();
        if sig_len > MAX_MINISIG_SIZE as u64 {
            return Err(VerifyError::SignatureTooLarge(sig_len));
        }
        let mut sig_text = String::new();
        sig_file
            .read_to_string(&mut sig_text)
            .map_err(|_| VerifyError::Io("read .minisig"))?;
        let sig = parse_signature_file(&sig_text)?;
        let key = self
            .find(&sig.key_id)
            .ok_or(VerifyError::UnknownKeyId(sig.key_id))?;

        let vk = VerifyingKey::from_bytes(&key.pk).map_err(|_| VerifyError::InvalidPublicKey)?;
        let digest = blake2b_512(&bytes);
        vk.verify(&digest, &Signature::from_bytes(&sig.signature))
            .map_err(|_| VerifyError::BadSignature)?;

        let global_msg = global_signature_message(&sig.signature, &sig.trusted_comment);
        vk.verify(&global_msg, &Signature::from_bytes(&sig.global_signature))
            .map_err(|_| VerifyError::BadGlobalSignature)?;

        let meta: TrustedMeta = parse_trusted_comment(&sig.trusted_comment)?;
        if meta.artifact_type != expected_type {
            return Err(VerifyError::TypeMismatch {
                expected: expected_type.as_str(),
                found: meta.artifact_type.as_str(),
            });
        }
        if meta.timestamp < min_timestamp {
            return Err(VerifyError::Rollback {
                timestamp: meta.timestamp,
                min: min_timestamp,
            });
        }
        if let Some(v) = &meta.min_ver {
            if !semver_le(v, DAEMON_VERSION) {
                return Err(VerifyError::UnsupportedMinVersion(v.clone()));
            }
        }
        Ok(VerifiedMetadata {
            bytes,
            key_id: sig.key_id,
            timestamp: meta.timestamp,
            artifact_type: meta.artifact_type,
            min_ver: meta.min_ver,
            trusted_comment: sig.trusted_comment,
        })
    }
}

/// Production-путь: только вшитые ключи. Для Dev/Custom используйте
/// `KeyPool::with_extra_pubkey(...)` и его метод `verify_artifact`.
pub fn verify_artifact(
    artifact_fd: i32,
    sig_path: &str,
    expected_type: ArtifactType,
    min_timestamp: u64,
) -> Result<VerifiedMetadata, VerifyError> {
    KeyPool::production()?.verify_artifact(artifact_fd, sig_path, expected_type, min_timestamp)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::keys::{KEY_ID_BACKUP, KEY_ID_PRIMARY};
    use base64::engine::general_purpose::STANDARD;
    use base64::Engine;
    use ed25519_dalek::{Signer, SigningKey};
    use std::fs;
    use std::os::fd::AsRawFd;
    use std::string::ToString;

    const PRIMARY_SEED: [u8; 32] = [
        0x24, 0x6e, 0x58, 0x49, 0xf0, 0xb9, 0xdd, 0xa3, 0x67, 0xb9, 0xf4, 0x90, 0x88, 0x76, 0x1c,
        0x8c, 0x2e, 0xe3, 0xd1, 0xc2, 0xdb, 0xc1, 0xaa, 0x1d, 0x5b, 0x64, 0xce, 0x3b, 0xf2, 0x48,
        0xc8, 0xe9,
    ];
    const BACKUP_SEED: [u8; 32] = [
        0x94, 0xe7, 0x9d, 0x20, 0x40, 0xd9, 0x0f, 0x44, 0x8d, 0x09, 0x77, 0x41, 0xba, 0x83, 0x30,
        0x5d, 0xa3, 0x50, 0x4b, 0xfb, 0xd2, 0xd4, 0x8d, 0xa2, 0xdc, 0x21, 0xe3, 0x40, 0xa9, 0xf9,
        0x7f, 0xc9,
    ];

    fn dir() -> std::path::PathBuf {
        let d = std::env::temp_dir().join("hiawan-verify-tests");
        fs::create_dir_all(&d).unwrap();
        d
    }

    fn make_minisig(msg: &[u8], seed: &[u8; 32], kid: [u8; 8], comment: &str) -> String {
        let sk = SigningKey::from_bytes(seed);
        let digest = blake2b_512(msg);
        let sig = sk.sign(&digest).to_bytes();
        let mut raw = Vec::new();
        raw.extend_from_slice(b"Ed");
        raw.extend_from_slice(&kid);
        raw.extend_from_slice(&sig);
        let global = sk.sign(&global_signature_message(&sig, comment)).to_bytes();
        format!(
            "untrusted comment: test\n{}\ntrusted comment: {}\n{}\n",
            STANDARD.encode(&raw),
            comment,
            STANDARD.encode(global)
        )
    }

    fn write_pair(name: &str, msg: &[u8], sig: &str) -> (String, i32, std::fs::File) {
        let d = dir();
        let sig_path = d.join(format!("{name}.minisig"));
        fs::write(&sig_path, sig).unwrap();
        let art_path = d.join(format!("{name}.bin"));
        fs::write(&art_path, msg).unwrap();
        let f = fs::File::open(&art_path).unwrap();
        let fd = f.as_raw_fd();
        (sig_path.to_string_lossy().into_owned(), fd, f)
    }

    const COMMENT: &str = "timestamp:1700000000 type:plugin min_ver:0.1.0 file:plugin.bin hashed";

    #[test]
    fn blake2b_is_64_bytes_and_deterministic() {
        let a = blake2b_512(b"abc");
        let b = blake2b_512(b"abc");
        assert_eq!(a, b);
        assert_ne!(a, blake2b_512(b"abd"));
        assert_eq!(a.len(), 64);
    }

    #[test]
    fn semver_le_works() {
        assert!(semver_le("0.1.0", "0.1.0"));
        assert!(semver_le("0.0.9", DAEMON_VERSION));
        assert!(!semver_le("0.2.0", DAEMON_VERSION));
        assert!(!semver_le("bogus", DAEMON_VERSION));
        assert_eq!(DAEMON_VERSION, "0.1.0");
    }

    #[test]
    fn proc_fd_path_format() {
        assert_eq!(proc_fd_path(7), "/proc/self/fd/7");
    }

    #[test]
    fn read_all_fd_reads_from_start_and_rejects_bad_fd() {
        let (_, fd, _f) = write_pair(
            "read",
            b"payload",
            make_minisig(b"payload", &PRIMARY_SEED, KEY_ID_PRIMARY, COMMENT).as_str(),
        );
        assert_eq!(read_all_fd(fd).unwrap(), b"payload");
        assert_eq!(read_all_fd(-1), Err(VerifyError::BadFd));
        let empty = dir().join("empty.bin");
        fs::write(&empty, b"").unwrap();
        let f = fs::File::open(&empty).unwrap();
        assert_eq!(read_all_fd(f.as_raw_fd()), Err(VerifyError::EmptyArtifact));
    }

    #[test]
    fn primary_key_success() {
        let msg = b"plugin-bytes";
        let (sig, fd, _f) = write_pair(
            "primary",
            msg,
            &make_minisig(msg, &PRIMARY_SEED, KEY_ID_PRIMARY, COMMENT),
        );
        let m = verify_artifact(fd, &sig, ArtifactType::Plugin, 1_600_000_000).unwrap();
        assert_eq!(m.bytes, msg);
        assert_eq!(m.key_id, KEY_ID_PRIMARY);
        assert_eq!(m.timestamp, 1_700_000_000);
        assert_eq!(m.artifact_type, ArtifactType::Plugin);
        assert_eq!(m.min_ver.as_deref(), Some("0.1.0"));
    }

    #[test]
    fn backup_key_success() {
        let msg = b"rules-bytes";
        let comment = "timestamp:1700000001 type:rules min_ver:0.0.1";
        let (sig, fd, _f) = write_pair(
            "backup",
            msg,
            &make_minisig(msg, &BACKUP_SEED, KEY_ID_BACKUP, comment),
        );
        let m = KeyPool::production()
            .unwrap()
            .verify_artifact(fd, &sig, ArtifactType::Rules, 0)
            .unwrap();
        assert_eq!(m.key_id, KEY_ID_BACKUP);
        assert_eq!(m.artifact_type, ArtifactType::Rules);
    }

    #[test]
    fn unknown_key_id_rejected() {
        let msg = b"x";
        let (sig, fd, _f) = write_pair(
            "unknown",
            msg,
            &make_minisig(msg, &PRIMARY_SEED, [9; 8], COMMENT),
        );
        assert_eq!(
            verify_artifact(fd, &sig, ArtifactType::Plugin, 0),
            Err(VerifyError::UnknownKeyId([9; 8]))
        );
    }

    #[test]
    fn one_byte_change_in_artifact_breaks_signature() {
        let msg = b"plugin-bytes";
        let (sig, _fd, _f) = write_pair(
            "tamper",
            msg,
            &make_minisig(msg, &PRIMARY_SEED, KEY_ID_PRIMARY, COMMENT),
        );
        let bad = dir().join("tamper2.bin");
        fs::write(&bad, b"plugin-bytesX").unwrap();
        let f = fs::File::open(&bad).unwrap();
        assert_eq!(
            verify_artifact(f.as_raw_fd(), &sig, ArtifactType::Plugin, 0),
            Err(VerifyError::BadSignature)
        );
    }

    #[test]
    fn broken_signature_bytes_rejected() {
        let msg = b"plugin-bytes";
        let good = make_minisig(msg, &PRIMARY_SEED, KEY_ID_PRIMARY, COMMENT);
        let mut lines: Vec<String> = good.lines().map(|s| s.to_string()).collect();
        let mut raw = STANDARD.decode(&lines[1]).unwrap();
        raw[20] ^= 1;
        lines[1] = STANDARD.encode(&raw);
        let sig = format!("{}\n", lines.join("\n"));
        let (path, fd, _f) = write_pair("brokensig", msg, &sig);
        assert_eq!(
            verify_artifact(fd, &path, ArtifactType::Plugin, 0),
            Err(VerifyError::BadSignature)
        );
    }

    #[test]
    fn trusted_comment_change_breaks_global_signature() {
        let msg = b"plugin-bytes";
        let good = make_minisig(msg, &PRIMARY_SEED, KEY_ID_PRIMARY, COMMENT);
        let tampered = good.replace("hashed", "hashed ");
        let (sig, fd, _f) = write_pair("comment", msg, &tampered);
        assert_eq!(
            verify_artifact(fd, &sig, ArtifactType::Plugin, 0),
            Err(VerifyError::BadGlobalSignature)
        );
    }

    #[test]
    fn type_confusion_rules_as_plugin_rejected() {
        let msg = b"rules-bytes";
        let comment = "timestamp:1700000000 type:rules";
        let (sig, fd, _f) = write_pair(
            "confusion",
            msg,
            &make_minisig(msg, &PRIMARY_SEED, KEY_ID_PRIMARY, comment),
        );
        assert_eq!(
            verify_artifact(fd, &sig, ArtifactType::Plugin, 0),
            Err(VerifyError::TypeMismatch {
                expected: "plugin",
                found: "rules"
            })
        );
    }

    #[test]
    fn rollback_and_min_version_rejected() {
        let msg = b"plugin-bytes";
        let (sig, fd, _f) = write_pair(
            "rollback",
            msg,
            &make_minisig(msg, &PRIMARY_SEED, KEY_ID_PRIMARY, COMMENT),
        );
        assert!(matches!(
            verify_artifact(fd, &sig, ArtifactType::Plugin, 1_800_000_000),
            Err(VerifyError::Rollback { .. })
        ));
        let comment = "timestamp:1700000000 type:plugin min_ver:9.9.9";
        let (sig2, fd2, _f2) = write_pair(
            "minver",
            msg,
            &make_minisig(msg, &PRIMARY_SEED, KEY_ID_PRIMARY, comment),
        );
        assert!(matches!(
            verify_artifact(fd2, &sig2, ArtifactType::Plugin, 0),
            Err(VerifyError::UnsupportedMinVersion(_))
        ));
    }

    #[test]
    fn missing_sig_file_and_bad_fd_are_errors() {
        assert_eq!(
            verify_artifact(-1, "/no/such.sig", ArtifactType::Plugin, 0),
            Err(VerifyError::BadFd)
        );
        let (_, fd, _f) = write_pair("nosig", b"x", "x");
        assert_eq!(
            verify_artifact(fd, "/no/such.sig", ArtifactType::Plugin, 0),
            Err(VerifyError::Io("read .minisig"))
        );
    }

    #[test]
    fn oversized_sig_file_is_rejected_before_reading() {
        let msg = b"plugin-bytes";
        let good = make_minisig(msg, &PRIMARY_SEED, KEY_ID_PRIMARY, COMMENT);
        let mut oversized = good.clone();
        oversized.push_str(&"x".repeat(MAX_MINISIG_SIZE));
        let (sig, fd, _f) = write_pair("oversized", msg, &oversized);
        assert!(matches!(
            verify_artifact(fd, &sig, ArtifactType::Plugin, 0),
            Err(VerifyError::SignatureTooLarge(_))
        ));

        // Ровно на лимите подпись всё ещё проходит полную верификацию:
        // лишние пустые строки после 4-й парсером игнорируются.
        let mut at_limit = good.clone();
        at_limit.push_str(&"\n".repeat(MAX_MINISIG_SIZE - good.len()));
        assert_eq!(at_limit.len(), MAX_MINISIG_SIZE);
        let (sig2, fd2, _f2) = write_pair("atlimit", msg, &at_limit);
        assert!(verify_artifact(fd2, &sig2, ArtifactType::Plugin, 0).is_ok());
    }

    #[test]
    fn extra_key_pool_with_warning_verifies() {
        let msg = b"dev-plugin";
        let comment = "timestamp:1700000002 type:plugin";
        let sig_text = make_minisig(msg, &BACKUP_SEED, KEY_ID_BACKUP, comment);
        // Третий («dev») ключ отсутствует в production-пуле: проверяем, что
        // гибридная схема действительно расширяет доверие.
        let dev_seed = [7u8; 32];
        let dev_kid = [0xAA; 8];
        let dev_pk = SigningKey::from_bytes(&dev_seed).verifying_key().to_bytes();
        let dev_key = crate::keys::PubKey {
            algorithm: *b"Ed",
            key_id: dev_kid,
            pk: dev_pk,
        };
        let pool = KeyPool::with_extra_key(dev_key);
        assert!(pool.warning().unwrap().contains("WARN"));
        assert_eq!(pool.keys().len(), 3);
        let dev_sig = make_minisig(msg, &dev_seed, dev_kid, comment);
        let (sig, fd, _f) = write_pair("dev", msg, &dev_sig);
        assert!(pool
            .verify_artifact(fd, &sig, ArtifactType::Plugin, 0)
            .is_ok());
        // Production-пул тот же файл обязан отвергнуть.
        assert_eq!(
            KeyPool::production()
                .unwrap()
                .verify_artifact(fd, &sig, ArtifactType::Plugin, 0),
            Err(VerifyError::UnknownKeyId(dev_kid))
        );
        let _ = sig_text;
        let _ = crate::keys::EXTRA_KEY_WARNING;
    }
}
