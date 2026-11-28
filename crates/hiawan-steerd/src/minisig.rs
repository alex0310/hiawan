//! Строгий парсер формата `.minisign` (§20 ТЗ). 4 строки:
//! `untrusted comment`, `base64(alg|key_id|sig)`, `trusted comment`,
//! `base64(global_sig)`. Поддерживается prehashed `"Ed"` (Blake2b-512).
//! Legacy `"ED"` (pure Ed25519) отвергается явно.

use crate::error::VerifyError;
use alloc::string::{String, ToString};
use alloc::vec::Vec;
use base64::engine::general_purpose::STANDARD;
use base64::Engine;

pub const ALG_ED: [u8; 2] = *b"Ed";
pub const ALG_ED_LEGACY: [u8; 2] = *b"ED";
pub const TRUSTED_COMMENT_PREFIX: &str = "trusted comment: ";

/// Жёсткий лимит на размер `.minisig` (§20 ТЗ, решение заказчика).
/// Типичная подпись с trusted comment — 250–500 байт; 2048 — верхняя граница
/// заданного диапазона 1–2 КБ и ≈4× запас на будущие поля комментария.
/// Проверяется по `input.len()` **до** `lines()` и **до** base64-декодирования:
/// переполненный/мусорный файл не должен тратить CPU и память на разбор.
/// Считается в байтах (`str::len()`), а не в символах, в т.ч. на 32-битных целях.
pub const MAX_MINISIG_SIZE: usize = 2048;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ArtifactType {
    Plugin,
    Rules,
    Manifest,
    /// Подписанный каталог плагинов `index.json` (§8 ТЗ).
    Index,
    /// Подписанный `.hplugin`-бандл (gzip), ключ артефактов.
    Hplugin,
    /// Подпись `SHA256SUMS` релиза, ключ релиза (только CI/установщик).
    Release,
}

impl ArtifactType {
    pub fn parse(s: &str) -> Option<ArtifactType> {
        match s {
            "plugin" => Some(ArtifactType::Plugin),
            "rules" => Some(ArtifactType::Rules),
            "manifest" => Some(ArtifactType::Manifest),
            "index" => Some(ArtifactType::Index),
            "hplugin" => Some(ArtifactType::Hplugin),
            "release" => Some(ArtifactType::Release),
            _ => None,
        }
    }
    pub fn as_str(&self) -> &'static str {
        match self {
            ArtifactType::Plugin => "plugin",
            ArtifactType::Rules => "rules",
            ArtifactType::Manifest => "manifest",
            ArtifactType::Index => "index",
            ArtifactType::Hplugin => "hplugin",
            ArtifactType::Release => "release",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SignatureFile {
    pub algorithm: [u8; 2],
    pub key_id: [u8; 8],
    pub signature: [u8; 64],
    pub trusted_comment: String,
    pub global_signature: [u8; 64],
}

fn b64_exact(s: &str, expected: usize) -> Result<Vec<u8>, VerifyError> {
    let raw = STANDARD
        .decode(s.trim())
        .map_err(|_| VerifyError::InvalidBase64)?;
    if raw.len() != expected {
        return Err(VerifyError::MalformedSignatureFile);
    }
    Ok(raw)
}

pub fn parse_signature_file(text: &str) -> Result<SignatureFile, VerifyError> {
    // §20: самый первый барьер. Ни `lines()`, ни base64, ни аллокаций до него.
    if text.len() > MAX_MINISIG_SIZE {
        return Err(VerifyError::SignatureTooLarge(text.len() as u64));
    }
    // Нужны только первые 4 строки; `lines().collect::<Vec<_>>()` аллоцировал бы
    // Vec на КАЖДУЮ строку файла (на больших/мусорных входах — десятки КБ).
    // Итератор даёт тот же контракт без промежуточной аллокации.
    let mut lines = text.lines();
    let untrusted = lines.next().ok_or(VerifyError::MalformedSignatureFile)?;
    let sig_line = lines.next().ok_or(VerifyError::MalformedSignatureFile)?;
    let comment_line = lines.next().ok_or(VerifyError::MalformedSignatureFile)?;
    let global_line = lines.next().ok_or(VerifyError::MalformedSignatureFile)?;
    if !untrusted.starts_with("untrusted comment:") {
        return Err(VerifyError::MalformedSignatureFile);
    }
    let raw = b64_exact(sig_line, 74)?;
    let algorithm = [raw[0], raw[1]];
    if algorithm != ALG_ED {
        return Err(VerifyError::UnsupportedAlgorithm(algorithm));
    }
    let mut key_id = [0u8; 8];
    key_id.copy_from_slice(&raw[2..10]);
    let mut signature = [0u8; 64];
    signature.copy_from_slice(&raw[10..74]);

    if !comment_line.starts_with(TRUSTED_COMMENT_PREFIX) {
        return Err(VerifyError::MalformedSignatureFile);
    }
    // minisign подписывает комментарий БЕЗ префикса и без перевода строки.
    let trusted_comment = comment_line[TRUSTED_COMMENT_PREFIX.len()..]
        .trim_end_matches(['\r', '\n'])
        .to_string();
    if trusted_comment.is_empty() {
        return Err(VerifyError::MalformedSignatureFile);
    }
    let g = b64_exact(global_line, 64)?;
    let mut global_signature = [0u8; 64];
    global_signature.copy_from_slice(&g);
    Ok(SignatureFile {
        algorithm,
        key_id,
        signature,
        trusted_comment,
        global_signature,
    })
}

/// `signature(64) || trusted_comment` — ровно то, что подписывает minisign
/// (подтверждено по src/minisign.c: sig_and_trusted_comment).
pub fn global_signature_message(signature: &[u8; 64], trusted_comment: &str) -> Vec<u8> {
    let mut msg = Vec::with_capacity(64 + trusted_comment.len());
    msg.extend_from_slice(signature);
    msg.extend_from_slice(trusted_comment.as_bytes());
    msg
}

/// Поля trusted comment для защиты от rollback и type confusion.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TrustedMeta {
    pub timestamp: u64,
    pub artifact_type: ArtifactType,
    pub min_ver: Option<String>,
    pub file: Option<String>,
    pub hashed: bool,
}

fn valid_semver(s: &str) -> bool {
    let parts: Vec<&str> = s.split('.').collect();
    parts.len() == 3
        && parts
            .iter()
            .all(|p| !p.is_empty() && p.parse::<u32>().is_ok())
}

pub fn parse_trusted_comment(comment: &str) -> Result<TrustedMeta, VerifyError> {
    let mut timestamp = None;
    let mut artifact_type = None;
    let mut min_ver = None;
    let mut file = None;
    let mut hashed = false;
    for token in comment.split_whitespace() {
        if token == "hashed" {
            hashed = true;
            continue;
        }
        let (key, value) = token
            .split_once(':')
            .ok_or_else(|| VerifyError::MalformedTrustedComment(token.to_string()))?;
        if value.is_empty() {
            return Err(VerifyError::MalformedTrustedComment(token.to_string()));
        }
        match key {
            "timestamp" => {
                timestamp = Some(
                    value
                        .parse::<u64>()
                        .map_err(|_| VerifyError::MalformedTrustedComment(token.to_string()))?,
                );
            }
            "type" => {
                artifact_type = Some(
                    ArtifactType::parse(value)
                        .ok_or_else(|| VerifyError::MalformedTrustedComment(token.to_string()))?,
                );
            }
            "min_ver" => {
                if !valid_semver(value) {
                    return Err(VerifyError::MalformedTrustedComment(token.to_string()));
                }
                min_ver = Some(value.to_string());
            }
            "file" => file = Some(value.to_string()),
            _ => return Err(VerifyError::MalformedTrustedComment(token.to_string())),
        }
    }
    let timestamp = timestamp
        .ok_or_else(|| VerifyError::MalformedTrustedComment("нет timestamp".to_string()))?;
    let artifact_type = artifact_type
        .ok_or_else(|| VerifyError::MalformedTrustedComment("нет type".to_string()))?;
    Ok(TrustedMeta {
        timestamp,
        artifact_type,
        min_ver,
        file,
        hashed,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn good_file(comment: &str) -> String {
        let mut raw = Vec::new();
        raw.extend_from_slice(b"Ed");
        raw.extend_from_slice(&[1u8; 8]);
        raw.extend_from_slice(&[7u8; 64]);
        format!(
            "untrusted comment: test\n{}\ntrusted comment: {}\n{}\n",
            STANDARD.encode(&raw),
            comment,
            STANDARD.encode([9u8; 64])
        )
    }

    #[test]
    fn artifact_type_parse_and_str() {
        assert_eq!(ArtifactType::parse("plugin"), Some(ArtifactType::Plugin));
        assert_eq!(ArtifactType::parse("rules"), Some(ArtifactType::Rules));
        assert_eq!(
            ArtifactType::parse("manifest"),
            Some(ArtifactType::Manifest)
        );
        assert_eq!(ArtifactType::parse("index"), Some(ArtifactType::Index));
        assert_eq!(ArtifactType::parse("hplugin"), Some(ArtifactType::Hplugin));
        assert_eq!(ArtifactType::parse("release"), Some(ArtifactType::Release));
        assert_eq!(ArtifactType::parse("other"), None);
        assert_eq!(ArtifactType::Plugin.as_str(), "plugin");
        assert_eq!(ArtifactType::Rules.as_str(), "rules");
        assert_eq!(ArtifactType::Manifest.as_str(), "manifest");
        assert_eq!(ArtifactType::Index.as_str(), "index");
        assert_eq!(ArtifactType::Hplugin.as_str(), "hplugin");
        assert_eq!(ArtifactType::Release.as_str(), "release");
    }

    #[test]
    fn parses_four_line_signature() {
        let s = parse_signature_file(&good_file("timestamp:1700000000 type:plugin")).unwrap();
        assert_eq!(s.algorithm, ALG_ED);
        assert_eq!(s.key_id, [1u8; 8]);
        assert_eq!(s.signature, [7u8; 64]);
        assert_eq!(s.trusted_comment, "timestamp:1700000000 type:plugin");
        assert_eq!(s.global_signature, [9u8; 64]);
    }

    #[test]
    fn oversized_input_is_rejected_before_any_parsing() {
        let good = good_file("timestamp:1 type:plugin");
        assert_eq!(MAX_MINISIG_SIZE, 2048);
        assert!(
            good.len() < MAX_MINISIG_SIZE,
            "типичная подпись 250–500 Б должна быть далеко ниже лимита"
        );

        // Ровно на границе — принимается (дополнительные строки игнорируются).
        let mut at_limit = good.clone();
        at_limit.push_str(&"\n".repeat(MAX_MINISIG_SIZE - good.len()));
        assert_eq!(at_limit.len(), MAX_MINISIG_SIZE);
        assert!(parse_signature_file(&at_limit).is_ok());

        // +1 байт — отказ до разбора строк и до base64.
        at_limit.push('x');
        assert_eq!(at_limit.len(), MAX_MINISIG_SIZE + 1);
        assert_eq!(
            parse_signature_file(&at_limit),
            Err(VerifyError::SignatureTooLarge(
                (MAX_MINISIG_SIZE + 1) as u64
            ))
        );

        // Мусорный base64 в переполненном входе НЕ должен декодироваться:
        // иначе была бы InvalidBase64 / MalformedSignatureFile.
        let garbage = "!".repeat(MAX_MINISIG_SIZE + 1);
        assert_eq!(
            parse_signature_file(&garbage),
            Err(VerifyError::SignatureTooLarge(
                (MAX_MINISIG_SIZE + 1) as u64
            ))
        );

        // Очень большой вход (1 МБ) — без паники и без построения Vec<&str>.
        let huge = "x".repeat(1024 * 1024);
        assert_eq!(
            parse_signature_file(&huge),
            Err(VerifyError::SignatureTooLarge(1024 * 1024))
        );

        // Лимит в БАЙТАХ, а не в символах: 1025 × 'é' = 2050 байт > 2048.
        let multibyte = "é".repeat(1025);
        assert!(multibyte.chars().count() < MAX_MINISIG_SIZE);
        assert_eq!(
            parse_signature_file(&multibyte),
            Err(VerifyError::SignatureTooLarge(2050))
        );
    }

    #[test]
    fn rejects_legacy_algorithm_and_malformed() {
        let mut lines = good_file("timestamp:1 type:plugin");
        let second_line = lines.lines().nth(1).unwrap().to_string();
        let mut raw = STANDARD.decode(&second_line).unwrap();
        raw[0] = b'E';
        raw[1] = b'D';
        let fixed = STANDARD.encode(&raw);
        lines = lines.replace(&second_line, &fixed);
        assert_eq!(
            parse_signature_file(&lines),
            Err(VerifyError::UnsupportedAlgorithm(ALG_ED_LEGACY))
        );
        assert_eq!(
            parse_signature_file("bad"),
            Err(VerifyError::MalformedSignatureFile)
        );
        // Усечённые файлы на 0/1/2/3 строки — все четыре ветки ok_or.
        assert_eq!(
            parse_signature_file(""),
            Err(VerifyError::MalformedSignatureFile)
        );
        assert_eq!(
            parse_signature_file("untrusted comment: x"),
            Err(VerifyError::MalformedSignatureFile)
        );
        assert_eq!(
            parse_signature_file("untrusted comment: x\nAAAA"),
            Err(VerifyError::MalformedSignatureFile)
        );
        assert_eq!(
            parse_signature_file("untrusted comment: x\nAAAA\ntrusted comment: x"),
            Err(VerifyError::MalformedSignatureFile)
        );
        // Лишние строки после 4-й игнорируются (контракт не изменился).
        let mut extra = good_file("timestamp:1 type:plugin");
        extra.push_str("fifth line\nsixth line\n");
        assert!(parse_signature_file(&extra).is_ok());
        assert_eq!(
            parse_signature_file("no comment\nAAAA\ntrusted comment: x\nAAAA\n"),
            Err(VerifyError::MalformedSignatureFile)
        );
        // Неверная длина base64-строки подписи / global signature.
        assert_eq!(
            parse_signature_file("untrusted comment: x\nAAAA\ntrusted comment: x\nAAAA\n"),
            Err(VerifyError::MalformedSignatureFile)
        );
        // Третья строка без префикса и пустой trusted comment.
        assert_eq!(
            parse_signature_file(&good_file("x").replace("trusted comment: x", "wrong: x")),
            Err(VerifyError::MalformedSignatureFile)
        );
        assert_eq!(
            parse_signature_file(
                &good_file("x").replace("trusted comment: x", "trusted comment: ")
            ),
            Err(VerifyError::MalformedSignatureFile)
        );
    }

    #[test]
    fn global_signature_message_layout() {
        let m = global_signature_message(&[3u8; 64], "abc");
        assert_eq!(m.len(), 67);
        assert_eq!(&m[..64], &[3u8; 64]);
        assert_eq!(&m[64..], b"abc");
    }

    #[test]
    fn trusted_comment_parses_all_fields() {
        let m = parse_trusted_comment(
            "timestamp:1700000000 type:rules min_ver:0.1.0 file:rules.bin hashed",
        )
        .unwrap();
        assert_eq!(m.timestamp, 1_700_000_000);
        assert_eq!(m.artifact_type, ArtifactType::Rules);
        assert_eq!(m.min_ver.as_deref(), Some("0.1.0"));
        assert_eq!(m.file.as_deref(), Some("rules.bin"));
        assert!(m.hashed);
    }

    #[test]
    fn arbitrary_bytes_never_panic_in_both_parsers() {
        // Зеркало fuzz-таргета fuzz_minisign на stable: детерминированный LCG,
        // обе ветки harness (валидный lossy-текст и ASCII-санитайзинг).
        let mut state = 0xDEAD_BEEFu64 | 1;
        let mut buf = vec![0u8; 512];
        for _ in 0..2000 {
            for b in &mut buf {
                state = state
                    .wrapping_mul(6_364_136_223_846_793_005)
                    .wrapping_add(1);
                *b = (state >> 33) as u8;
            }
            let lossy = String::from_utf8_lossy(&buf);
            let _ = parse_signature_file(&lossy);
            let _ = parse_trusted_comment(&lossy);
            let ascii: Vec<u8> = buf
                .iter()
                .map(|b| if b.is_ascii() { *b } else { b'?' })
                .collect();
            let text = core::str::from_utf8(&ascii).unwrap_or("");
            let _ = parse_signature_file(text);
            let _ = parse_trusted_comment(text);
        }
    }

    #[test]
    fn trusted_comment_rejects_missing_or_bad_fields() {
        assert!(parse_trusted_comment("type:plugin").is_err());
        // Есть timestamp, но нет type — покрываем замыкание ok_or_else для отсутствующего type.
        assert!(parse_trusted_comment("timestamp:1700000000").is_err());
        // Пустое значение после ':' — покрываем ветку value.is_empty().
        assert!(parse_trusted_comment("timestamp:1 type:plugin file:").is_err());
        assert!(parse_trusted_comment("timestamp:x type:plugin").is_err());
        assert!(parse_trusted_comment("timestamp:1 type:unknown").is_err());
        assert!(parse_trusted_comment("timestamp:1 type:plugin min_ver:x.y.z").is_err());
        assert!(parse_trusted_comment("timestamp:1 type:plugin unknown:1").is_err());
        assert!(parse_trusted_comment("timestamp:1 type:plugin badtoken").is_err());
    }
}
