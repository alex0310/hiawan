//! Офлайн-подпись релизных артефактов (§8/§20 ТЗ).
//!
//! Это не сетевой код и не часть демона: модуль используется инструментом
//! `hiawan-sign` при сборке релиза. Приватный seed передаётся вызывающим
//! (файл `0600` вне репозитория) и никогда не логируется. Формат вывода —
//! ровно тот 4-строчный `.minisig`, который проверяет `verifier.rs`.

use crate::minisig::global_signature_message;
use crate::minisig::ArtifactType;
use alloc::format;
use alloc::string::String;
use alloc::vec::Vec;
use base64::engine::general_purpose::STANDARD;
use base64::Engine;
use core::fmt;
use ed25519_dalek::{Signer, SigningKey};

pub const SEED_HEX_LEN: usize = 64;
pub const KEY_ID_HEX_LEN: usize = 16;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SignError {
    BadHex,
    BadLength,
    BadVersion,
}

impl fmt::Display for SignError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            SignError::BadHex => write!(f, "ключ должен быть hex-строкой"),
            SignError::BadLength => write!(f, "неверная длина ключа"),
            SignError::BadVersion => write!(f, "min_ver должен быть x.y.z"),
        }
    }
}

impl core::error::Error for SignError {}

fn decode_hex_exact(text: &str, bytes: usize) -> Result<Vec<u8>, SignError> {
    let text = text.trim();
    if text.len() != bytes.saturating_mul(2) {
        return Err(SignError::BadLength);
    }
    if !text.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err(SignError::BadHex);
    }
    let mut out = Vec::with_capacity(bytes);
    for pair in text.as_bytes().as_chunks::<2>().0 {
        let hi = (pair[0] as char).to_digit(16).ok_or(SignError::BadHex)?;
        let lo = (pair[1] as char).to_digit(16).ok_or(SignError::BadHex)?;
        out.push(((hi << 4) | lo) as u8);
    }
    Ok(out)
}

pub fn decode_seed(text: &str) -> Result<[u8; 32], SignError> {
    let raw = decode_hex_exact(text, 32)?;
    let mut seed = [0u8; 32];
    seed.copy_from_slice(&raw);
    Ok(seed)
}

pub fn decode_key_id(text: &str) -> Result<[u8; 8], SignError> {
    let raw = decode_hex_exact(text, 8)?;
    let mut id = [0u8; 8];
    id.copy_from_slice(&raw);
    Ok(id)
}

/// Детерминированный Key ID из публичного ключа: в вывод не попадает ни один
/// байт приватного seed. Используется офлайн-инструментом `hiawan-sign keygen`.
pub fn key_id_from_seed(seed: &[u8; 32]) -> [u8; 8] {
    let pk = SigningKey::from_bytes(seed).verifying_key().to_bytes();
    let hex = crate::catalog::sha256_hex(&pk);
    decode_key_id(&hex[..KEY_ID_HEX_LEN]).unwrap_or([0; 8])
}

fn valid_min_ver(v: &str) -> bool {
    let parts: Vec<&str> = v.split('.').collect();
    parts.len() == 3
        && parts
            .iter()
            .all(|p| !p.is_empty() && p.bytes().all(|b| b.is_ascii_digit()))
}

/// Двустрочный `minisign.pub` для опубликованного публичного ключа релиза.
pub fn public_key_file(seed: &[u8; 32], key_id: &[u8; 8]) -> String {
    let mut raw = Vec::with_capacity(42);
    raw.extend_from_slice(b"Ed");
    raw.extend_from_slice(key_id);
    raw.extend_from_slice(&SigningKey::from_bytes(seed).verifying_key().to_bytes());
    format!(
        "untrusted comment: hiawan release public key\n{}\n",
        STANDARD.encode(raw)
    )
}

/// Подписать уже канонические байты артефакта. Trusted comment содержит
/// время, тип и (опционально) минимальную версию демона — всё это защищено
/// global signature, как и в upstream minisign.
pub fn sign_bytes(
    seed: &[u8; 32],
    key_id: &[u8; 8],
    bytes: &[u8],
    artifact_type: ArtifactType,
    timestamp: u64,
    min_ver: Option<&str>,
) -> Result<String, SignError> {
    if let Some(v) = min_ver {
        if !valid_min_ver(v) {
            return Err(SignError::BadVersion);
        }
    }
    let mut comment = format!("timestamp:{timestamp} type:{}", artifact_type.as_str());
    if let Some(v) = min_ver {
        comment.push_str(&format!(" min_ver:{v}"));
    }
    comment.push_str(" hashed");

    let sk = SigningKey::from_bytes(seed);
    let digest = crate::verifier::blake2b_512(bytes);
    let sig = sk.sign(&digest).to_bytes();
    let mut raw = Vec::with_capacity(74);
    raw.extend_from_slice(b"Ed");
    raw.extend_from_slice(key_id);
    raw.extend_from_slice(&sig);
    let global = sk
        .sign(&global_signature_message(&sig, &comment))
        .to_bytes();
    Ok(format!(
        "untrusted comment: hiawan release signer\n{}\ntrusted comment: {}\n{}\n",
        STANDARD.encode(raw),
        comment,
        STANDARD.encode(global)
    ))
}

#[cfg(test)]
#[path = "signer/tests.rs"]
mod tests;
