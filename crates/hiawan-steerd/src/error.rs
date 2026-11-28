//! Единый тип ошибок верификации артефактов (§20 ТЗ).
//! Все варианты обязаны иметь понятный текст — отказы логируются в `steerd`.

use alloc::string::String;
use core::fmt;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum VerifyError {
    Io(&'static str),
    InvalidBase64,
    InvalidKeyLength(usize),
    UnsupportedAlgorithm([u8; 2]),
    InvalidPublicKey,
    MalformedKeyFile,
    MalformedSignatureFile,
    UnknownKeyId([u8; 8]),
    BadSignature,
    BadGlobalSignature,
    MalformedTrustedComment(String),
    TypeMismatch {
        expected: &'static str,
        found: &'static str,
    },
    Rollback {
        timestamp: u64,
        min: u64,
    },
    UnsupportedMinVersion(String),
    ExtraKeyUnsafe(String),
    ExtraKeyDisabled,
    EmptyArtifact,
    InvalidPath,
    BadFd,
    SignatureTooLarge(u64),
}

impl fmt::Display for VerifyError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            VerifyError::Io(what) => write!(f, "ошибка ввода-вывода: {what}"),
            VerifyError::InvalidBase64 => write!(f, "некорректный base64"),
            VerifyError::InvalidKeyLength(n) => {
                write!(f, "неверная длина ключа: {n} (ожидается 42)")
            }
            VerifyError::UnsupportedAlgorithm(a) => {
                write!(f, "неподдерживаемый алгоритм подписи: {:?}", a)
            }
            VerifyError::InvalidPublicKey => write!(f, "некорректный Ed25519-публичный ключ"),
            VerifyError::MalformedKeyFile => write!(f, "битый .pub-файл"),
            VerifyError::MalformedSignatureFile => write!(f, "битый .minisig-файл"),
            VerifyError::UnknownKeyId(id) => write!(f, "Key ID {id:?} отсутствует в пуле доверия"),
            VerifyError::BadSignature => write!(f, "подпись файла не прошла проверку"),
            VerifyError::BadGlobalSignature => {
                write!(f, "global signature / trusted comment не прошли проверку")
            }
            VerifyError::MalformedTrustedComment(s) => {
                write!(f, "некорректный trusted comment: {s}")
            }
            VerifyError::TypeMismatch { expected, found } => {
                write!(f, "type confusion: ожидался {expected}, получен {found}")
            }
            VerifyError::Rollback { timestamp, min } => {
                write!(f, "rollback/downgrade: timestamp {timestamp} < {min}")
            }
            VerifyError::UnsupportedMinVersion(v) => {
                write!(f, "артефакт требует более новую версию демона: {v}")
            }
            VerifyError::ExtraKeyUnsafe(why) => {
                write!(f, "небезопасный внешний .pub-ключ: {why}")
            }
            VerifyError::ExtraKeyDisabled => write!(
                f,
                "загрузка внешних ключей отключена (feature strict-embedded-keys-only)"
            ),
            VerifyError::EmptyArtifact => write!(f, "артефакт пуст"),
            VerifyError::InvalidPath => write!(f, "некорректный путь к файлу"),
            VerifyError::BadFd => write!(f, "невалидный файловый дескриптор"),
            VerifyError::SignatureTooLarge(n) => {
                write!(f, "файл подписи слишком большой: {n} байт")
            }
        }
    }
}

impl core::error::Error for VerifyError {}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn display_for_every_variant() {
        let all = [
            VerifyError::Io("read"),
            VerifyError::InvalidBase64,
            VerifyError::InvalidKeyLength(7),
            VerifyError::UnsupportedAlgorithm(*b"ED"),
            VerifyError::InvalidPublicKey,
            VerifyError::MalformedKeyFile,
            VerifyError::MalformedSignatureFile,
            VerifyError::UnknownKeyId([1; 8]),
            VerifyError::BadSignature,
            VerifyError::BadGlobalSignature,
            VerifyError::MalformedTrustedComment("x".into()),
            VerifyError::TypeMismatch {
                expected: "plugin",
                found: "rules",
            },
            VerifyError::Rollback {
                timestamp: 1,
                min: 2,
            },
            VerifyError::UnsupportedMinVersion("9.9.9".into()),
            VerifyError::ExtraKeyUnsafe("0666".into()),
            VerifyError::ExtraKeyDisabled,
            VerifyError::EmptyArtifact,
            VerifyError::InvalidPath,
            VerifyError::BadFd,
            VerifyError::SignatureTooLarge(4096),
        ];
        assert_eq!(all.len(), 20);
        for e in &all {
            assert!(!e.to_string().is_empty());
        }
        assert!(all[11].to_string().contains("type confusion"));
        assert!(all[12].to_string().contains("rollback"));
        assert!(all[15].to_string().contains("strict-embedded"));
        assert!(all[19].to_string().contains("4096"));
    }

    #[test]
    fn error_trait_is_implemented() {
        let e: Box<dyn std::error::Error> = Box::new(VerifyError::BadSignature);
        assert!(!e.to_string().is_empty());
    }
}
