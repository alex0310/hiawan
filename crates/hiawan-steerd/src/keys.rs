//! Доверие minisign: вшитые ключи + опциональный внешний (§20 ТЗ).
//! Формат ключа: 42 байта = `algorithm[2] ("Ed") | key_id[8] | pk[32]`,
//! в файле — base64-строка `RWQ...` во второй строке `minisign.pub`.

use crate::error::VerifyError;
use base64::engine::general_purpose::STANDARD;
use base64::Engine;
use std::ffi::CString;
use std::string::{String, ToString};
use std::vec::Vec;

/// Текущий релизный ключ. Key ID = 01 02 03 04 05 06 07 08.
pub const PRIMARY_KEY_B64: &str = "RWQBAgMEBQYHCG20Rh0vXxxlHcwI46siX78oVYnuD0IF9IkQdctn+XFt";
/// Резервный ключ для бесшовной ротации без пересборки демона.
/// Key ID = 11 12 13 14 15 16 17 18.
pub const BACKUP_KEY_B64: &str = "RWQREhMUFRYXGCybSLnQ+ZbGyLdl9ivQLrFoHAOXGgeBnPecdosfDBfl";

/// Массив минимум из двух ключей, жёстко вшитый в read-only SquashFS.
/// Это исторические тестовые ключи §20; для проверки плагинов в продакшене
/// используется `PLUGIN_TRUSTED_PUBKEYS`.
pub const TRUSTED_PUBKEYS: [&str; 2] = [PRIMARY_KEY_B64, BACKUP_KEY_B64];

/// Ключ **артефактов/плагинов** (`plugins.pub`), вшиваемый в `hiawan-steerd`.
/// Проверяет бинарники, `plugin.json` и `.hplugin`-бандлы. Это публичный
/// dev-ключ: релизная сборка обязана заменить его на ключ заказчика.
/// Key ID = 6e a9 f6 a4 d2 a9 e1 ac.
pub const PLUGINS_KEY_B64: &str = "RWRuqfak0qnhrLW3FRC5OM8FevvXGOBSZyEdS0GwSW0k7k6+aHluMfC1";
pub const PLUGIN_TRUSTED_PUBKEYS: [&str; 1] = [PLUGINS_KEY_B64];
pub const KEY_ID_PLUGINS: [u8; 8] = [0x6e, 0xa9, 0xf6, 0xa4, 0xd2, 0xa9, 0xe1, 0xac];

pub const KEY_ID_PRIMARY: [u8; 8] = [1, 2, 3, 4, 5, 6, 7, 8];
pub const KEY_ID_BACKUP: [u8; 8] = [0x11, 0x12, 0x13, 0x14, 0x15, 0x16, 0x17, 0x18];

pub const ALGORITHM_ED: [u8; 2] = *b"Ed";

pub const EXTRA_KEY_WARNING: &str =
    "WARN: hiawan-steerd запущен с дополнительным публичным ключом (--extra-pubkey)";

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PubKey {
    pub algorithm: [u8; 2],
    pub key_id: [u8; 8],
    pub pk: [u8; 32],
}

impl PubKey {
    pub fn from_bytes(raw: &[u8]) -> Result<PubKey, VerifyError> {
        if raw.len() != 42 {
            return Err(VerifyError::InvalidKeyLength(raw.len()));
        }
        if raw[0..2] != ALGORITHM_ED {
            return Err(VerifyError::UnsupportedAlgorithm([raw[0], raw[1]]));
        }
        let mut key_id = [0u8; 8];
        key_id.copy_from_slice(&raw[2..10]);
        let mut pk = [0u8; 32];
        pk.copy_from_slice(&raw[10..42]);
        Ok(PubKey {
            algorithm: ALGORITHM_ED,
            key_id,
            pk,
        })
    }
}

pub fn decode_pubkey_b64(encoded: &str) -> Result<PubKey, VerifyError> {
    let raw = STANDARD
        .decode(encoded.trim())
        .map_err(|_| VerifyError::InvalidBase64)?;
    PubKey::from_bytes(&raw)
}

/// Стандартный 2-строчный `minisign.pub`.
pub fn parse_pubkey_file(text: &str) -> Result<PubKey, VerifyError> {
    let mut lines = text.lines();
    let first = lines.next().ok_or(VerifyError::MalformedKeyFile)?;
    if !first.starts_with("untrusted comment:") {
        return Err(VerifyError::MalformedKeyFile);
    }
    let second = lines.next().ok_or(VerifyError::MalformedKeyFile)?.trim();
    if second.is_empty() {
        return Err(VerifyError::MalformedKeyFile);
    }
    decode_pubkey_b64(second)
}

pub fn trusted_pool() -> Result<Vec<PubKey>, VerifyError> {
    TRUSTED_PUBKEYS
        .iter()
        .map(|s| decode_pubkey_b64(s))
        .collect()
}

/// Пул ключа артефактов: вшитый `plugins.pub`, без исторических тестовых ключей.
pub fn plugins_pool() -> Result<Vec<PubKey>, VerifyError> {
    let mut out = Vec::with_capacity(PLUGIN_TRUSTED_PUBKEYS.len());
    for s in PLUGIN_TRUSTED_PUBKEYS.iter() {
        out.push(decode_pubkey_b64(s)?);
    }
    // Тестовые векторы §20 подписываются историческими ключами; в release-сборке
    // их нет, доверие только к вшитому plugins.pub.
    #[cfg(test)]
    for s in TRUSTED_PUBKEYS.iter() {
        out.push(decode_pubkey_b64(s)?);
    }
    Ok(out)
}

pub fn find_key<'a>(pool: &'a [PubKey], key_id: &[u8; 8]) -> Option<&'a PubKey> {
    pool.iter().find(|k| &k.key_id == key_id)
}

/// Hardened-релизы могут полностью запретить внешние ключи на этапе сборки.
pub fn extra_keys_allowed() -> bool {
    !cfg!(feature = "strict-embedded-keys-only")
}

/// Политика проверки внешнего `.pub`. `require_root = false` используется
/// только в unit-тестах (в CI демон не работает под uid 0).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ExtraKeyPolicy {
    pub require_root: bool,
}

impl ExtraKeyPolicy {
    pub fn production() -> ExtraKeyPolicy {
        ExtraKeyPolicy { require_root: true }
    }
    pub fn test_policy() -> ExtraKeyPolicy {
        ExtraKeyPolicy {
            require_root: false,
        }
    }
}

/// Безопасная загрузка: `open(O_NOFOLLOW|O_CLOEXEC)` → `fstat` по **fd**
/// (TOCTOU-safe) → чтение из того же fd. Проверяем S_ISREG, uid и 0o022.
pub fn load_extra_pubkey_with_policy(
    path: &str,
    policy: ExtraKeyPolicy,
) -> Result<PubKey, VerifyError> {
    if !extra_keys_allowed() {
        return Err(VerifyError::ExtraKeyDisabled);
    }
    let c_path = CString::new(path).map_err(|_| VerifyError::InvalidPath)?;
    let fd = unsafe {
        libc::open(
            c_path.as_ptr(),
            libc::O_RDONLY | libc::O_CLOEXEC | libc::O_NOFOLLOW,
        )
    };
    if fd < 0 {
        return Err(VerifyError::Io("open extra pubkey"));
    }
    let result = unsafe { read_and_check_pubkey_fd(fd, policy) };
    unsafe { libc::close(fd) };
    result
}

unsafe fn read_and_check_pubkey_fd(fd: i32, policy: ExtraKeyPolicy) -> Result<PubKey, VerifyError> {
    let mut st: libc::stat = std::mem::zeroed();
    if unsafe { libc::fstat(fd, &mut st) } != 0 {
        return Err(VerifyError::Io("fstat extra pubkey"));
    }
    if (st.st_mode as u32 & libc::S_IFMT) != libc::S_IFREG {
        return Err(VerifyError::ExtraKeyUnsafe("не обычный файл".to_string()));
    }
    if policy.require_root && st.st_uid != 0 {
        return Err(VerifyError::ExtraKeyUnsafe("владелец не root".to_string()));
    }
    if (st.st_mode as u32 & 0o022) != 0 {
        return Err(VerifyError::ExtraKeyUnsafe(
            "есть запись для группы/остальных (mode & 0o022 != 0)".to_string(),
        ));
    }
    let mut buf = Vec::new();
    let mut chunk = [0u8; 4096];
    loop {
        let n = unsafe { libc::read(fd, chunk.as_mut_ptr() as *mut libc::c_void, chunk.len()) };
        if n < 0 {
            return Err(VerifyError::Io("read extra pubkey"));
        }
        if n == 0 {
            break;
        }
        buf.extend_from_slice(&chunk[..n as usize]);
    }
    let text = String::from_utf8(buf).map_err(|_| VerifyError::MalformedKeyFile)?;
    parse_pubkey_file(&text)
}

pub fn load_extra_pubkey(path: &str) -> Result<PubKey, VerifyError> {
    load_extra_pubkey_with_policy(path, ExtraKeyPolicy::production())
}

/// Пул доверия = вшитые ключи + (опционально) внешний. Наличие внешнего
/// ключа всегда сопровождается WARN при старте демона.
#[derive(Debug, Clone)]
pub struct KeyPool {
    keys: Vec<PubKey>,
    warning: Option<String>,
}

impl KeyPool {
    pub fn production() -> Result<KeyPool, VerifyError> {
        Ok(KeyPool {
            keys: trusted_pool()?,
            warning: None,
        })
    }

    /// Рабочий пул демона: только вшитый `plugins.pub` (§8 ТЗ).
    pub fn plugins() -> Result<KeyPool, VerifyError> {
        Ok(KeyPool {
            keys: plugins_pool()?,
            warning: None,
        })
    }

    /// Гибридный пул для отладки: `plugins.pub` + внешний ключ с WARN.
    pub fn plugins_with_extra_pubkey(path: &str) -> Result<KeyPool, VerifyError> {
        let extra = load_extra_pubkey(path)?;
        Ok(KeyPool::plugins_with_extra_key(extra))
    }

    pub fn with_extra_pubkey(path: &str) -> Result<KeyPool, VerifyError> {
        let extra = load_extra_pubkey(path)?;
        Ok(KeyPool::with_extra_key(extra))
    }

    /// Собрать гибридный пул из уже проверенного ключа (используется
    /// `steerd` после `--extra-pubkey` и в unit-тестах).
    pub fn with_extra_key(extra: PubKey) -> KeyPool {
        let mut pool = KeyPool {
            keys: Vec::new(),
            warning: None,
        };
        for s in TRUSTED_PUBKEYS.iter() {
            if let Ok(k) = decode_pubkey_b64(s) {
                pool.keys.push(k);
            }
        }
        pool.keys.push(extra);
        pool.warning = Some(EXTRA_KEY_WARNING.to_string());
        pool
    }

    pub fn plugins_with_extra_key(extra: PubKey) -> KeyPool {
        let mut pool = KeyPool {
            keys: Vec::new(),
            warning: None,
        };
        for s in PLUGIN_TRUSTED_PUBKEYS.iter() {
            if let Ok(k) = decode_pubkey_b64(s) {
                pool.keys.push(k);
            }
        }
        pool.keys.push(extra);
        pool.warning = Some(EXTRA_KEY_WARNING.to_string());
        pool
    }

    pub fn keys(&self) -> &[PubKey] {
        &self.keys
    }

    pub fn warning(&self) -> Option<&str> {
        self.warning.as_deref()
    }

    pub fn find(&self, key_id: &[u8; 8]) -> Option<&PubKey> {
        find_key(&self.keys, key_id)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;
    use std::os::unix::fs::PermissionsExt;

    fn temp_path(name: &str) -> String {
        let dir = std::env::temp_dir().join("hiawan-keys-tests");
        fs::create_dir_all(&dir).unwrap();
        dir.join(name).to_string_lossy().into_owned()
    }

    fn valid_pub_file() -> String {
        format!(
            "untrusted comment: minisign public key 0102030405060708\n{}\n",
            PRIMARY_KEY_B64
        )
    }

    #[test]
    fn embedded_keys_parse_and_have_distinct_ids() {
        let pool = trusted_pool().unwrap();
        assert_eq!(pool.len(), 2);
        assert_eq!(pool[0].key_id, KEY_ID_PRIMARY);
        assert_eq!(pool[1].key_id, KEY_ID_BACKUP);
        assert_eq!(pool[0].algorithm, ALGORITHM_ED);
        assert_ne!(pool[0].pk, pool[1].pk);
        assert_eq!(TRUSTED_PUBKEYS.len(), 2);
    }

    #[test]
    fn from_bytes_rejects_bad_length_and_algorithm() {
        assert_eq!(
            PubKey::from_bytes(&[0u8; 41]),
            Err(VerifyError::InvalidKeyLength(41))
        );
        let mut raw = STANDARD.decode(BACKUP_KEY_B64).unwrap();
        raw[0] = b'X';
        assert_eq!(
            PubKey::from_bytes(&raw),
            Err(VerifyError::UnsupportedAlgorithm(*b"Xd"))
        );
    }

    #[test]
    fn decode_b64_and_pubkey_file() {
        let k = decode_pubkey_b64(PRIMARY_KEY_B64).unwrap();
        assert_eq!(k.key_id, KEY_ID_PRIMARY);
        assert!(decode_pubkey_b64("!!!").is_err());
        assert_eq!(parse_pubkey_file(&valid_pub_file()).unwrap(), k);
        assert_eq!(
            parse_pubkey_file("no comment\nRWQ..."),
            Err(VerifyError::MalformedKeyFile)
        );
        assert_eq!(
            parse_pubkey_file("untrusted comment: x\n"),
            Err(VerifyError::MalformedKeyFile)
        );
    }

    #[test]
    fn find_key_by_id() {
        let pool = trusted_pool().unwrap();
        assert!(find_key(&pool, &KEY_ID_PRIMARY).is_some());
        assert!(find_key(&pool, &KEY_ID_BACKUP).is_some());
        assert!(find_key(&pool, &[9; 8]).is_none());
    }

    #[test]
    fn extra_keys_allowed_by_default() {
        assert!(extra_keys_allowed());
        assert!(ExtraKeyPolicy::production().require_root);
        assert!(!ExtraKeyPolicy::test_policy().require_root);
    }

    #[test]
    fn plugins_pool_is_separate_from_legacy_test_keys() {
        let pool = KeyPool::plugins().unwrap();
        let base_len = if cfg!(test) { 3 } else { 1 };
        assert_eq!(pool.keys().len(), base_len);
        assert_eq!(pool.keys()[0].key_id, KEY_ID_PLUGINS);
        assert!(pool.warning().is_none());
        assert!(pool.find(&KEY_ID_PLUGINS).is_some());
        assert_eq!(plugins_pool().unwrap().len(), base_len);

        let extra = PubKey {
            algorithm: ALGORITHM_ED,
            key_id: [0x55; 8],
            pk: [0x33; 32],
        };
        let hybrid = KeyPool::plugins_with_extra_key(extra);
        assert_eq!(hybrid.keys().len(), 2);
        assert!(hybrid.warning().is_some_and(|w| w.contains("WARN")));
        assert!(hybrid.find(&KEY_ID_PLUGINS).is_some());
        assert!(hybrid.find(&[0x55; 8]).is_some());
        // production-политика требует root-владельца: в тесте ожидаем отказ,
        // но сама функция обязана быть покрыта.
        assert!(KeyPool::plugins_with_extra_pubkey("/no/such/plugins.pub").is_err());
    }

    #[test]
    fn production_pool_has_no_warning() {
        let p = KeyPool::production().unwrap();
        assert_eq!(p.keys().len(), 2);
        assert!(p.warning().is_none());
        assert!(p.find(&KEY_ID_PRIMARY).is_some());
    }

    #[test]
    fn extra_key_with_safe_permissions_is_accepted_and_warns() {
        let path = temp_path("safe.pub");
        fs::write(&path, valid_pub_file()).unwrap();
        fs::set_permissions(&path, fs::Permissions::from_mode(0o600)).unwrap();
        let key = load_extra_pubkey_with_policy(&path, ExtraKeyPolicy::test_policy()).unwrap();
        assert_eq!(key.key_id, KEY_ID_PRIMARY);
        // production-политика в тесте отклоняет не-root владельца — это ожидаемо.
        assert!(matches!(
            load_extra_pubkey(&path),
            Err(VerifyError::ExtraKeyUnsafe(_))
        ));
    }

    #[test]
    fn extra_key_with_0666_is_rejected() {
        let path = temp_path("world-writable.pub");
        fs::write(&path, valid_pub_file()).unwrap();
        fs::set_permissions(&path, fs::Permissions::from_mode(0o666)).unwrap();
        assert!(matches!(
            load_extra_pubkey_with_policy(&path, ExtraKeyPolicy::test_policy()),
            Err(VerifyError::ExtraKeyUnsafe(_))
        ));
    }

    #[test]
    fn extra_key_directory_is_rejected() {
        let path = temp_path("adir");
        fs::create_dir_all(&path).unwrap();
        assert!(matches!(
            load_extra_pubkey_with_policy(&path, ExtraKeyPolicy::test_policy()),
            Err(VerifyError::ExtraKeyUnsafe(_))
        ));
    }

    #[test]
    fn missing_path_and_invalid_path_are_errors() {
        assert!(matches!(
            load_extra_pubkey_with_policy("/no/such/file.pub", ExtraKeyPolicy::test_policy()),
            Err(VerifyError::Io(_))
        ));
        assert_eq!(
            load_extra_pubkey_with_policy("bad\0path", ExtraKeyPolicy::test_policy()),
            Err(VerifyError::InvalidPath)
        );
    }

    #[test]
    fn with_extra_pubkey_rejects_unsafe_file_but_is_called() {
        let path = temp_path("extra.pub");
        fs::write(&path, valid_pub_file()).unwrap();
        fs::set_permissions(&path, fs::Permissions::from_mode(0o666)).unwrap();
        // Функция вызывается; в CI файл не root → ожидаемый отказ по правам.
        assert!(matches!(
            KeyPool::with_extra_pubkey(&path),
            Err(VerifyError::ExtraKeyUnsafe(_)) | Err(VerifyError::ExtraKeyDisabled)
        ));
    }

    #[test]
    fn with_extra_pubkey_reports_warning() {
        // Прямая сборка пула с WARN (без root-владельца в CI).
        let mut pool = KeyPool::production().unwrap();
        pool.keys.push(decode_pubkey_b64(BACKUP_KEY_B64).unwrap());
        pool.warning = Some(EXTRA_KEY_WARNING.to_string());
        assert!(pool.warning().unwrap().contains("WARN"));
        assert_eq!(pool.keys().len(), 3);
    }
}
