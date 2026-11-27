//! Подписанный каталог плагинов `index.json` (§7/§8 ТЗ).
//!
//! Каталог подписывается тем же minisign-форматом, что и манифесты, но с
//! `type:index` в trusted comment. Подпись покрывает **байты** `index.json`;
//! записи каталога фиксируют SHA256 исполняемого файла и `plugin.json`, поэтому
//! подмена файла после установки отклоняется и при `plugin.install`, и при
//! каждой загрузке плагина. Никаких сетевых репозиториев и автообновлений:
//! каталог читается только с локального пути из конфига демона.

use crate::error::VerifyError;
use crate::keys::KeyPool;
use crate::minisig::ArtifactType;
use hiawan_plugin_sdk::manifest::SUPPORTED_ARCH;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;
use std::fmt;
use std::fs::{File, OpenOptions};
use std::io::Read;
use std::os::unix::fs::OpenOptionsExt;
use std::os::unix::io::AsRawFd;
use std::path::{Component, Path, PathBuf};
use std::string::{String, ToString};

pub const DEFAULT_INDEX_PATH: &str = "/etc/hiawan/index.json";
pub const DEFAULT_INDEX_SIG_PATH: &str = "/etc/hiawan/index.json.sig";
pub const INDEX_SCHEMA: u8 = 1;
pub const MAX_INDEX_BYTES: usize = 64 * 1024;
pub const MAX_ARTIFACT_BYTES: u64 = 16 * 1024 * 1024;
pub const PLUGIN_NAMES: [&str; 4] = ["dnsd", "fptn", "box", "awg"];

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct IndexFile {
    pub schema: u8,
    pub plugins: BTreeMap<String, PluginRecord>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PluginRecord {
    pub version: String,
    pub arch: Vec<String>,
    pub exec: Artifact,
    pub manifest: Artifact,
    /// Необязательный `.hplugin`-бандл (gzip); подпись типа `hplugin`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub bundle: Option<Artifact>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Artifact {
    /// Относительный путь внутри каталога установленных плагинов.
    pub path: String,
    /// SHA256 в нижнем регистре, 64 hex-символа.
    pub sha256: String,
    /// Необязательная подпись конкретного файла (проверяется, если есть).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sig: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum IndexError {
    TooLarge(usize),
    Json(String),
    Schema(u8),
    BadName(String),
    BadPath(String),
    BadSha256(String),
    BadVersion(String),
    BadArch(String),
    MissingPlugin(String),
    Read(String),
    Hplugin(String),
    NotRegular(String),
    Verify(VerifyError),
    HashMismatch { name: String, what: String },
}

impl fmt::Display for IndexError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            IndexError::TooLarge(n) => write!(f, "index.json слишком большой: {n} байт"),
            IndexError::Json(e) => write!(f, "index.json: {e}"),
            IndexError::Schema(v) => write!(f, "index.json: неизвестная схема {v}"),
            IndexError::BadName(n) => write!(f, "index.json: неизвестный плагин '{n}'"),
            IndexError::BadPath(p) => write!(f, "index.json: небезопасный путь '{p}'"),
            IndexError::BadSha256(h) => write!(f, "index.json: некорректный sha256 '{h}'"),
            IndexError::BadVersion(v) => write!(f, "index.json: некорректная версия '{v}'"),
            IndexError::BadArch(a) => write!(f, "index.json: неизвестная arch '{a}'"),
            IndexError::MissingPlugin(n) => write!(f, "index.json: нет записи для плагина '{n}'"),
            IndexError::Read(e) => write!(f, "index.json: чтение: {e}"),
            IndexError::Hplugin(e) => write!(f, "index.json: .hplugin: {e}"),
            IndexError::NotRegular(p) => write!(f, "index.json: не обычный файл '{p}'"),
            IndexError::Verify(e) => write!(f, "index.json: подпись: {e}"),
            IndexError::HashMismatch { name, what } => {
                write!(f, "index.json: {name}: SHA256 {what} не совпадает")
            }
        }
    }
}

impl std::error::Error for IndexError {}

/// Каноничный SHA256: строчные hex, без разделителей.
pub fn sha256_hex(bytes: &[u8]) -> String {
    let digest = Sha256::digest(bytes);
    let mut out = String::with_capacity(64);
    for b in digest {
        use std::fmt::Write;
        let _ = write!(&mut out, "{b:02x}");
    }
    out
}

fn lowercase_hex(s: &str) -> bool {
    s.len() == 64
        && s.bytes()
            .all(|b| b.is_ascii_hexdigit() && !b.is_ascii_uppercase())
}

/// Путь внутри каталога плагинов: только относительные `Normal`-компоненты.
pub fn validate_relative_path(s: &str) -> Result<(), IndexError> {
    let bad = || IndexError::BadPath(s.to_string());
    if s.is_empty() || s.len() > 256 || s.contains('\\') || s.contains('\0') {
        return Err(bad());
    }
    let path = Path::new(s);
    if path.is_absolute() {
        return Err(bad());
    }
    if !path.components().all(|c| matches!(c, Component::Normal(_))) {
        return Err(bad());
    }
    Ok(())
}

pub fn expected_exec_path(name: &str) -> String {
    format!("plugin-{name}")
}

pub fn expected_manifest_path(name: &str) -> String {
    format!("plugin-{name}.json")
}

fn validate_artifact(artifact: &Artifact, expected: &str) -> Result<(), IndexError> {
    validate_relative_path(&artifact.path)?;
    if artifact.path != expected {
        return Err(IndexError::BadPath(artifact.path.clone()));
    }
    if !lowercase_hex(&artifact.sha256) {
        return Err(IndexError::BadSha256(artifact.sha256.clone()));
    }
    if let Some(sig) = &artifact.sig {
        validate_relative_path(sig)?;
    }
    Ok(())
}

/// Структурная проверка каталога: схема, whitelist имён, arch и пути/хэши.
pub fn validate_index(index: &IndexFile) -> Result<(), IndexError> {
    if index.schema != INDEX_SCHEMA {
        return Err(IndexError::Schema(index.schema));
    }
    for (name, record) in &index.plugins {
        if !PLUGIN_NAMES.contains(&name.as_str()) {
            return Err(IndexError::BadName(name.clone()));
        }
        if record.version.is_empty() || record.version.len() > 64 {
            return Err(IndexError::BadVersion(record.version.clone()));
        }
        if record.arch.is_empty() {
            return Err(IndexError::BadArch(name.clone()));
        }
        for arch in &record.arch {
            if !SUPPORTED_ARCH.contains(&arch.as_str()) {
                return Err(IndexError::BadArch(arch.clone()));
            }
        }
        validate_artifact(&record.exec, &expected_exec_path(name))?;
        validate_artifact(&record.manifest, &expected_manifest_path(name))?;
        if let Some(bundle) = &record.bundle {
            validate_artifact(bundle, &format!("plugin-{name}.hplugin"))?;
        }
    }
    Ok(())
}

/// Каноничный JSON для подписи: BTreeMap даёт детерминированный порядок ключей.
pub fn render_index(index: &IndexFile) -> Result<String, IndexError> {
    match serde_json::to_string(index) {
        Ok(text) => Ok(text),
        Err(e) => Err(IndexError::Json(e.to_string())),
    }
}

pub fn parse_index(text: &str) -> Result<IndexFile, IndexError> {
    if text.len() > MAX_INDEX_BYTES {
        return Err(IndexError::TooLarge(text.len()));
    }
    let index: IndexFile =
        serde_json::from_str(text).map_err(|e| IndexError::Json(e.to_string()))?;
    validate_index(&index)?;
    Ok(index)
}

/// `.sig` — основной путь по §8; `.minisig` — совместимость с нашим форматом.
pub fn resolve_sig_path(sig_path: &Path) -> PathBuf {
    if sig_path.exists() {
        return sig_path.to_path_buf();
    }
    let text = sig_path.to_string_lossy();
    if let Some(stem) = text.strip_suffix(".sig") {
        let fallback = PathBuf::from(std::format!("{stem}.minisig"));
        if fallback.exists() {
            return fallback;
        }
    }
    sig_path.to_path_buf()
}

/// Загрузить и проверить каталог из локальных файлов, одним fd на артефакт.
pub fn load_signed_index_in(
    index_path: &Path,
    sig_path: &Path,
    min_timestamp: u64,
    pool: &KeyPool,
) -> Result<IndexFile, IndexError> {
    let file = File::open(index_path).map_err(|e| IndexError::Read(format!("index: {e}")))?;
    let sig = resolve_sig_path(sig_path);
    let meta = pool
        .verify_artifact(
            file.as_raw_fd(),
            &sig.to_string_lossy(),
            ArtifactType::Index,
            min_timestamp,
        )
        .map_err(IndexError::Verify)?;
    let text = match std::str::from_utf8(&meta.bytes) {
        Ok(text) => text,
        Err(e) => return Err(IndexError::Json(e.to_string())),
    };
    parse_index(text)
}

fn open_no_follow(path: &Path) -> Result<File, IndexError> {
    let file = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
        .open(path)
        .map_err(|e| IndexError::Read(format!("{}: {e}", path.display())))?;
    let meta = match file.metadata() {
        Ok(meta) => meta,
        Err(e) => return Err(IndexError::Read(e.to_string())),
    };
    if !meta.file_type().is_file() {
        return Err(IndexError::NotRegular(path.display().to_string()));
    }
    Ok(file)
}

/// Проверить SHA256 файла из каталога и его необязательную подпись.
pub fn check_artifact_in(
    base: &Path,
    artifact: &Artifact,
    expected_type: ArtifactType,
    pool: &KeyPool,
) -> Result<(), IndexError> {
    validate_relative_path(&artifact.path)?;
    let path = base.join(&artifact.path);
    let mut file = open_no_follow(&path)?;
    let len = match file.metadata() {
        Ok(meta) => meta.len(),
        Err(e) => return Err(IndexError::Read(e.to_string())),
    };
    if len > MAX_ARTIFACT_BYTES {
        return Err(IndexError::TooLarge(len as usize));
    }
    let mut bytes = Vec::with_capacity(len as usize);
    if let Err(e) = (&mut file)
        .take(MAX_ARTIFACT_BYTES.saturating_add(1))
        .read_to_end(&mut bytes)
    {
        return Err(IndexError::Read(e.to_string()));
    }
    let got = sha256_hex(&bytes);
    if got != artifact.sha256 {
        return Err(IndexError::HashMismatch {
            name: artifact.path.clone(),
            what: got,
        });
    }
    if let Some(sig) = &artifact.sig {
        validate_relative_path(sig)?;
        let sig_path = base.join(sig);
        pool.verify_artifact(
            file.as_raw_fd(),
            &sig_path.to_string_lossy(),
            expected_type,
            0,
        )
        .map_err(IndexError::Verify)?;
    }
    Ok(())
}

/// Проверка записи плагина: arch, бинарник и (по требованию) манифест.
pub fn check_plugin_in(
    index: &IndexFile,
    base: &Path,
    name: &str,
    arch: &str,
    require_manifest: bool,
    pool: &KeyPool,
) -> Result<(), IndexError> {
    let record = index
        .plugins
        .get(name)
        .ok_or_else(|| IndexError::MissingPlugin(name.to_string()))?;
    if !record.arch.iter().any(|a| a == arch) {
        return Err(IndexError::BadArch(arch.to_string()));
    }
    check_artifact_in(base, &record.exec, ArtifactType::Plugin, pool)?;
    if require_manifest {
        check_artifact_in(base, &record.manifest, ArtifactType::Manifest, pool)?;
    }
    if let Some(bundle) = &record.bundle {
        check_artifact_in(base, bundle, ArtifactType::Hplugin, pool)?;
        validate_relative_path(&bundle.path)?;
        let path = base.join(&bundle.path);
        let meta = match std::fs::metadata(&path) {
            Ok(m) => m,
            Err(e) => return Err(IndexError::Read(e.to_string())),
        };
        if meta.len() > MAX_ARTIFACT_BYTES {
            return Err(IndexError::TooLarge(meta.len() as usize));
        }
        let bytes = match std::fs::read(&path) {
            Ok(b) => b,
            Err(e) => return Err(IndexError::Read(e.to_string())),
        };
        crate::hplugin::unpack_default(&bytes).map_err(|e| IndexError::Hplugin(e.to_string()))?;
    }
    Ok(())
}

#[cfg(test)]
#[path = "catalog/tests.rs"]
mod tests;
