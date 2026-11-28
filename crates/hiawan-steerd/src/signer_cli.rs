//! Офлайн-утилита `hiawan-sign` (§8/§12/§20 ТЗ). Никаких сетевых вызовов:
//! keygen читает `/dev/urandom`, index/verify работают с локальными файлами.
//! Приватный seed никогда не печатается и сохраняется только в файле `0600`
//! вне репозитория (путь передаётся оператором).

use crate::catalog::{self, IndexError};
use crate::error::VerifyError;
use crate::keys::{self, ExtraKeyPolicy};
use crate::signer::{self, SignError};
use std::fmt;
use std::fs::{self, File, OpenOptions};
use std::io::Read;
use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::string::{String, ToString};
use std::time::{SystemTime, UNIX_EPOCH};

pub const DEFAULT_VERSION: &str = "0.1.0";
pub const SEED_FILE: &str = "index.seed";
pub const PUB_FILE: &str = "index.pub";

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CliError {
    Usage(String),
    Io(String),
    Sign(SignError),
    Index(IndexError),
    Verify(VerifyError),
    BadArch(String),
}

impl fmt::Display for CliError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            CliError::Usage(m) => write!(f, "hiawan-sign: {m}\n{}", usage()),
            CliError::Io(m) => write!(f, "hiawan-sign: файл: {m}"),
            CliError::Sign(e) => write!(f, "hiawan-sign: ключ/подпись: {e}"),
            CliError::Index(e) => write!(f, "hiawan-sign: индекс: {e}"),
            CliError::Verify(e) => write!(f, "hiawan-sign: проверка: {e}"),
            CliError::BadArch(a) => write!(f, "hiawan-sign: неизвестная arch '{a}'"),
        }
    }
}

impl std::error::Error for CliError {}

impl From<SignError> for CliError {
    fn from(e: SignError) -> Self {
        CliError::Sign(e)
    }
}

impl From<IndexError> for CliError {
    fn from(e: IndexError) -> Self {
        CliError::Index(e)
    }
}

impl From<VerifyError> for CliError {
    fn from(e: VerifyError) -> Self {
        CliError::Verify(e)
    }
}

pub fn usage() -> &'static str {
    "Формат:\n\
     hiawan-sign keygen --out-dir DIR\n\
     hiawan-sign pubkey --seed FILE --out FILE\n\
     hiawan-sign index --seed FILE --plugin-dir DIR --arch ARCH --index PATH [--sig PATH] [--timestamp N] [--min-ver X.Y.Z] [--sign-files] [--bundle-dir DIR]\n\
     hiawan-sign verify --index PATH --sig PATH --plugin-dir DIR --arch ARCH [--pubkey FILE]\n\
     hiawan-sign release --seed FILE --sums PATH --file PATH [--file PATH ...] [--timestamp N] [--pubkey FILE]\n\
     hiawan-sign verify-release --sums PATH [--sig PATH] --pubkey FILE\n\
     Seed хранится только в FILE 0600 вне репозитория и никогда не печатается."
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Command {
    Keygen { out_dir: PathBuf },
    Pubkey { seed: PathBuf, out: PathBuf },
    Index(IndexOptions),
    Verify(VerifyOptions),
    Release(ReleaseOptions),
    VerifyRelease(VerifyReleaseOptions),
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VerifyReleaseOptions {
    pub sums: PathBuf,
    pub sig: PathBuf,
    pub pubkey: PathBuf,
}

/// Подпись `SHA256SUMS` ключом релиза (только CI/упаковка, не демон).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ReleaseOptions {
    pub seed: PathBuf,
    pub sums: PathBuf,
    pub files: Vec<PathBuf>,
    pub timestamp: Option<u64>,
    pub pubkey: Option<PathBuf>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct IndexOptions {
    pub seed: PathBuf,
    pub plugin_dir: PathBuf,
    pub index: PathBuf,
    pub sig: PathBuf,
    pub arch: String,
    pub timestamp: Option<u64>,
    pub min_ver: Option<String>,
    pub sign_files: bool,
    /// Каталог с `plugin-<name>.hplugin`; без него бандлы в индекс не попадают.
    pub bundle_dir: Option<PathBuf>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VerifyOptions {
    pub index: PathBuf,
    pub sig: PathBuf,
    pub plugin_dir: PathBuf,
    pub arch: String,
    pub pubkey: Option<PathBuf>,
}

pub(super) fn take_value(args: &[String], i: &mut usize, flag: &str) -> Result<String, CliError> {
    *i = i.saturating_add(1);
    args.get(*i)
        .cloned()
        .ok_or_else(|| CliError::Usage(format!("{flag}: нет значения")))
}

pub fn parse_args(args: &[String]) -> Result<Command, CliError> {
    let first = args
        .first()
        .ok_or_else(|| CliError::Usage("нет подкоманды".to_string()))?;
    if let Some(cmd) = release::parse(args)? {
        return Ok(cmd);
    }
    match first.as_str() {
        "keygen" => {
            let mut out_dir = None;
            let mut i = 1;
            while i < args.len() {
                match args[i].as_str() {
                    "--out-dir" => {
                        out_dir = Some(PathBuf::from(take_value(args, &mut i, "--out-dir")?))
                    }
                    other => {
                        return Err(CliError::Usage(format!("keygen: неизвестный флаг {other}")))
                    }
                }
                i = i.saturating_add(1);
            }
            Ok(Command::Keygen {
                out_dir: out_dir
                    .ok_or_else(|| CliError::Usage("keygen: нужен --out-dir".to_string()))?,
            })
        }
        "pubkey" => {
            let mut seed = None;
            let mut out = None;
            let mut i = 1;
            while i < args.len() {
                match args[i].as_str() {
                    "--seed" => seed = Some(PathBuf::from(take_value(args, &mut i, "--seed")?)),
                    "--out" => out = Some(PathBuf::from(take_value(args, &mut i, "--out")?)),
                    other => {
                        return Err(CliError::Usage(format!("pubkey: неизвестный флаг {other}")))
                    }
                }
                i = i.saturating_add(1);
            }
            Ok(Command::Pubkey {
                seed: seed.ok_or_else(|| CliError::Usage("pubkey: нужен --seed".to_string()))?,
                out: out.ok_or_else(|| CliError::Usage("pubkey: нужен --out".to_string()))?,
            })
        }
        "index" => {
            let mut seed = None;
            let mut plugin_dir = None;
            let mut index = None;
            let mut sig = None;
            let mut arch = None;
            let mut timestamp = None;
            let mut min_ver = None;
            let mut sign_files = false;
            let mut bundle_dir = None;
            let mut i = 1;
            while i < args.len() {
                match args[i].as_str() {
                    "--seed" => seed = Some(PathBuf::from(take_value(args, &mut i, "--seed")?)),
                    "--plugin-dir" => {
                        plugin_dir = Some(PathBuf::from(take_value(args, &mut i, "--plugin-dir")?))
                    }
                    "--index" => index = Some(PathBuf::from(take_value(args, &mut i, "--index")?)),
                    "--sig" => sig = Some(PathBuf::from(take_value(args, &mut i, "--sig")?)),
                    "--arch" => arch = Some(take_value(args, &mut i, "--arch")?),
                    "--timestamp" => {
                        let text = take_value(args, &mut i, "--timestamp")?;
                        timestamp = Some(text.parse().map_err(|_| {
                            CliError::Usage("--timestamp: ожидается число".to_string())
                        })?);
                    }
                    "--min-ver" => min_ver = Some(take_value(args, &mut i, "--min-ver")?),
                    "--sign-files" => sign_files = true,
                    "--bundle-dir" => {
                        bundle_dir = Some(PathBuf::from(take_value(args, &mut i, "--bundle-dir")?))
                    }
                    other => {
                        return Err(CliError::Usage(format!("index: неизвестный флаг {other}")))
                    }
                }
                i = i.saturating_add(1);
            }
            let index = index.ok_or_else(|| CliError::Usage("index: нужен --index".to_string()))?;
            Ok(Command::Index(IndexOptions {
                seed: seed.ok_or_else(|| CliError::Usage("index: нужен --seed".to_string()))?,
                plugin_dir: plugin_dir
                    .ok_or_else(|| CliError::Usage("index: нужен --plugin-dir".to_string()))?,
                sig: sig.unwrap_or_else(|| PathBuf::from(format!("{}.sig", index.display()))),
                arch: arch.ok_or_else(|| CliError::Usage("index: нужна --arch".to_string()))?,
                timestamp,
                min_ver,
                sign_files,
                bundle_dir,
                index,
            }))
        }
        "verify" => {
            let mut index = None;
            let mut sig = None;
            let mut plugin_dir = None;
            let mut arch = None;
            let mut pubkey = None;
            let mut i = 1;
            while i < args.len() {
                match args[i].as_str() {
                    "--index" => index = Some(PathBuf::from(take_value(args, &mut i, "--index")?)),
                    "--sig" => sig = Some(PathBuf::from(take_value(args, &mut i, "--sig")?)),
                    "--plugin-dir" => {
                        plugin_dir = Some(PathBuf::from(take_value(args, &mut i, "--plugin-dir")?))
                    }
                    "--arch" => arch = Some(take_value(args, &mut i, "--arch")?),
                    "--pubkey" => {
                        pubkey = Some(PathBuf::from(take_value(args, &mut i, "--pubkey")?))
                    }
                    other => {
                        return Err(CliError::Usage(format!("verify: неизвестный флаг {other}")))
                    }
                }
                i = i.saturating_add(1);
            }
            let index =
                index.ok_or_else(|| CliError::Usage("verify: нужен --index".to_string()))?;
            Ok(Command::Verify(VerifyOptions {
                sig: sig.unwrap_or_else(|| PathBuf::from(format!("{}.sig", index.display()))),
                plugin_dir: plugin_dir
                    .ok_or_else(|| CliError::Usage("verify: нужен --plugin-dir".to_string()))?,
                arch: arch.ok_or_else(|| CliError::Usage("verify: нужна --arch".to_string()))?,
                pubkey,
                index,
            }))
        }
        other => Err(CliError::Usage(format!("неизвестная команда '{other}'"))),
    }
}

/// `SOURCE_DATE_EPOCH` даёт воспроизводимую подпись, иначе — текущее время.
pub(super) fn default_timestamp() -> u64 {
    if let Ok(text) = std::env::var("SOURCE_DATE_EPOCH") {
        if let Ok(ts) = text.parse() {
            return ts;
        }
    }
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

pub fn random_seed() -> Result<[u8; 32], CliError> {
    let mut seed = [0u8; 32];
    let mut urandom = match File::open("/dev/urandom") {
        Ok(file) => file,
        Err(e) => return Err(CliError::Io(format!("/dev/urandom: {e}"))),
    };
    if let Err(e) = urandom.read_exact(&mut seed) {
        return Err(CliError::Io(format!("/dev/urandom: {e}")));
    }
    Ok(seed)
}

pub(super) fn write_public(path: &Path, text: &str, mode: u32) -> Result<(), CliError> {
    write_binary(path, text.as_bytes(), mode)
}

/// Бинарный артефакт (например, `.hplugin`) с тем же контролем ошибок.
fn write_binary(path: &Path, bytes: &[u8], mode: u32) -> Result<(), CliError> {
    let mut file = match OpenOptions::new()
        .write(true)
        .create(true)
        .truncate(true)
        .mode(mode)
        .open(path)
    {
        Ok(file) => file,
        Err(e) => return Err(CliError::Io(format!("{}: {e}", path.display()))),
    };
    use std::io::Write;
    if let Err(e) = file.write_all(bytes) {
        return Err(CliError::Io(format!("{}: {e}", path.display())));
    }
    Ok(())
}

pub(super) fn load_seed(path: &Path) -> Result<[u8; 32], CliError> {
    let meta = fs::metadata(path).map_err(|e| CliError::Io(format!("{}: {e}", path.display())))?;
    if !meta.is_file() || meta.permissions().mode() & 0o077 != 0 {
        return Err(CliError::Io(format!(
            "{}: seed должен быть обычным файлом 0600",
            path.display()
        )));
    }
    let text =
        fs::read_to_string(path).map_err(|e| CliError::Io(format!("{}: {e}", path.display())))?;
    signer::decode_seed(&text).map_err(CliError::Sign)
}

fn pool_with_optional_key(pubkey: Option<&Path>) -> Result<keys::KeyPool, CliError> {
    match pubkey {
        Some(path) => {
            let extra = keys::load_extra_pubkey_with_policy(
                &path.to_string_lossy(),
                ExtraKeyPolicy {
                    require_root: false,
                },
            )
            .map_err(CliError::Verify)?;
            Ok(keys::KeyPool::plugins_with_extra_key(extra))
        }
        None => keys::KeyPool::plugins().map_err(CliError::Verify),
    }
}

fn keygen(out_dir: &Path) -> Result<String, CliError> {
    let seed = random_seed()?;
    fs::create_dir_all(out_dir).map_err(|e| CliError::Io(format!("{}: {e}", out_dir.display())))?;
    let seed_path = out_dir.join(SEED_FILE);
    let pub_path = out_dir.join(PUB_FILE);
    let seed_hex = (0..32)
        .map(|b| std::format!("{:02x}", seed[b]))
        .collect::<String>();
    let key_id = signer::key_id_from_seed(&seed);
    write_public(&seed_path, &seed_hex, 0o600)?;
    write_public(&pub_path, &signer::public_key_file(&seed, &key_id), 0o644)?;
    Ok(std::format!(
        "KEY_ID={} PUB={} SEED={} (seed не показан)",
        key_id
            .iter()
            .map(|b| std::format!("{b:02x}"))
            .collect::<String>(),
        pub_path.display(),
        seed_path.display()
    ))
}

/// Публичный ключ для уже существующего seed: секрет не печатается.
pub fn pubkey_command(seed_path: &Path, out_path: &Path) -> Result<String, CliError> {
    let seed = load_seed(seed_path)?;
    let key_id = signer::key_id_from_seed(&seed);
    write_public(out_path, &signer::public_key_file(&seed, &key_id), 0o644)?;
    Ok(std::format!(
        "PUB={} KEY_ID={}",
        out_path.display(),
        key_id
            .iter()
            .map(|b| std::format!("{b:02x}"))
            .collect::<String>()
    ))
}

pub(super) fn read_artifact(path: &Path) -> Result<Vec<u8>, CliError> {
    fs::read(path).map_err(|e| CliError::Io(format!("{}: {e}", path.display())))
}

fn verify(opts: &VerifyOptions) -> Result<String, CliError> {
    let pool = pool_with_optional_key(opts.pubkey.as_deref())?;
    let index = catalog::load_signed_index_in(&opts.index, &opts.sig, 0, &pool)?;
    for name in index.plugins.keys() {
        catalog::check_plugin_in(&index, &opts.plugin_dir, name, &opts.arch, true, &pool)?;
    }
    Ok(std::format!(
        "OK: index={} plugins={}",
        opts.index.display(),
        index.plugins.len()
    ))
}

pub fn run(args: &[String]) -> Result<String, CliError> {
    match parse_args(args)? {
        Command::Keygen { out_dir } => keygen(&out_dir),
        Command::Pubkey { seed, out } => pubkey_command(&seed, &out),
        Command::Index(opts) => index_cmd::build(&opts),
        Command::Verify(opts) => verify(&opts),
        Command::Release(opts) => release::build_release(&opts),
        Command::VerifyRelease(opts) => release::verify_release(&opts),
    }
}

mod bundle;
mod index_cmd;
mod release;

#[cfg(test)]
#[path = "signer_cli/tests.rs"]
mod tests;
#[cfg(test)]
#[path = "signer_cli/tests_release.rs"]
mod tests_release;
