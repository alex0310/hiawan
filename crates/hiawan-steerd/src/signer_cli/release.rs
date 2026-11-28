//! Подпись `SHA256SUMS` ключом релиза и её проверка (§8 ТЗ).
//! Вынесена из `signer_cli.rs` по лимиту 500 строк на файл.
//! Ключ релиза не вшивается в демона — только упаковка/установщик.

use super::{
    default_timestamp, keys, load_seed, pubkey_command, read_artifact, take_value, write_public,
    CliError, Command, ExtraKeyPolicy, ReleaseOptions, VerifyReleaseOptions,
};
use crate::minisig::ArtifactType;
use crate::{catalog, signer};
use std::fs::File;
use std::os::fd::AsRawFd;
use std::path::PathBuf;

/// Разбор команд `release` / `verify-release`; `None` — другая подкоманда.
pub(super) fn parse(args: &[String]) -> Result<Option<Command>, CliError> {
    let cmd = match args.first().map(String::as_str) {
        Some("release") => {
            let mut seed = None;
            let mut sums = None;
            let mut files = Vec::new();
            let mut timestamp = None;
            let mut pubkey = None;
            let mut i = 1;
            while i < args.len() {
                match args[i].as_str() {
                    "--seed" => seed = Some(PathBuf::from(take_value(args, &mut i, "--seed")?)),
                    "--sums" => sums = Some(PathBuf::from(take_value(args, &mut i, "--sums")?)),
                    "--file" => files.push(PathBuf::from(take_value(args, &mut i, "--file")?)),
                    "--pubkey" => {
                        pubkey = Some(PathBuf::from(take_value(args, &mut i, "--pubkey")?))
                    }
                    "--timestamp" => {
                        let text = take_value(args, &mut i, "--timestamp")?;
                        timestamp = Some(text.parse().map_err(|_| {
                            CliError::Usage("--timestamp: ожидается число".to_string())
                        })?);
                    }
                    other => {
                        return Err(CliError::Usage(format!(
                            "release: неизвестный флаг {other}"
                        )))
                    }
                }
                i = i.saturating_add(1);
            }
            if files.is_empty() {
                return Err(CliError::Usage(
                    "release: нужен хотя бы один --file".to_string(),
                ));
            }
            Command::Release(ReleaseOptions {
                seed: seed.ok_or_else(|| CliError::Usage("release: нужен --seed".to_string()))?,
                sums: sums.ok_or_else(|| CliError::Usage("release: нужен --sums".to_string()))?,
                files,
                timestamp,
                pubkey,
            })
        }
        Some("verify-release") => {
            let mut sums = None;
            let mut sig = None;
            let mut pubkey = None;
            let mut i = 1;
            while i < args.len() {
                match args[i].as_str() {
                    "--sums" => sums = Some(PathBuf::from(take_value(args, &mut i, "--sums")?)),
                    "--sig" => sig = Some(PathBuf::from(take_value(args, &mut i, "--sig")?)),
                    "--pubkey" => {
                        pubkey = Some(PathBuf::from(take_value(args, &mut i, "--pubkey")?))
                    }
                    other => {
                        return Err(CliError::Usage(format!(
                            "verify-release: неизвестный флаг {other}"
                        )))
                    }
                }
                i = i.saturating_add(1);
            }
            let sums =
                sums.ok_or_else(|| CliError::Usage("verify-release: нужен --sums".to_string()))?;
            Command::VerifyRelease(VerifyReleaseOptions {
                sig: sig.unwrap_or_else(|| PathBuf::from(format!("{}.minisig", sums.display()))),
                pubkey: pubkey
                    .ok_or_else(|| CliError::Usage("verify-release: нужен --pubkey".to_string()))?,
                sums,
            })
        }
        _ => return Ok(None),
    };
    Ok(Some(cmd))
}

/// Канонический `SHA256SUMS` + `.minisig` ключом релиза. Имена файлов — только
/// базовые компоненты; путь к каталогу в подпись не попадает (репросборка).
pub(super) fn build_release(opts: &ReleaseOptions) -> Result<String, CliError> {
    let seed = load_seed(&opts.seed)?;
    let key_id = signer::key_id_from_seed(&seed);
    let ts = opts.timestamp.unwrap_or_else(default_timestamp);
    let mut rows: Vec<String> = Vec::with_capacity(opts.files.len());
    for path in &opts.files {
        let name = path.file_name().ok_or_else(|| {
            CliError::Usage(format!("release: нет имени файла {}", path.display()))
        })?;
        let bytes = read_artifact(path)?;
        rows.push(std::format!(
            "{}  {}\n",
            catalog::sha256_hex(&bytes),
            name.to_string_lossy()
        ));
    }
    rows.sort();
    let body = rows.concat();
    write_public(&opts.sums, &body, 0o644)?;
    let sig = signer::sign_bytes(
        &seed,
        &key_id,
        body.as_bytes(),
        ArtifactType::Release,
        ts,
        None,
    )?;
    let sig_path = PathBuf::from(std::format!("{}.minisig", opts.sums.display()));
    write_public(&sig_path, &sig, 0o644)?;
    if let Some(pub_path) = &opts.pubkey {
        pubkey_command(&opts.seed, pub_path)?;
    }
    Ok(std::format!(
        "SHA256SUMS={} sig={} files={}",
        opts.sums.display(),
        sig_path.display(),
        opts.files.len()
    ))
}

/// Проверка `SHA256SUMS.minisig` ключом релиза (установщик/администратор).
pub(super) fn verify_release(opts: &VerifyReleaseOptions) -> Result<String, CliError> {
    let pubkey = keys::load_extra_pubkey_with_policy(
        &opts.pubkey.to_string_lossy(),
        ExtraKeyPolicy {
            require_root: false,
        },
    )?;
    let pool = keys::KeyPool::with_extra_key(pubkey);
    let file = File::open(&opts.sums)
        .map_err(|e| CliError::Io(format!("{}: {e}", opts.sums.display())))?;
    pool.verify_artifact(
        file.as_raw_fd(),
        &opts.sig.to_string_lossy(),
        ArtifactType::Release,
        0,
    )
    .map_err(CliError::Verify)?;
    Ok(std::format!("OK: {}", opts.sums.display()))
}
