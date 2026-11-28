//! Генерация записи `.hplugin` для `index.json` (§8 ТЗ).
//! Отдельный модуль: только бандлы, без arg parsing и подписи остальных файлов.

use super::{read_artifact, signer, write_binary, write_public, CliError};
use crate::catalog::sha256_hex;
use crate::catalog::Artifact;
use crate::minisig::ArtifactType;
use std::path::Path;

pub struct BundleInput<'a> {
    pub source_dir: &'a Path,
    pub plugin_dir: &'a Path,
    pub plugin: &'a str,
    pub seed: &'a [u8; 32],
    pub key_id: &'a [u8; 8],
    pub timestamp: u64,
    pub sign_files: bool,
    pub min_ver: Option<&'a str>,
}

/// Если бандла нет — `None`, это нормально: индекс без bundle валиден.
/// Иначе копируем его в каталог плагинов и опционально подписываем типом
/// `hplugin`, чтобы цепочка `index → bundle → unpack` была замкнута.
pub fn build(input: &BundleInput<'_>) -> Result<(Option<Artifact>, bool), CliError> {
    let name = format!("plugin-{}.hplugin", input.plugin);
    let source = input.source_dir.join(&name);
    if !source.is_file() {
        return Ok((None, false));
    }
    let bytes = read_artifact(&source)?;
    write_binary(&input.plugin_dir.join(&name), &bytes, 0o644)?;
    let mut artifact = Artifact {
        path: name.clone(),
        sha256: sha256_hex(&bytes),
        sig: None,
    };
    let mut signed = false;
    if input.sign_files {
        let sig_name = format!("{name}.minisig");
        let text = signer::sign_bytes(
            input.seed,
            input.key_id,
            &bytes,
            ArtifactType::Hplugin,
            input.timestamp,
            input.min_ver,
        )?;
        write_public(&input.plugin_dir.join(&sig_name), &text, 0o644)?;
        artifact.sig = Some(sig_name);
        signed = true;
    }
    Ok((Some(artifact), signed))
}
