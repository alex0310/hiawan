//! Построение и подпись `index.json` (§8 ТЗ). Отдельная ответственность:
//! обход плагинов, хэши артефактов, опциональные bundle и подпись индекса.

use super::{
    bundle, default_timestamp, load_seed, read_artifact, signer, write_public, CliError,
    IndexOptions, DEFAULT_VERSION,
};
use crate::catalog::{
    self, expected_exec_path, expected_manifest_path, render_index, sha256_hex, validate_index,
    Artifact, IndexFile, PluginRecord, PLUGIN_NAMES,
};
use crate::minisig::ArtifactType;
use hiawan_plugin_sdk::manifest::SUPPORTED_ARCH;

pub fn build(opts: &IndexOptions) -> Result<String, CliError> {
    if !SUPPORTED_ARCH.contains(&opts.arch.as_str()) {
        return Err(CliError::BadArch(opts.arch.clone()));
    }
    let seed = load_seed(&opts.seed)?;
    let key_id = signer::key_id_from_seed(&seed);
    let ts = opts.timestamp.unwrap_or_else(default_timestamp);
    let mut index = IndexFile {
        schema: catalog::INDEX_SCHEMA,
        plugins: std::collections::BTreeMap::new(),
    };
    let mut signed_files: usize = 0;
    let mut bundles: usize = 0;
    for name in PLUGIN_NAMES {
        let exec_name = expected_exec_path(name);
        let manifest_name = expected_manifest_path(name);
        let exec_path = opts.plugin_dir.join(&exec_name);
        let manifest_path = opts.plugin_dir.join(&manifest_name);
        let exec_bytes = read_artifact(&exec_path)?;
        let manifest_bytes = read_artifact(&manifest_path)?;
        let mut exec = Artifact {
            path: exec_name.clone(),
            sha256: sha256_hex(&exec_bytes),
            sig: None,
        };
        let mut manifest = Artifact {
            path: manifest_name.clone(),
            sha256: sha256_hex(&manifest_bytes),
            sig: None,
        };
        if opts.sign_files {
            for (name, bytes, artifact, kind) in [
                (
                    exec_name.as_str(),
                    exec_bytes.as_slice(),
                    &mut exec,
                    ArtifactType::Plugin,
                ),
                (
                    manifest_name.as_str(),
                    manifest_bytes.as_slice(),
                    &mut manifest,
                    ArtifactType::Manifest,
                ),
            ] {
                let sig_name = std::format!("{name}.minisig");
                let text =
                    signer::sign_bytes(&seed, &key_id, bytes, kind, ts, opts.min_ver.as_deref())?;
                write_public(&opts.plugin_dir.join(&sig_name), &text, 0o644)?;
                artifact.sig = Some(sig_name);
                signed_files = signed_files.saturating_add(1);
            }
        }
        let (bundle, signed_bundle) = match &opts.bundle_dir {
            Some(dir) => bundle::build(&bundle::BundleInput {
                source_dir: dir,
                plugin_dir: &opts.plugin_dir,
                plugin: name,
                seed: &seed,
                key_id: &key_id,
                timestamp: ts,
                sign_files: opts.sign_files,
                min_ver: opts.min_ver.as_deref(),
            })?,
            None => (None, false),
        };
        if signed_bundle {
            bundles = bundles.saturating_add(1);
            signed_files = signed_files.saturating_add(1);
        }
        index.plugins.insert(
            name.to_string(),
            PluginRecord {
                version: opts
                    .min_ver
                    .clone()
                    .unwrap_or_else(|| DEFAULT_VERSION.to_string()),
                arch: vec![opts.arch.clone()],
                exec,
                manifest,
                bundle,
            },
        );
    }
    validate_index(&index)?;
    let text = render_index(&index)?;
    let bytes = text.as_bytes();
    write_public(&opts.index, &text, 0o644)?;
    let sig_text = signer::sign_bytes(
        &seed,
        &key_id,
        bytes,
        ArtifactType::Index,
        ts,
        opts.min_ver.as_deref(),
    )?;
    write_public(&opts.sig, &sig_text, 0o644)?;
    Ok(std::format!(
        "index={} sig={} plugins={} signed_files={} bundles={}",
        opts.index.display(),
        opts.sig.display(),
        index.plugins.len(),
        signed_files,
        bundles
    ))
}
