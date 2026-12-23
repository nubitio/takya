//! Modular Takya hardening passes.

#![forbid(unsafe_code)]

mod crypto;
mod error;
mod flatten;
mod native_vault;
mod pass;
mod pin;
mod statics;
mod strings;
mod strip;
mod vault;

pub use crypto::{
    decode_payload, decrypt_string, derive_key, encode_payload, encrypt_string, parse_seed_hex,
};
pub use error::{PassError, Result};
pub use flatten::ControlFlowFlattenPass;
pub use native_vault::{mask_native_key, unmask_native_key};
pub use pass::{Pass, PassConfig, PassContext, PassReport, VaultMode};
pub use pin::{PIN_CLASS, PinConfig, install_pin, read_pin};
pub use statics::StaticStringPass;
pub use strings::StringEncryptionPass;
pub use strip::StripDebugPass;
pub use vault::{
    ENCRYPT_DESC, FLATTEN_DESC, KEEP_DESC, NATIVE_BRIDGE_CLASS, STRINGS_CLASS, StringVault,
    VAULT_CLASS,
};

use takya_dex::{DexFile, parse_container, verify_container, write_container};
use takya_mapping::{DexStats, MappingFile, TakyaReport};

/// Protect one DEX file. Apps with several must use [`protect_app`], which shares the vault.
pub fn protect_dex(
    bytes: &[u8],
    dex_name: &str,
    mapping: Option<&MappingFile>,
    config: &PassConfig,
    report: &mut TakyaReport,
) -> Result<Vec<u8>> {
    let files = [(dex_name.to_string(), bytes.to_vec())];
    Ok(protect_app(&files, mapping, config, report)?.remove(0))
}

/// Protect all the DEX files of an app, given as `(name, bytes)`. Returns the new contents in the
/// same order.
pub fn protect_app(
    files: &[(String, Vec<u8>)],
    mapping: Option<&MappingFile>,
    config: &PassConfig,
    report: &mut TakyaReport,
) -> Result<Vec<Vec<u8>>> {
    let mut vault = StringVault::with_mode(
        derive_key(config.seed.as_deref())?,
        config.vault_mode.is_native(),
    );
    let mut containers = Vec::with_capacity(files.len());
    // Before any change: rewriting makes every DEX mention the runtime classes.
    let mut vault_home = None;
    for (file_i, (name, bytes)) in files.iter().enumerate() {
        let logical = parse_container(bytes)?;
        for (dex_i, dex) in logical.iter().enumerate() {
            report.dex_before.push(stats(name, dex));
            if vault_home.is_none() && dex.class_by_descriptor(VAULT_CLASS).is_some() {
                vault_home = Some((file_i, dex_i));
            }
        }
        containers.push(logical);
    }
    for ((name, _), logical) in files.iter().zip(&mut containers) {
        for dex in logical {
            StaticStringPass.run(&mut PassContext {
                dex,
                mapping,
                config,
                report,
                vault: &mut vault,
                dex_name: name.clone(),
            })?;
        }
    }
    for ((name, _), logical) in files.iter().zip(&mut containers) {
        for dex in logical {
            StringEncryptionPass.run(&mut PassContext {
                dex,
                mapping,
                config,
                report,
                vault: &mut vault,
                dex_name: name.clone(),
            })?;
        }
    }
    for ((name, _), logical) in files.iter().zip(&mut containers) {
        for dex in logical {
            ControlFlowFlattenPass.run(&mut PassContext {
                dex,
                mapping,
                config,
                report,
                vault: &mut vault,
                dex_name: name.clone(),
            })?;
            StripDebugPass.run(&mut PassContext {
                dex,
                mapping,
                config,
                report,
                vault: &mut vault,
                dex_name: name.clone(),
            })?;
        }
    }
    if !vault.is_empty() {
        if vault_home.is_none() {
            report.warn(
                "string_encryption",
                "the app does not contain io.nubit.takya.runtime.TakyaStringVault: add the Takya \
                 runtime or it will crash on the first encrypted string",
                None,
                None,
            );
        }
        let (file_i, dex_i) = vault_home.unwrap_or((0, 0));
        vault.install(&mut containers[file_i][dex_i])?;
    }
    let mut out = Vec::with_capacity(files.len());
    for ((name, _), logical) in files.iter().zip(&containers) {
        let written = write_container(logical)?;
        verify_container(&written)?;
        for dex in parse_container(&written)? {
            report.dex_after.push(stats(name, &dex));
        }
        out.push(written);
    }
    Ok(out)
}

fn stats(name: &str, dex: &DexFile) -> DexStats {
    DexStats {
        name: name.to_string(),
        strings: dex.strings.len() as u64,
        types: dex.types.len() as u64,
        protos: dex.protos.len() as u64,
        fields: dex.fields.len() as u64,
        methods: dex.methods.len() as u64,
        classes: dex.classes.len() as u64,
        file_size: u64::from(dex.header.file_size),
    }
}
