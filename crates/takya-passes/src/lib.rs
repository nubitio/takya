//! Modular Takya hardening passes.

#![forbid(unsafe_code)]

mod arithmetic;
mod assets;
mod calls;
mod class_encrypt;
mod crypto;
mod distributed;
mod error;
mod flatten;
mod native_vault;
mod pass;
mod pin;
mod rename;
mod seed;
mod sig_bind;
mod statics;
mod strings;
mod strip;
mod vault;
mod virtualize;

pub use arithmetic::{ARITHMETIC_DESC, ArithmeticIntensity, ArithmeticObfuscationPass};
pub use assets::{
    ASSET_MAGIC, asset_logical_path, decrypt_asset, encrypt_asset, glob_match, looks_encrypted,
    should_encrypt_asset,
};
pub use calls::{CALLS_CLASS, CallHidingPass, HIDE_CALLS_DESC, TRAMPOLINE_CLASS};
pub use class_encrypt::{
    ASSET_NAME as CLASS_PAYLOAD_ASSET, CLASS_VAULT_CLASS, CLASSES_CLASS, ENCRYPT_CLASS_DESC,
    PAYLOAD_MAGIC as CLASS_PAYLOAD_MAGIC, class_payload_key, decrypt_class_payload,
    encrypt_class_payload,
};
pub use crypto::{
    PayloadEntry, VaultPayload, decode_payload, decrypt_string, derive_key, encode_payload,
    encrypt_string, parse_seed_hex,
};
pub use distributed::{
    DistributedIntegrityPass, EXPECTED_PROBE, INTEGRITY_CLASS, PIN_HEAD_LEN, PROBE_DESC,
    probes_contradicting,
};
pub use error::{PassError, Result};
pub use flatten::ControlFlowFlattenPass;
pub use native_vault::{mask_native_key, unmask_native_key};
pub use pass::{Pass, PassConfig, PassContext, PassReport, VaultMode};
pub use pin::{
    DEFAULT_ROOT_HIDING_THRESHOLD, PIN_CLASS, PinConfig, TelemetryPin, install_pin, read_pin,
};
pub use seed::{BuildSeed, RuntimeNames, SeedSource};
pub use statics::StaticStringPass;
pub use strings::StringEncryptionPass;
pub use strip::StripDebugPass;
pub use vault::{
    ENCRYPT_DESC, FLATTEN_DESC, KEEP_DESC, NATIVE_BRIDGE_CLASS, STRINGS_CLASS, StringVault,
    VAULT_CLASS,
};
pub use virtualize::{VIRTUALIZE_DESC, VM_CLASS, VM_VAULT_CLASS, selected_for_virtualize};

use takya_dex::{DexFile, parse_container, verify_container, write_container};
use takya_mapping::{DexStats, MappingFile, TakyaReport};

use crate::calls::{collect_call_hiding, rewrite_call_hiding};
use crate::rename::rename_runtime;
use crate::strings::{collect_dex, rewrite_collected};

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
    let build = if let Some(master) = config.resolved_master {
        BuildSeed {
            master,
            source: if config.seed_source_osrng {
                SeedSource::OsRng
            } else {
                SeedSource::Explicit
            },
        }
    } else {
        BuildSeed::resolve(config.seed.as_deref())?
    };
    report.polymorphism.seed_source = build.source.as_str().into();
    let names = RuntimeNames::from_master(&build.master);
    report.polymorphism.decoder_class = names.decoder_class.clone();
    report.polymorphism.decoder_method = names.decoder_method.clone();
    report.polymorphism.vault_class = names.vault_class.clone();
    report.polymorphism.vault_field_key = names.field_key.clone();
    report.polymorphism.vault_field_payload = names.field_payload.clone();
    report.polymorphism.vault_field_nonce = names.field_nonce.clone();
    report.polymorphism.vault_field_bind = names.field_bind.clone();
    report.polymorphism.vault_field_mode = names.field_mode.clone();

    let mut vault = StringVault::with_mode(
        build.master,
        config.vault_mode.is_native(),
        config.vault_shards,
    );
    if config.signature_binding {
        vault.bind_to_signatures(config.bind_certs.clone());
    }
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
    let hidden_calls = if config.string_encryption_enabled {
        let mut collected = Vec::new();
        for ((name, _), logical) in files.iter().zip(&mut containers) {
            let mut per_file = Vec::new();
            for dex in logical {
                let (_, candidates) = collect_dex(&mut PassContext {
                    dex,
                    mapping,
                    config,
                    report,
                    vault: &mut vault,
                    dex_name: name.clone(),
                })?;
                per_file.push(candidates);
            }
            collected.push(per_file);
        }
        let mut hidden_calls = Vec::new();
        for ((name, _), logical) in files.iter().zip(&mut containers) {
            let mut per_file = Vec::new();
            for dex in logical {
                per_file.push(collect_call_hiding(&mut PassContext {
                    dex,
                    mapping,
                    config,
                    report,
                    vault: &mut vault,
                    dex_name: name.clone(),
                })?);
            }
            hidden_calls.push(per_file);
        }
        vault.finalize_layout();
        report.polymorphism.vault_shards = u64::from(vault.shard_count());
        for (((name, _), logical), per_file) in
            files.iter().zip(&mut containers).zip(collected.iter())
        {
            for (dex, candidates) in logical.iter_mut().zip(per_file.iter()) {
                rewrite_collected(
                    &mut PassContext {
                        dex,
                        mapping,
                        config,
                        report,
                        vault: &mut vault,
                        dex_name: name.clone(),
                    },
                    candidates,
                )?;
            }
        }
        hidden_calls
    } else {
        let mut hidden_calls = Vec::new();
        for ((name, _), logical) in files.iter().zip(&mut containers) {
            let mut per_file = Vec::new();
            for dex in logical {
                per_file.push(collect_call_hiding(&mut PassContext {
                    dex,
                    mapping,
                    config,
                    report,
                    vault: &mut vault,
                    dex_name: name.clone(),
                })?);
            }
            hidden_calls.push(per_file);
        }
        vault.finalize_layout();
        hidden_calls
    };
    for ((name, _), logical) in files.iter().zip(&mut containers) {
        for dex in logical {
            ArithmeticObfuscationPass.run(&mut PassContext {
                dex,
                mapping,
                config,
                report,
                vault: &mut vault,
                dex_name: name.clone(),
            })?;
        }
    }
    for (((name, _), logical), per_file) in
        files.iter().zip(&mut containers).zip(hidden_calls.iter())
    {
        for (dex, hidden) in logical.iter_mut().zip(per_file.iter()) {
            rewrite_call_hiding(
                &mut PassContext {
                    dex,
                    mapping,
                    config,
                    report,
                    vault: &mut vault,
                    dex_name: name.clone(),
                },
                hidden,
            )?;
        }
    }
    let pin_head = {
        let dexes: Vec<&DexFile> = containers.iter().flatten().collect();
        distributed::expected_probes(config, &dexes, report)
    };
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
            DistributedIntegrityPass { pin_head }.run(&mut PassContext {
                dex,
                mapping,
                config,
                report,
                vault: &mut vault,
                dex_name: name.clone(),
            })?;
        }
    }
    let vault_needed = !vault.is_empty()
        || config.asset_encryption_enabled
        || (config.signature_binding && config.vault_mode.is_native());
    if vault_needed {
        if vault_home.is_none() {
            report.warn(
                "string_encryption",
                "the app does not contain io.nubit.takya.runtime.TakyaStringVault: add the Takya \
                 runtime or it will crash on the first encrypted string or asset",
                None,
                None,
            );
        }
        let (file_i, dex_i) = vault_home.unwrap_or((0, 0));
        vault.install(&mut containers[file_i][dex_i])?;
    }
    if !vault.is_empty()
        && (config.string_encryption_enabled
            || config.call_hiding_enabled
            || !config.call_hiding_targets.is_empty())
    {
        for logical in &mut containers {
            for dex in logical {
                rename_runtime(dex, &names)?;
            }
        }
    }
    // After the renaming: a virtualized body names the classes, methods and fields it uses in
    // its blob, out of reach of any later rewrite of the DEX. Translated earlier, a body with
    // an encrypted string kept calling the decoder by its canonical name, which no longer
    // exists at run time.
    crate::virtualize::virtualize_app(&mut containers, mapping, config, &build.master, report)?;
    crate::class_encrypt::encrypt_classes_app(
        &mut containers,
        mapping,
        config,
        &build.master,
        report,
    )?;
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
